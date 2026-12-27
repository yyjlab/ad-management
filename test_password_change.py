"""Self-service password changes: in-memory DB, no real mail, credentials or directory."""
import os
import secrets
import ssl
import unittest
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import ldap3
from ldap3.core.exceptions import LDAPException

import test_domain_password_policy as domain_tests


class PasswordChangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        domain_tests.DomainPasswordPolicyTests.setUpClass.__func__(cls)

    def setUp(self):
        p = self.platform
        context = p.app.app_context()
        context.push()
        self.addCleanup(context.pop)
        p.db.drop_all()
        p.db.create_all()
        self.addCleanup(p.db.session.remove)
        self.origin = 'https://ad.example.test'
        self.client = p.app.test_client()
        self.body = dict(employee_id='WFQ101755', old_password=' ' + secrets.token_hex(8) + ' ',
                         new_password='Aa1' + secrets.token_hex(8) + ' ')
        self.body['confirm_password'] = self.body['new_password']
        self.dn = 'CN=Employee,DC=example,DC=test'
        self.enterContext(patch.dict(os.environ, {
            'PASSWORD_CHANGE_BASE_URL': '', 'GPO_LDAP_SERVER': 'directory.example.test', 'GPO_LDAP_CA_CERTS_FILE': ''}))
        self.enterContext(patch.dict(p.app.config, {
            'BASE_URL': self.origin + '/', 'AD_SERVER': 'dc.example.test', 'AD_BASE_DN': 'DC=example,DC=test',
            'AD_BIND_USER': 'reader', 'AD_BIND_PASSWORD': secrets.token_urlsafe()}))
        self.mail = self.enterContext(patch.object(p, 'send_email', return_value=True))
        self.reset = self.enterContext(patch.object(p, 'reset_ad_password', side_effect=AssertionError))
        self.lookup = MagicMock()
        self.lookup.result = {'result': 0}
        self.lookup.server = ldap3.Server('mock.test', get_info=ldap3.NONE)
        self.entry = MagicMock(entry_dn=self.dn)
        self.entry.__getitem__.return_value = '512'
        self.lookup.entries = [self.entry]
        # Exercise the real ldap3 password extension, but never open a socket.
        self.user = ldap3.Connection(self.lookup.server, client_strategy=ldap3.MOCK_SYNC, check_names=False)
        self.user.bind = MagicMock(return_value=True)
        self.user.unbind = MagicMock()
        self.user.result = {'result': 0}
        self.user.modify = MagicMock(return_value=True)
        self.connect = self.enterContext(patch.object(ldap3, 'Connection', side_effect=[self.lookup, self.user]))

    def post(self, origin=None, base=None, **updates):
        return self.client.post('/api/change-password', base_url=base or self.origin,
                                headers={'Origin': origin or self.origin, 'X-Real-IP': '192.0.2.11'},
                                json={**self.body, **updates})

    def test_reset_claim_precedes_directory_write_and_invalidates_other_links(self):
        p = self.platform
        tokens = [secrets.token_hex(16) for _ in range(2)]
        for token in tokens:
            p.db.session.add(p.PasswordResetToken(employee_id='wfq101755', email='test@example.test',
                             token=token, expires_at=datetime.utcnow() + timedelta(minutes=10)))
        p.db.session.commit()
        def reset(account, password):
            self.assertTrue(p.PasswordResetToken.query.filter_by(token=tokens[0]).one().is_used)
            return True, '成功', '测试'
        self.reset.side_effect = reset
        for token, expected in zip([*tokens, tokens[0]], [True, False, False]):
            result = self.client.post('/api/reset/confirm', json=dict(self.body, token=token))
            self.assertEqual(result.json['success'], expected)
        self.reset.assert_called_once()

    def test_email_has_prefill_and_independent_recovery_not_a_token(self):
        self.platform.send_password_expire_email('test@example.test', 'wfq101755', '<员工>', datetime.now(), 7)
        body = self.mail.call_args.args[2]
        self.assertIn('href="https://ad.example.test/change-password#employee_id=wfq101755"', body)
        self.assertIn('href="https://ad.example.test/reset"', body)
        self.assertIn('&lt;员工&gt;', body)
        self.assertNotIn('token=', body)
        self.assertEqual(self.platform.PasswordResetToken.query.count(), 0)

    def test_no_downgrade_or_cross_origin_request(self):
        args = ('test@example.test', 'wfq101755', '', datetime.now(), 0)
        self.assertEqual(self.post(base='http://ad.example.test').status_code, 403)
        self.assertEqual(self.post(origin='https://other.example.test').status_code, 403)
        self.platform.app.config['BASE_URL'] = ''
        self.platform.send_password_expire_email(*args)
        self.assertIn('Ctrl + Alt + Delete', self.mail.call_args.args[2])
        self.assertNotIn('href=', self.mail.call_args.args[2])
        self.assertEqual(self.post().status_code, 403)
        os.environ['PASSWORD_CHANGE_BASE_URL'] = self.origin
        self.platform.send_password_expire_email(*args)
        self.assertIn(self.origin + '/change-password', self.mail.call_args.args[2])
        self.connect.assert_not_called()

    def test_internal_http_uses_configured_origin_only(self):
        origin = 'http://ad.example.test'
        self.platform.app.config['BASE_URL'] = origin + ':80/'
        check = self.client.get('/api/change-password', base_url=origin)
        self.assertEqual(check.json, {'success': True, 'origin': origin})
        self.assertEqual(self.post(base=origin, origin='http://other.example.test').status_code, 403)
        self.assertEqual(self.post(base='http://other.example.test', origin=origin).status_code, 403)
        self.connect.assert_not_called()
        self.assertEqual(self.post(base=origin, origin=origin).status_code, 200)
        self.user.modify.assert_called_once()

    def test_single_test_and_formal_reminder_send_identical_email(self):
        p = self.platform
        p.app.config['BASE_URL'] = 'http://ad.example.test/'
        admin = p.AdminUser(username='reminder-test', password_hash='unused', role='super_admin')
        p.db.session.add(admin)
        p.db.session.commit()
        with self.client.session_transaction() as session:
            session.update(admin_logged_in=True, admin_username=admin.username, admin_role=admin.role)
        account = 'wfq101755'
        self.lookup.entries = [SimpleNamespace(sAMAccountName=account, description='测试员工', mail='test@example.test',
                                              userAccountControl='512', logonCount='3', pwdLastSet='133485408000000000')]
        expires = p.local_now() + timedelta(days=7)
        with patch.object(p, 'get_ad_connection', return_value=self.lookup), \
                patch.object(p, 'get_effective_password_max_age_days', return_value=180), \
                patch.object(p, 'get_user_password_expiry_datetime', return_value=expires):
            result = self.client.post('/api/admin/password_expire/test', json={'confirm_text':'YES', 'employee_id':account})
            self.assertTrue(result.json['success'], result.json)
            run = self.client.post('/api/admin/password_expire/run', json={'confirm_text':'YES'})
            self.assertEqual(run.json['sent'], 1, run.json)
        test, formal = self.mail.call_args_list
        self.assertEqual(test, formal)
        body = test.args[2]
        self.assertIn('href="http://ad.example.test/change-password#employee_id=wfq101755"', body)
        self.assertIn('href="http://ad.example.test/reset">找回密码', body)
        self.assertEqual(body.count('/reset'), 1)

    def test_invalid_inputs_do_not_bind(self):
        for fields in ({'employee_id': 'admin'}, {'old_password': ''}, {'old_password': []},
                       {'old_password': self.body['new_password']}, {'confirm_password': 'other'},
                       {'new_password': 'abc', 'confirm_password': 'abc'}):
            self.assertEqual(self.post(**fields).status_code, 400)
        self.connect.assert_not_called()
        self.reset.assert_not_called()

    def test_change_preserves_spaces_uses_employee_connection_and_no_reset(self):
        p = self.platform
        token = p.PasswordResetToken(employee_id='wfq101755', email='test@example.test',
                                     token=secrets.token_hex(), expires_at=datetime.utcnow() + timedelta(minutes=1))
        p.db.session.add(token)
        p.db.session.commit()
        with self.assertLogs('reset') as logs:
            response = self.post()
        self.assertEqual(response.status_code, 200, response.json)
        self.assertTrue(response.json['success'])
        server = self.connect.call_args_list[0].args[0]
        self.assertTrue(server.ssl)
        self.assertEqual(server.tls.validate, ssl.CERT_REQUIRED)
        self.assertEqual(server.host, 'directory.example.test')
        auth = self.connect.call_args.kwargs
        self.assertEqual((auth['user'], auth['password']), (self.dn, self.body['old_password']))
        self.assertFalse(auth['auto_referrals'])
        self.user.bind.assert_called_once()
        self.lookup.modify.assert_not_called()
        self.user.modify.assert_called_once()
        dn, changes = self.user.modify.call_args.args[:2]
        self.assertEqual(dn, self.dn)
        self.assertEqual(changes['unicodePwd'], [
            (ldap3.MODIFY_DELETE, [('"' + self.body['old_password'] + '"').encode('utf-16-le')]),
            (ldap3.MODIFY_ADD, [('"' + self.body['new_password'] + '"').encode('utf-16-le')])])
        self.reset.assert_not_called()
        self.assertTrue(token.is_used)
        row = p.RegisterLog.query.one()
        self.assertEqual((row.employee_id, row.status, row.ip_address), ('wfq101755', 'change_success', '192.0.2.11'))
        for key in ('old_password', 'new_password'):
            self.assertNotIn(self.body[key], str(logs.output) + row.message + response.text)
        self.user.unbind.assert_called_once()
        self.lookup.unbind.assert_called_once()

    def test_bad_credentials_stop_before_modify_and_throttle_across_requests(self):
        self.connect.side_effect = [self.lookup, self.user] * 3
        self.user.bind.return_value = False
        self.user.result = {'result': 49, 'message': 'data 52e'}
        for _ in range(3):
            self.assertEqual(self.post().status_code, 400)
        self.assertEqual(self.post(employee_id='wfq101755').status_code, 429)
        self.assertEqual(self.user.bind.call_count, 3)
        self.user.modify.assert_not_called()
        self.reset.assert_not_called()

    def test_disabled_account_never_binds_as_employee(self):
        self.entry.__getitem__.return_value = '514'
        self.assertEqual(self.post().status_code, 400)
        self.user.bind.assert_not_called()

    def test_tls_frontend_can_forward_to_private_http_backend(self):
        os.environ['PASSWORD_CHANGE_BASE_URL'] = self.origin + ':443/'
        response = self.client.post('/api/change-password', base_url='http://ad.example.test',
                                    headers={'Origin': self.origin, 'X-Forwarded-Proto': 'https'}, json=self.body)
        self.assertEqual(response.status_code, 200, response.json)
        self.user.modify.assert_called_once()

    def test_lost_write_response_never_retries_or_reports_unchanged(self):
        self.user.modify.side_effect = LDAPException(self.body['new_password'])
        with self.assertLogs('reset') as logs:
            response = self.post()
        self.assertEqual(response.status_code, 503)
        self.assertIn('未能确认', response.json['message'])
        self.assertNotIn(self.body['new_password'], str(logs.output) + response.text)
        self.user.modify.assert_called_once()
        self.reset.assert_not_called()

    def test_policy_rejection_is_clear_without_raw_ldap_details(self):
        self.user.result = {'result': 53, 'message': '0000052D: SvcErr'}
        response = self.post()
        self.assertEqual(response.status_code, 400)
        self.assertIn('域策略', response.json['message'])
        self.assertNotIn('SvcErr', response.text)
        self.reset.assert_not_called()

    def test_connection_error_no_secret_or_fallback(self):
        self.user.bind.side_effect = LDAPException(self.body['old_password'])
        with self.assertLogs('reset') as logs:
            response = self.post()
        self.assertEqual(response.status_code, 503)
        self.assertNotIn(self.body['old_password'], str(logs.output) + response.text)
        self.user.modify.assert_not_called()
        self.reset.assert_not_called()


if __name__ == '__main__':
    unittest.main()
