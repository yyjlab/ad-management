import importlib
import logging
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from flask import Flask

import platform_settings as settings
import test_domain_password_policy as fixtures


class PlatformSettingsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.DomainPasswordPolicyTests.setUpClass.__func__(cls)

    def setUp(self):
        p = self.p = self.platform
        context = p.app.app_context()
        context.push()
        self.addCleanup(context.pop)
        self.addCleanup(p.db.session.remove)
        p.db.drop_all()
        p.db.create_all()
        self.enterContext(patch.dict(p.app.config, {
            'LEGACY_INSTALL': True, 'AD_BASE_DN': 'DC=wfq,DC=com', 'AD_USER_OU': 'OU=Staff,DC=wfq,DC=com',
            'AD_BIND_USER': 'bind', 'AD_SERVER': 'dc.example.test', 'AD_BIND_PASSWORD': 'mock-bind-only',
            'MAIL_SERVER': 'smtp.example.test', 'MAIL_USERNAME': 'it@example.test',
            'MAIL_PORT': 465, 'MAIL_PASSWORD': 'mock-smtp-only', 'BASE_URL': 'https://example.test'
        }))
        self.enterContext(patch.dict(os.environ, DINGTALK_LOGIN_ENABLED='false',
                                    PASSWORD_CHANGE_BASE_URL='https://old.example.test'))
        p.db.session.add(p.AdminUser(username='config-admin', role='super_admin', password_hash='unused'))
        p.set_setting('company_name', '自定义公司')
        p.set_setting('employee_id_sequence_last_issued', 102290)
        p.db.session.commit()
        p.ensure_database_tables()
        self.client = p.app.test_client()
        with self.client.session_transaction() as session:
            session.update(admin_logged_in=True, admin_username='config-admin', admin_role='super_admin')
        self.url = '/api/admin/settings/enterprise'
        self.initial = self.client.get(self.url).get_json()
        self.headers = {'X-CSRF-Token': self.initial['csrf_token']}

    def post(self, section, fields, action='save', **extra):
        body = dict(section=section, fields=fields, action=action, version=self.initial['versions'][section],
                    confirm_text='YES')
        return self.client.post(self.url, json=dict(body, **extra), headers=self.headers)

    def test_migration_and_no_reseeding(self):
        p = self.p
        self.assertEqual(self.initial['values']['EMPLOYEE_PREFIX'], 'wfq')
        self.assertTrue(self.initial['values']['DOMAIN_DEFAULT_CC_EMAIL'])
        self.assertNotIn('mock-', str(self.initial))
        self.assertNotIn('mock-', ''.join(r.payload for r in p.PlatformSection.query.all()))
        self.assertEqual(p.password_change_origin(), 'https://old.example.test')
        reply = self.post('notice', dict(PASSWORD_CHANGE_BASE_URL='', DEFAULT_CC_EMAIL=''))
        self.assertTrue(reply.json['success'], reply.json)
        p.ensure_database_tables()
        self.assertEqual(p.password_change_origin(), 'https://example.test')
        self.assertEqual(p.runtime()['DEFAULT_CC_EMAIL'], '')
        self.assertEqual(p.get_setting('company_name', ''), '自定义公司')
        self.assertEqual(p.get_setting('employee_id_sequence_last_issued', ''), '102290')
        self.assertEqual(self.post('notice', dict(BASE_URL='https://stale.test')).status_code, 409)

    def test_validate_secrets_test_only_and_failed_changes(self):
        mail = dict(MAIL_SERVER='smtp2.example.test', MAIL_PASSWORD='mock-change-only')
        with patch('platform_settings.smtplib.SMTP_SSL') as smtp:
            self.assertEqual(self.post('mail', dict(MAIL_SERVER='smtp2.example.test')).status_code, 400)
            smtp.assert_not_called()
            self.assertTrue(self.post('mail', mail, 'test').json['success'])
            smtp.return_value.__enter__.return_value.login.assert_called_once_with('it@example.test', 'mock-change-only')
            self.assertEqual(self.p.runtime()['MAIL_SERVER'], 'smtp.example.test')
            smtp.side_effect = OSError('mock-change-only')
            failed = self.post('mail', mail)
            self.assertEqual(failed.status_code, 400)
            self.assertNotIn('mock-change-only', failed.text)
            self.assertEqual(self.p.runtime()['MAIL_PASSWORD'], 'mock-smtp-only')
            smtp.side_effect = None
            saved = self.post('mail', mail)
            self.assertTrue(saved.json['success'])
            self.assertNotIn('mock-change-only', saved.text)
            self.assertEqual(self.p.runtime()['MAIL_PASSWORD'], 'mock-change-only')
            self.assertTrue(self.post('mail', {'MAIL_PASSWORD': ''}, 'test', version=saved.json['version']).json['success'])
            smtp.return_value.__enter__.return_value.login.assert_called_with('it@example.test', 'mock-change-only')
            self.assertNotIn('mock-', str([e.message for e in self.p.AdminActionLog.query.all()]))

    def test_readonly_directory_test_and_gpo_validation(self):
        with patch('platform_settings.directory') as directory:
            connection = directory.return_value
            connection.server.info.other = {'defaultNamingContext': ['DC=wfq,DC=com']}
            self.assertTrue(self.post('ad', {}, 'test').json['success'])
            connection.search.assert_called_once()
            connection.modify.assert_not_called()
            connection.add.assert_not_called()
            connection.delete.assert_not_called()
            self.assertFalse(self.post('gpo', dict(GPO_ENDPOINT_LOCK_GUID=settings.PASSWORD_GUID)).json['success'])
            self.assertFalse(self.post('ad', dict(GPO_LDAP_CA_CERTS_FILE='/tmp/not-allowed')).json['success'])
            self.assertFalse(self.post('ad', dict(AD_BIND_PASSWORD='sample'), certificate='invalid').json['success'])
            self.assertFalse(self.post('ad', {'AD_BIND_USER':'newname'}).json['success'])

    def test_company_rules_apply_to_users_computers_and_precreation(self):
        p = self.p
        reply = self.post('identity', dict(EMPLOYEE_PREFIX='IT', EMPLOYEE_DIGITS=4, SEQUENCE_START=10,
                                           SEQUENCE_END=9999, UPN_SUFFIX='example.test'))
        self.assertTrue(reply.json['success'], reply.json)
        self.assertEqual(self.client.get('/api/employee-rule').json, dict(prefix='it', digits=4))
        self.assertTrue(p.is_valid_employee_id('it0022'))
        self.assertFalse(p.is_valid_employee_id('wfq102179'))
        self.assertEqual(p.upn_suffix(), 'example.test')
        self.assertEqual(p.computer_rule()['prefix'], 'IT')
        self.assertIn('sAMAccountName=it*', p.employee_filter())
        self.assertEqual(p.employee_id_sequence_number('it0022'), 22)
        self.assertEqual(p.account_ids(p.validate_spec(dict(prefix='it12', start=3, end=4),
                                                      **p.employee_rule())), ['it1203','it1204'])
        self.assertFalse(self.post('identity', {'EMPLOYEE_PREFIX': '*'}, version=reply.json['version']).json['success'])

    def test_change_comparison_is_filtered_redacted_and_super_admin_only(self):
        p = self.p
        self.assertTrue(self.post('identity', dict(EMPLOYEE_PREFIX='ac', AD_PRECREATE_DEFAULT_PASSWORD='fake-new-only')).json['success'])
        url = '/api/admin/logs'
        query = {'action':'变更对比', 'operator':'config-admin', 'target':'identity'}
        logs = self.client.get(url, query_string=query).json['logs']['admin']
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]['changes'], [
            dict(label='工号前缀', before='wfq', after='ac'),
            dict(label='预建默认密码', hidden=True)])
        self.assertNotIn('fake-new-only', str(logs))
        self.assertNotIn('fake-new-only', str(p.AdminActionChange.query.one().items))
        self.assertEqual(self.client.get(url, query_string=dict(query, operator='other')).json['logs']['admin'], [])
        user = p.AdminUser.query.one()
        user.role, user.permissions = 'admin', 'view_logs'
        p.db.session.commit()
        self.assertEqual(self.client.get(url, query_string=query).status_code, 403)
        self.assertEqual(self.client.get(url).json['logs']['admin'][0]['changes'], [])

    def test_setting_history_ignores_invalid_and_unchanged_values(self):
        url = '/api/admin/settings'
        data = dict(confirm_text='YES', company_name='新公司')
        self.assertEqual(self.client.post(url, json=dict(data, admin_session_minutes='-1')).status_code, 400)
        for _ in range(2):
            self.assertTrue(self.client.post(url, json=data).json['success'])
        logs = self.client.get('/api/admin/logs', query_string={'action':'变更对比'}).json['logs']['admin']
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0]['changes'], [dict(label='公司名称', before='自定义公司', after='新公司')])

    def test_failed_password_reset_has_no_diff_and_success_only_records_marker(self):
        with patch.object(self.p, 'reset_ad_password', side_effect=[
                (False, '失败', '测试'), (True, '成功', '测试')]):
            for expected in [False, True]:
                data = dict(employee_id='wfq123456', new_password='MockOnly42!')
                result = self.client.post('/api/admin/reset_password', json=data)
                self.assertEqual(result.json['success'], expected, result.json)
        self.assertEqual(self.p.AdminActionChange.query.one().items, [dict(label='域账号密码', hidden=True)])
        self.assertNotIn(data['new_password'], self.client.get('/api/admin/logs').text)

    def test_requires_admin_csrf_and_confirmation(self):
        self.assertEqual(self.client.post(self.url, json={}).status_code, 403)
        self.assertFalse(self.post('ad', {}, confirm_text='').json['success'])
        user = self.p.AdminUser.query.first()
        user.role = 'readonly'
        user.permissions = ''
        self.p.db.session.commit()
        self.assertFalse(self.client.get(self.url).json['success'])
        self.assertFalse(self.post('ad', {}).json['success'])


class CleanInstallTests(unittest.TestCase):
    def test_without_config_or_environment(self):
        # A separate interpreter exercises a real cold import, not a previously cached Flask app.
        if __name__ != '__main__':
            subprocess.run([sys.executable, __file__, 'CleanInstallTests'], check=True)
            return
        with tempfile.TemporaryDirectory() as folder:
            def new_app(name):
                app = Flask(name, instance_path=folder)
                app.testing = True
                app.config['RATELIMIT_ENABLED'] = False
                return app

            with patch.dict(sys.modules, {'config': None}), patch.dict(os.environ, {'DISABLE_INTERNAL_PASSWORD_SCHEDULER':'true'}, clear=True), \
                    patch('flask.Flask', new_app), patch('logging.FileHandler', return_value=logging.NullHandler()):
                sys.modules.pop('app', None)
                p = importlib.import_module('app')
                with p.app.app_context():
                    try:
                        client = p.app.test_client()
                        self.assertTrue(client.get('/api/admin/check').json['setup_required'])
                        self.assertFalse(p.runtime()['DOMAIN_DEFAULT_CC_EMAIL'])
                        self.assertFalse(p.runtime()['VPN_URL'])
                        self.assertEqual(p.employee_rule()['prefix'], 'emp')
                        data = dict(username='first-admin', password='only-a-fixture', code='wrong')
                        self.assertEqual(client.post('/api/admin/initialize', json=data).status_code, 403)
                        data['code'] = p.setup_signer().dumps('setup')
                        self.assertTrue(client.post('/api/admin/initialize', json=data).json['success'])
                        self.assertTrue(client.get('/api/admin/check').json['needs_ad'])
                        self.assertEqual(client.post('/api/admin/initialize', json=data).status_code, 403)
                        self.assertTrue(client.get('/api/admin/settings/enterprise').json['success'])
                        self.assertTrue(client.get('/api/admin/settings').json['success'])
                    finally:
                        p.db.session.remove()
                        p.db.engine.dispose()


if __name__ == '__main__':
    unittest.main()
