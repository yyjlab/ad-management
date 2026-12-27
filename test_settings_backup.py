import json
import base64
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding

import test_platform_settings as fixtures


class SettingsBackupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.PlatformSettingsTests.setUpClass.__func__(cls)

    def setUp(self):
        fixtures.PlatformSettingsTests.setUp(self)
        self.password = 'isolated backup fixture'
        self.base = '/api/admin/backup/'
        self.csrf = {'X-CSRF-Token': self.client.get('/api/admin/check').json['backup_csrf']}
        self.bind = self.enterContext(patch.object(self.p, 'get_ad_connection', side_effect=AssertionError))
        self.probe = self.enterContext(patch('platform_settings.probe', side_effect=AssertionError))

    def request(self, action, content='', **overrides):
        body = dict(password=self.password, content=content, confirm_text='YES')
        return self.client.post(self.base + action, json=dict(body, **overrides), headers=self.csrf)

    def export(self):
        result = self.request('export')
        self.assertEqual(result.status_code, 200, result.text[:100])
        self.assertEqual(result.mimetype, 'application/octet-stream')
        self.assertIn('no-store', result.headers['Cache-Control'])
        return result.text

    def test_cross_server_with_different_key(self):
        p = self.p
        url, token = 'https://gitlab.example.test', 'fake-test-access-token'
        encrypted = p.gitlab.token_cipher(p.app.secret_key, url).encrypt(token.encode()).decode()
        p.db.session.add(p.GitLabConnection(id=1, url=url, token=encrypted))
        p.set_setting('ad_purge_domain', 'not-portable')
        p.db.session.commit()
        file = self.export()
        self.assertNotEqual(file, self.export())
        for value in (token, 'mock-bind-only', 'mock-smtp-only', url, self.password, 'wfq.com', '自定义公司'):
            self.assertNotIn(value, file)
        # Clean target database, its own Flask key and its own administrator.
        p.db.session.remove()
        p.db.drop_all()
        with patch.dict(p.app.config, SECRET_KEY='different-fixture-key', LEGACY_INSTALL=False,
                        AD_BASE_DN='', AD_USER_OU='', AD_SERVER='', AD_BIND_USER='', AD_BIND_PASSWORD='',
                        MAIL_SERVER='', MAIL_PASSWORD='', MAIL_USERNAME=''):
            p.ensure_database_tables()
            p.db.session.add(p.AdminUser(username='target-admin', password_hash='local', role='super_admin'))
            p.set_setting('employee_id_sequence_last_issued', 102499)
            p.db.session.commit()
            self.client = p.app.test_client()
            with self.client.session_transaction() as session:
                session.update(admin_logged_in=True, admin_username='target-admin', admin_role='super_admin')
            self.csrf = {'X-CSRF-Token': self.client.get('/api/admin/check').json['backup_csrf']}
            self.assertEqual(self.request('restore', file).status_code, 409)
            preview = self.request('preview', file)
            self.assertTrue(preview.json['success'], preview.json)
            self.assertEqual(preview.json['company'], '自定义公司')
            self.assertTrue(preview.json['gitlab'])
            self.assertNotIn(token, preview.text)
            self.assertNotIn('mock-bind-only', preview.text)
            self.assertEqual(p.runtime()['AD_SERVER'], '')
            saved = self.request('restore', file)
            self.assertTrue(saved.json['success'], saved.json)
            self.assertEqual(p.runtime()['AD_BIND_PASSWORD'], 'mock-bind-only')
            self.assertEqual(p.runtime()['MAIL_PASSWORD'], 'mock-smtp-only')
            self.assertEqual(p.runtime()['EMPLOYEE_PREFIX'], 'wfq')
            self.assertEqual(p.get_setting('company_name', ''), '自定义公司')
            self.assertEqual(p.get_setting('employee_id_sequence_last_issued', ''), '102499')
            self.assertIsNone(p.get_setting('ad_purge_domain', None))
            self.assertEqual(p.AdminUser.query.one().username, 'target-admin')
            target = p.GitLabConnection.query.one()
            self.assertNotEqual(target.token, encrypted)
            self.assertEqual(p.gitlab.resolve_token(p.app.secret_key, url, '', target), token)
            self.assertNotIn('mock-', str([row.message for row in p.AdminActionLog.query.all()]))
            items = p.AdminActionChange.query.one().items
            self.assertIn(dict(label='绑定密码', hidden=True), items)
            self.assertIn(dict(label='GitLab 令牌', hidden=True), items)
            self.assertNotIn('mock-', str(items))
            self.assertNotIn(token, str(items))
            self.bind.assert_not_called()
            self.probe.assert_not_called()

    def test_ca_is_relocated_without_using_source_path_or_contacting_ad(self):
        p = self.p
        key = Ed25519PrivateKey.generate()
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'Test CA')])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1).not_valid_before(now)
                .not_valid_after(now + timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(key, None))
        with tempfile.TemporaryDirectory() as source, patch.object(p.app, 'instance_path', source):
            values = p.runtime().copy()
            with p.enterprise.uploaded_ca(values, base64.b64encode(cert.public_bytes(Encoding.DER)).decode(), False):
                pass
            file = p.backups.encrypt(p.backups.capture(values, p.backup_system_values(), None, 'test'), self.password)
            self.assertNotIn(p.enterprise.CERT, p.backups.read(file, self.password)['sections']['ad'])
        with tempfile.TemporaryDirectory() as target, patch.object(p.app, 'instance_path', target):
            self.assertTrue(self.request('preview', file).json['certificate'])
            self.assertFalse(list(Path(target).iterdir()))
            self.assertTrue(self.request('restore', file).json['success'])
            path = Path(p.runtime()[p.enterprise.CERT])
            self.assertEqual(path.parent, Path(target) / 'ad-ca')
            self.assertEqual(path.read_bytes(), cert.public_bytes(Encoding.PEM))
            ca = p.health.certificate_result(path, ca=True)
            self.assertEqual(ca['status'], 'warn')
            self.assertNotIn(target, ca['detail'])
            self.bind.assert_not_called()

    def test_nested_settings_restore_only_validated_keys(self):
        p = self.p
        rule = dict(p.computer_rule(), extra='unrecognized')
        file = json.dumps(dict(settings=[dict(key='computer_match_rule', value=json.dumps(rule))]))
        self.assertTrue(self.request('preview', file).json['success'])
        self.assertTrue(self.request('restore', file).json['success'])
        self.assertNotIn('extra', json.loads(p.get_setting('computer_match_rule', '')))

    def test_export_refuses_settings_that_cannot_be_restored(self):
        self.p.set_setting('admin_session_minutes', '0')
        self.p.db.session.commit()
        response = self.request('export')
        self.assertEqual(response.status_code, 400)
        self.assertNotIn('Content-Disposition', response.headers)

    def test_corruption_password_and_confirmation(self):
        self.assertEqual(self.request('export', password='short').status_code, 400)
        file = self.export()
        self.assertFalse(self.request('preview', file, password='another password').json['success'])
        self.assertFalse(self.request('preview', file[:-8] + 'bad').json['success'])
        self.assertTrue(self.request('preview', file).json['success'])
        self.assertEqual(self.request('restore', file, confirm_text='').status_code, 409)
        self.assertEqual(self.request('restore', file).status_code, 409)

    def test_old_json_is_restricted_and_review_is_bound(self):
        p = self.p
        file = json.dumps({'backup': {'settings': [
            {'key':'company_name', 'value':'旧配置'}, {'key':'ad_purge_domain', 'value':'blocked'},
            {'key':'installation_complete', 'value':'yes'}, {'key':'client_checkin_token', 'value':'blocked'}
        ]}})
        preview = self.request('preview', file)
        self.assertEqual(preview.json['count'], 1)
        self.assertEqual(self.request('restore', file + ' ').status_code, 409)
        self.request('preview', file)
        p.set_setting('company_name', '已更新')
        p.db.session.commit()
        self.assertEqual(self.request('restore', file).status_code, 409)
        self.request('preview', file)
        self.assertTrue(self.request('restore', file).json['success'])
        self.assertEqual(p.get_setting('company_name', ''), '旧配置')
        self.assertNotEqual(p.get_setting('client_checkin_token', ''), 'blocked')
        self.assertFalse(p.get_setting('installation_complete', ''))
        self.assertFalse(p.get_setting('ad_purge_domain', ''))

    def test_change_during_backup_read_requires_fresh_preview(self):
        p = self.p
        file = json.dumps(dict(settings=[dict(key='company_name', value='来自备份')]))
        self.assertTrue(self.request('preview', file).json['success'])
        read = p.backups.read
        def concurrent_save(content, password):
            p.set_setting('company_name', '解密期间另存')
            p.db.session.commit()
            return read(content, password)
        with patch.object(p.backups, 'read', side_effect=concurrent_save):
            self.assertEqual(self.request('restore', file).status_code, 409)
        self.assertEqual(p.get_setting('company_name', ''), '解密期间另存')

    def test_reject_invalid_and_rollback_failed_commit(self):
        bad = json.dumps({'settings':[{'key':'admin_session_minutes', 'value':'0'}]})
        self.assertEqual(self.request('preview', bad).status_code, 400)
        file = json.dumps({'settings':[{'key':'company_name', 'value':'不应生效'}]})
        self.assertTrue(self.request('preview', file).json['success'])
        with patch.object(self.p, 'write_admin_action', side_effect=self.p.SQLAlchemyError()):
            self.assertEqual(self.request('restore', file).status_code, 500)
        self.assertEqual(self.p.get_setting('company_name',''), '自定义公司')

    def test_access_checks(self):
        self.assertEqual(self.client.get(self.base+'export').status_code, 405)
        self.assertEqual(self.client.post(self.base+'export', json={}).status_code, 403)
        user = self.p.AdminUser.query.one()
        user.role = 'readonly'
        self.p.db.session.commit()
        self.assertFalse(self.request('export').json['success'])
        self.assertFalse(self.request('restore').json['success'])
