import json
import smtplib
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import system_health as health
import test_platform_settings as fixtures


class HealthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.PlatformSettingsTests.setUpClass.__func__(cls)

    def setUp(self):
        fixtures.PlatformSettingsTests.setUp(self)
        self.url = '/api/admin/health'
        self.probe = self.enterContext(patch('platform_settings.probe', return_value=None))
        self.robot = self.enterContext(patch('system_health.http.client.HTTPSConnection'))
        self.webhook = 'https://oapi.dingtalk.com/robot/send?access_token=isolated_test_token'

    def test_manual_guard_and_shared_report(self):
        p = self.p
        initial = self.client.get(self.url).json
        self.assertEqual(initial['items'], [])
        self.probe.assert_not_called()
        self.assertEqual(self.client.post(self.url).status_code, 403)
        headers = {'X-CSRF-Token': initial['csrf']}
        with patch.object(p.threading, 'Thread') as thread:
            self.assertEqual(self.client.post(self.url, headers=headers).status_code, 202)
            self.assertTrue(self.client.get(self.url).json['running'])
            self.client.post(self.url, headers=headers)
            thread.assert_called_once()
            run, = thread.call_args.kwargs['args']
        p.run_health_check(run)
        p.db.session.remove()
        result = self.client.get(self.url).json
        self.assertFalse(result['running'])
        self.assertFalse(result['message'])
        self.assertTrue(result['checked_at'])
        rows = {item['key']: item for item in result['items']}
        self.assertEqual(len(rows), 8)
        self.assertEqual(rows['database']['status'], 'ok')
        self.assertEqual(rows['mail']['status'], 'ok')
        self.assertEqual(rows['gitlab']['status'], 'skip')
        self.assertNotIn('mock-', str(result))
        self.assertEqual([call.args[0] for call in self.probe.call_args_list], ['ad', 'mail'])
        self.robot.assert_not_called()
        user = p.AdminUser.query.one()
        user.role = 'readonly'
        p.db.session.commit()
        self.assertFalse(self.client.get(self.url).json['csrf'])
        self.assertEqual(self.client.post(self.url, headers=headers).status_code, 403)

    def test_daily_lock_lease_and_stale_report(self):
        p = self.p
        day = p.local_now().date()
        run = p.claim_health_check(day)
        self.assertTrue(run)
        self.assertIsNone(p.claim_health_check())
        p.run_health_check(run, day)
        self.assertIsNone(p.claim_health_check(day))
        self.assertTrue(p.claim_health_check(day + timedelta(days=1)))
        report = p.db.session.get(p.HealthReport, 1)
        report.lease_until = p.utc_now() - timedelta(seconds=10)
        p.db.session.commit()
        self.assertIn('未完成', self.client.get(self.url).json['message'])
        self.assertTrue(p.claim_health_check())
        report.run = None
        report.lease_until = None
        report.checked_at = p.utc_now() - timedelta(hours=28)
        p.db.session.commit()
        self.assertIn('过期', self.client.get(self.url).json['message'])

    def test_failures_are_isolated_and_redacted(self):
        config = dict(self.p.runtime(), GPO_PASSWORD_POLICY_ENABLED=True, DINGTALK_LOGIN_ENABLED=True)
        self.probe.side_effect = [TimeoutError('mock-private'), smtplib.SMTPAuthenticationError(535, b'mock-private'), None]
        with patch.object(health.gitlab, 'resolve_token', return_value='fake'), patch.object(
                health.gitlab, 'fetch_users', side_effect=health.gitlab.GitLabError('mock-private')) as fetch:
            items = health.connections(config, self.probe, SimpleNamespace(url='https://example.test'))
            fetch.assert_called_once_with('https://example.test', 'fake', test=True)
        rows = {i['key']: i for i in items}
        self.assertEqual(rows['ad']['status'], 'error')
        self.assertEqual(rows['gpo']['status'], 'skip')
        self.assertEqual(rows['dingtalk']['status'], 'ok')
        self.assertEqual(rows['gitlab']['status'], 'error')
        self.assertIn('认证失败', rows['mail']['detail'])
        self.assertNotIn('mock-private', str(items))

    def test_reminder_uses_scheduled_run_not_number_of_emails(self):
        now = datetime(2026, 12, 28, 10)
        job = SimpleNamespace(run_date='2026-12-28', status='done', message='发送 0，跳过 0，失败 0')
        def status(latest=job, at=now):
            return health.reminder_result(at, True, '09:00', latest, None)['status']
        self.assertEqual(status(), 'ok')
        self.assertEqual(status(None), 'warn')
        job.message = '发送 0，跳过 0，失败 3'
        self.assertEqual(status(), 'warn')
        job.status = 'failed'
        self.assertEqual(status(), 'error')
        job.status = 'done'
        job.message = ''
        job.run_date = '2026-12-27'
        self.assertEqual(status(at=now.replace(hour=9, minute=15)), 'ok')
        self.assertEqual(status(), 'warn')
        self.assertEqual(health.reminder_result(now, False, '', None, None)['status'], 'skip')

    def test_certificate_expiry(self):
        now = datetime.now(timezone.utc)
        with patch.object(health.x509, 'load_der_x509_certificate') as load:
            cert = load.return_value
            cert.not_valid_before_utc = now - timedelta(days=60)
            for days, expected in [(90, 'ok'), (20, 'warn'), (-1, 'error')]:
                cert.not_valid_after_utc = now + timedelta(days=days)
                self.assertEqual(health.certificate_result(b'test')['status'], expected)

    def test_certificate_alerts_only_on_new_threshold(self):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        config = dict(self.p.runtime(), HEALTH_DINGTALK_ENABLED=True, HEALTH_DINGTALK_WEBHOOK=self.webhook)
        with patch.object(health.x509, 'load_der_x509_certificate') as load, patch.object(health, 'datetime') as clock, \
                patch.object(health, 'send_dingtalk') as send:
            cert = load.return_value
            cert.not_valid_before_utc = now - timedelta(days=100)
            cert.not_valid_after_utc = now + timedelta(days=30)
            key = ''
            for left in [31, 30, 29, 15, 14, 12, 7, 5, 3, 2, 1, 0, -1]:
                clock.now.return_value = cert.not_valid_after_utc - timedelta(days=left)
                item = health.certificate_result(b'test')
                self.assertIn('到期', item['detail'])
                key, failed = health.notify(config, [item], key)
                self.assertFalse(failed)
            self.assertEqual(send.call_count, 6)
            self.assertIn('已过期', send.call_args.args[1])

    def test_robot_config_notification_retry_dedup_and_backup(self):
        p = self.p
        fields = dict(HEALTH_DINGTALK_ENABLED=True, HEALTH_DINGTALK_WEBHOOK=self.webhook,
                      HEALTH_DINGTALK_SECRET='fake-signing-secret')
        save = fixtures.PlatformSettingsTests.post
        self.url = '/api/admin/settings/enterprise'
        self.assertEqual(save(self, 'health', dict(fields, HEALTH_DINGTALK_WEBHOOK='https://example.test')).status_code, 400)
        response = save(self, 'health', fields)
        self.assertTrue(response.json['success'], response.json)
        self.assertNotIn('isolated_test_token', response.text)
        self.assertNotIn('fake-signing-secret', response.text)
        self.robot.assert_not_called()
        config = p.runtime()
        payload = p.backups.capture(config, p.backup_system_values(), None, 'test')
        p.backups.validate(payload, p.validate_computer_rule)
        self.assertEqual(payload['sections'].pop('health'), fields)
        p.backups.validate(payload, p.validate_computer_rule)
        conn = self.robot.return_value
        reply = conn.getresponse.return_value
        reply.status = 200
        reply.read.return_value = b'{"errcode": 123}'
        rows = [health.row('mail', 'SMTP', 'error', '认证失败'), health.row('cert', 'AD 证书', 'warn', '剩余 20 天')]
        self.assertEqual(health.notify(config, rows, ''), ('', True))
        reply.read.return_value = b'{"errcode": 0}'
        key, failed = health.notify(config, rows, '')
        self.assertTrue(key)
        self.assertFalse(failed)
        self.assertIn('sign=', conn.request.call_args.args[1])
        msg = json.loads(conn.request.call_args.args[2])['text']['content']
        self.assertIn('SMTP', msg)
        self.assertIn('证书', msg)
        self.assertNotIn('isolated_test_token', msg)
        rows[1]['detail'] = '剩余 19 天'
        self.assertEqual(health.notify(config, rows, key), (key, False))
        self.assertEqual(health.notify(config, [], key), ('', False))
        self.assertEqual(conn.request.call_count, 2)
