import importlib
import json
import logging
import re
from datetime import timedelta
import os
import sys
import types
import unittest
from unittest.mock import Mock, patch

import ldap3
import gitlab_accounts as gitlab
import computer_usage as usage


class ComputerAssociationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        config = types.ModuleType('config')
        config.Config = type('Config', (), {
            'TESTING': True, 'SQLALCHEMY_DATABASE_URI': 'sqlite://',
            'SQLALCHEMY_TRACK_MODIFICATIONS': False, 'RATELIMIT_ENABLED': False,
        })
        with patch.dict(sys.modules, {'config': config}), patch.dict(os.environ, {
            'FLASK_SECRET_KEY': 'isolated-test-session-key',
            'DISABLE_INTERNAL_PASSWORD_SCHEDULER': 'true',
        }), patch('logging.FileHandler', return_value=logging.NullHandler()):
            cls.platform = importlib.import_module('app')
        sys.modules['app'] = cls.platform

    def test_computer_and_employee_lookups_agree(self):
        cases = {
            'WFQ100665': 'wfq100665',
            'WFQ100665A': 'wfq100665',
            'WFQ100665b': 'wfq100665',
            'wfq100665-macosmini': 'wfq100665',
            'WFQ100665-MAC-MINI2': 'wfq100665',
            'WFQ100666-MAC': 'wfq100666',
            'WFQ1006650-MAC': '',
            'WFQ100665-': '',
            'WFQ100665-MAC-': '',
            'WFQ100665-MAC.local': '',
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(self.platform.computer_name_to_employee_id(name), expected)
                self.assertEqual(self.platform.computer_matches_employee(name, 'WFQ100665'),
                                 expected == 'wfq100665')
        self.assertTrue(self.platform.computer_matches_employee('LEGACY01A', 'legacy01'))
        self.assertFalse(self.platform.computer_matches_employee('LEGACY01-MAC', 'legacy01'))

    def test_configurable_rules(self):
        rule = dict(self.platform.DEFAULT_COMPUTER_RULE, prefix='IT', digits=4)
        parse = self.platform.computer_name_to_employee_id
        self.assertEqual(parse('it1234ABC', rule), 'it1234')
        self.assertEqual(parse('IT1234-MAC', rule), 'it1234')
        self.assertEqual(parse('IT12345', rule), '')
        self.assertEqual(parse('IT1234ABC', dict(rule, letters=False)), '')
        self.assertEqual(parse('IT1234-PC', dict(rule, hyphen=False)), '')
        self.assertEqual(parse('it1234', dict(rule, ignore_case=False)), '')
        self.assertEqual(parse('1234A', dict(rule, prefix='')), '1234')
        self.assertEqual(parse('Zhang.San', dict(rule, mode='exact')), 'zhang.san')
        self.assertFalse(self.platform.computer_matches_employee('IT1234A', 'IT1234', dict(rule, mode='exact')))

    def directory(self):
        conn = ldap3.Connection(ldap3.Server('ad.test', get_info=ldap3.NONE), client_strategy=ldap3.MOCK_SYNC)
        conn.strategy.add_entry('CN=Person,DC=example,DC=test', {
            'objectClass': ['user'], 'objectCategory': 'person', 'sAMAccountName': 'it1234',
            'description': '测试姓名'})
        conn.strategy.add_entry('CN=IT1234ABC,DC=example,DC=test', {
            'objectClass': ['computer'], 'objectCategory': 'computer', 'userAccountControl': 4096})
        conn.bind()
        return conn

    def client(self):
        p = self.platform
        with p.app.app_context():
            if not p.AdminUser.query.filter_by(username='association-admin').first():
                p.db.session.add(p.AdminUser(username='association-admin', password_hash='unused', role='super_admin'))
                p.db.session.commit()
        client = p.app.test_client()
        with client.session_transaction() as session:
            session.update(admin_logged_in=True, admin_username='association-admin', admin_role='super_admin')
        return client

    def test_employee_profile_check_scopes_and_classifies_accounts(self):
        p = self.platform
        client = self.client()
        conn = self.directory()
        ou = 'OU=Staff,DC=example,DC=test'
        for account, details in {
            'new01': {'description':'预建待分配'},
            'new02': {'description':'待分配', 'logonCount':'1'},
            'it1235': {'description':'王五', 'department':'IT', 'mail':'bad', 'info':'备注：入职'},
            'it1236': {'description':'张三', 'department':'IT', 'mail':'test@example.com', 'info':'直属领导：李四；备注：test'},
            'it1237': {'description':'it1237', 'manager':'CN=Lead,' + ou}
        }.items():
            conn.strategy.add_entry('CN=' + account + ',' + ou, {
                'objectClass':['user'], 'objectCategory':'person', 'sAMAccountName':account, **details})
        with patch.dict(p.app.config, AD_USER_OU=ou), patch.object(p, 'get_ad_connection', return_value=conn), \
                patch.object(conn, 'modify') as write:
            result = client.get('/api/admin/ad-users/profile-check')
            self.assertTrue(result.json['success'], result.json)
            self.assertEqual(result.headers['Cache-Control'], 'no-store')
            rows = {r['account']:r for r in result.json['rows']}
            self.assertNotIn('it1234', rows)
            self.assertTrue(rows['new01']['unassigned'])
            self.assertFalse(rows['new02']['unassigned'])
            self.assertIn('name', rows['new02']['missing'])
            self.assertEqual(rows['it1235']['missing'], ['manager', 'email'])
            self.assertEqual(rows['it1236']['missing'], [])
            self.assertEqual(rows['it1236']['manager'], '李四')
            self.assertEqual(rows['it1237']['manager'], 'Lead')
            self.assertIn('name', rows['it1237']['missing'])
            write.assert_not_called()

    def test_profile_check_requires_edit_access(self):
        p = self.platform
        client = self.client()
        with patch.object(p, 'has_permission', side_effect=lambda perm: perm == 'view_user'), \
                patch.object(p, 'get_ad_connection') as bind:
            self.assertFalse(client.get('/api/admin/ad-users/profile-check').json['success'])
            bind.assert_not_called()

    def test_name_lookup_list_preview_and_detail(self):
        p = self.platform
        client = self.client()
        rule = dict(p.DEFAULT_COMPUTER_RULE, prefix='IT', digits=4)
        with patch.dict(p.app.config, AD_BASE_DN='DC=example,DC=test'), patch.object(p, 'get_ad_connection', self.directory):
            test = client.post('/api/admin/settings/computer-rule/test', json={'name':'IT1234ABC','rule':rule})
            self.assertIn('测试姓名', test.json['message'])
            self.assertNotEqual(client.get('/api/admin/settings').json['settings']['computer_rule'], rule)
            self.assertTrue(client.post('/api/admin/settings', json={'computer_rule':rule, 'confirm_text':'YES'}).json['success'])
            try:
                detail = client.post('/api/admin/computers/search', json={'name':'IT1234ABC'}).json
                self.assertTrue(detail['success'], detail)
                self.assertEqual(detail['computer']['matched_name'], '测试姓名')
                result = client.get('/api/admin/computers/stats').json
                self.assertTrue(result['success'], result)
                self.assertEqual(result['stats']['never_login_computers'][0]['matched_name'], '测试姓名')
                lookup = client.post('/api/admin/search', json={'query':'it1234', 'exact_account':True}).json
                self.assertTrue(lookup['success'], lookup)
                self.assertEqual(lookup['user']['computers'][0]['name'], 'IT1234ABC')
            finally:
                client.post('/api/admin/settings', json={'computer_rule':p.DEFAULT_COMPUTER_RULE, 'confirm_text':'YES'})

    def test_gitlab_settings_sync_and_failure(self):
        p = self.platform
        client = self.client()
        endpoint = '/api/admin/settings/gitlab'
        payload = dict(url='https://gitlab.example.com/api/v4/', token='test-secret', confirm_text='YES', action='save')
        users = [dict(username='git-name', identities=[dict(provider='ldapmain', extern_uid='cn=person,dc=example,dc=test')],
                      current_sign_in_at='2026-12-12T12:00:00Z', last_sign_in_at='2026-01-01T00:00:00Z'),
                 dict(username='it1234', identities=[], current_sign_in_at=None)]
        with patch.dict(p.app.config, AD_BASE_DN='DC=example,DC=test'), patch.object(p, 'get_ad_connection', self.directory), \
                patch.object(gitlab, 'fetch_users', return_value=users) as api:
            self.assertFalse(client.get('/api/admin/gitlab').json['configured'])
            self.assertTrue(client.post(endpoint, json=dict(payload, action='test')).json['success'])
            self.assertFalse(client.get('/api/admin/gitlab').json['configured'])
            result = client.post(endpoint, json=payload).json
            self.assertEqual(result['url'], 'https://gitlab.example.com')
            self.assertNotIn(b'test-secret', client.get('/api/admin/settings').data)
            with p.app.app_context():
                self.assertNotIn('test-secret', p.GitLabConnection.query.one().token)
            snapshot = client.get('/api/admin/gitlab').json
            self.assertFalse(snapshot['error'], snapshot)
            self.assertEqual(snapshot['rows'][0]['name'], '测试姓名')
            self.assertEqual(snapshot['rows'][0]['login'], users[0]['current_sign_in_at'])
            self.assertFalse(snapshot['rows'][1]['account'])
            self.assertFalse(client.post(endpoint, json=dict(payload, url='https://other.example.com', token='')).json['success'])
            with p.app.app_context():
                api.reset_mock()
                p.sync_gitlab()
                api.assert_not_called()
            api.side_effect = gitlab.GitLabError('测试连接失败')
            failed = client.post('/api/admin/gitlab', json={}).json
            self.assertEqual(failed['error'], '测试连接失败')
            self.assertEqual(failed['rows'], snapshot['rows'])
            self.assertTrue(client.post(endpoint, json=dict(action='remove', confirm_text='YES')).json['success'])
            self.assertFalse(client.get('/api/admin/gitlab').json['configured'])

    def test_gitlab_config_rejects_unprivileged_users(self):
        client = self.client()
        with patch.object(self.platform, 'has_permission', return_value=False), patch.object(gitlab, 'fetch_users') as api:
            self.assertFalse(client.post('/api/admin/settings/gitlab', json={'action':'test'}).json['success'])
            self.assertFalse(client.get('/api/admin/gitlab').json['success'])
            api.assert_not_called()

    def test_gitlab_api_pagination_and_read_permissions(self):
        url = 'https://gitlab.example.com'
        user = dict(username='tester', identities=[], current_sign_in_at=None)
        def page(row, next_page):
            response = Mock(status=200)
            response.read.return_value = json.dumps([row]).encode()
            response.getheader.return_value = next_page
            return response
        with patch('http.client.HTTPSConnection') as http:
            http.return_value.getresponse.side_effect = [page(user, '2'), page(dict(user, username='other'), ''),
                                                          page(dict(username='limited'), ''), Mock(status=302)]
            self.assertEqual(len(gitlab.fetch_users(url, 'test')), 2)
            with self.assertRaises(gitlab.GitLabError):
                gitlab.fetch_users(url, 'test')
            with self.assertRaises(gitlab.GitLabError):
                gitlab.fetch_users(url, 'test')
            self.assertEqual(http.return_value.request.call_count, 4)

    def test_related_computers_includes_a_mac_even_without_logon_or_os_data(self):
        base = 'DC=example,DC=test'
        server = ldap3.Server('ad.test', get_info=ldap3.NONE)
        conn = ldap3.Connection(server, client_strategy=ldap3.MOCK_SYNC, read_only=True)
        names = ('WFQ100665', 'WFQ100665A', 'WFQ100665-MACOSMINI', 'WFQ1006650-MAC', 'WFQ100666-MAC')
        for name in names:
            conn.strategy.add_entry(f'CN={name},{base}', {
                'objectClass': ['computer'], 'objectCategory': 'computer', 'userAccountControl': 4096,
            })
        conn.bind()
        with patch.dict(self.platform.app.config, {'AD_BASE_DN': base, 'AD_COMPUTER_OU': ''}):
            computers = self.platform.get_related_computers(conn, 'wfq100665')
        self.assertCountEqual([computer['name'] for computer in computers], names[:3])


class ComputerUsageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ComputerAssociationTests.setUpClass.__func__(cls)

    def setUp(self):
        p = self.platform
        ctx = p.app.app_context()
        ctx.push()
        self.addCleanup(ctx.pop)
        self.enterContext(patch.dict(p.app.config, AD_BASE_DN='DC=example,DC=test'))
        self.enterContext(patch.object(p, 'get_ad_connection', self.directory))
        self.client = ComputerAssociationTests.client(self)
        self.addCleanup(self.clean)
        self.settings = dict(usage.defaults('DC=example,DC=test'), enabled=True, url='https://ad.example.test',
                             computer='IT1234ABC', username='it1234')
        self.payload = dict(username='IT1234', computer='it1234abc', domain='EXAMPLE', serial='S1')

    def clean(self):
        p = self.platform
        p.db.session.rollback()
        for model in [p.ComputerUseDay, p.ComputerCheckin, p.GitLabConnection, p.account_notice_models[2]]:
            model.query.delete()
        p.SystemSetting.query.filter_by(key='computer_usage').delete()
        p.db.session.commit()

    def directory(self):
        conn = ComputerAssociationTests.directory(self)
        conn.modify('CN=Person,DC=example,DC=test', {
            'mail': [(ldap3.MODIFY_REPLACE, ['user@example.test'])],
            'userAccountControl': [(ldap3.MODIFY_REPLACE, [512])]})
        return conn

    def enable(self):
        result = self.client.post('/api/admin/settings/checkin', json={'settings': self.settings, 'confirm_text':'YES'})
        self.assertTrue(result.json['success'], result.json)
        script = self.client.post('/api/admin/settings/checkin/script', json={'settings':result.json['settings']})
        self.assertEqual(script.status_code, 200)
        source = script.data.decode('utf-8-sig')
        self.assertNotIn('@@', source)
        self.assertIn('https://ad.example.test/api/client/computer_checkin', source)
        self.assertNotIn(self.platform.app.secret_key, source)
        self.token = re.search(r"'X-Checkin-Token' = '([0-9a-f]+)'", source)[1]
        return source

    def report(self, days_ago=0, **fields):
        when = self.platform.local_now().replace(hour=12) - timedelta(days=days_ago)
        with patch.object(self.platform, 'local_now', return_value=when):
            return self.client.post(usage.PATH, headers={'X-Checkin-Token':self.token}, json=dict(self.payload, **fields))

    def test_scope_and_day_deduplication(self):
        self.assertEqual(self.client.post(usage.PATH, json=self.payload).status_code, 403)
        self.assertIn("$target = 'IT1234ABC'", self.enable())
        self.assertEqual(self.report(domain='OTHER').status_code, 403)
        self.assertEqual(self.report(username='other').status_code, 403)
        self.assertEqual(self.report(computer='OTHER').status_code, 403)
        self.assertEqual(self.client.post(usage.PATH, json=self.payload).status_code, 403)
        for day in [0, 0, 0, 1, 35]:
            self.assertEqual(self.report(day).status_code, 200)
        p = self.platform
        self.assertEqual(p.ComputerUseDay.query.count(), 3)
        self.assertEqual(p.ComputerCheckin.query.one().checkin_count, 5)
        s = p.usage_report({'it1234':'员工'})['summary']['IT1234ABC']
        self.assertIsNone(s['owner'])
        self.assertEqual(s['people'][0]['days'], 2)
        old = self.token
        self.settings['scope'] = 'domain'
        self.enable()
        self.token = old
        self.assertEqual(self.report().status_code, 403)

    def test_conflicts_and_mixed_serials(self):
        self.settings.update(scope='domain', exclude='admin,administrator')
        self.enable()
        for day in range(4):
            self.report(day)
            self.report(day, username='admin')
        def summary():
            return self.platform.usage_report({'it1234':'张三','other':'李四'})['summary']['IT1234ABC']
        self.assertEqual(usage.status(summary(), 'IT1234'), '一致')
        self.assertEqual(usage.status(summary(), 'other'), '使用人不一致')
        for day in range(3):
            self.report(day, username='other')
        self.assertIsNone(summary()['owner'])
        self.report(4, serial='S2')
        self.assertIn('序列号', summary()['reason'])

    def test_panorama_only_links_successful_employee_notices(self):
        p = self.platform
        self.enable()
        self.report()
        p.db.session.add(p.GitLabConnection(id=1, url='https://gitlab.example.test', token='fake',
            accounts=[dict(account='IT1234', username='dev'), dict(account='other', username='other')]))
        for mode, status, account in [('employee','submitted','real'),('test','submitted','test'),('employee','failed','failed')]:
            snapshot = json.dumps(dict(template_id=p.VPN_TEMPLATE_ID, employee_id='it1234', account=account,
                                       notes='not for display'))
            p.db.session.add(p.account_notice_models[2](id=account, operator='admin', request_key=account,
                fingerprint='x', subject='vpn', snapshot=snapshot, mode=mode, status=status, to_email='a@example.test'))
        p.db.session.commit()
        response = self.client.post('/api/admin/search', json={'query':'it1234'})
        panel = response.json['user']['panorama']
        self.assertEqual(panel['reported'][0]['days'], 1)
        self.assertEqual(panel['vpn_notice']['account'], 'real')
        self.assertNotIn('not for display', str(panel))
        self.assertEqual([r['username'] for r in panel['gitlab']['rows']], ['dev'])
        with patch.object(p, 'current_admin_user', return_value=types.SimpleNamespace(role='readonly', permissions='view_user')):
            self.assertEqual(p.account_panorama('it1234'), {})

    def test_manual_notice_rechecks_owner_and_recipient(self):
        self.enable()
        for day in range(3):
            self.report(day)
        stats = self.client.get('/api/admin/computers/stats').json['stats']
        self.assertEqual(stats['never_login_computers'][0]['usage_status'], '命名异常')
        path = '/api/admin/computers/naming-notice'
        payload = dict(computer='IT1234ABC', account='it1234', action='preview')
        with patch.object(self.platform, 'send_email', return_value=True) as smtp:
            self.assertEqual(self.client.post(path, json=dict(payload, account='other')).status_code, 409)
            preview = self.client.post(path, json=payload).json
            self.assertTrue(preview['success'], preview)
            smtp.assert_not_called()
            payload.update(action='send', confirm_text='YES', ticket=preview['ticket'], email='wrong@example.test')
            self.assertTrue(self.client.post(path, json=payload).json['success'])
            self.assertEqual(self.client.post(path, json=payload).status_code, 409)
            self.assertEqual(smtp.call_count, 1)
            self.assertEqual(smtp.call_args.args[0], 'user@example.test')

    def test_admin_only_script_and_invalid_config(self):
        with self.assertRaises(ValueError):
            usage.validate(dict(self.settings, username=''))
        with self.assertRaises(ValueError):
            usage.validate(dict(self.settings, url="https://example.test/'bad"))
        self.enable()
        with patch.object(self.platform, 'is_super_admin_user', return_value=False):
            self.assertEqual(self.client.post('/api/admin/settings/checkin/script', json={}).status_code, 403)
            self.assertEqual(self.client.post('/api/admin/settings/checkin', json={}).status_code, 403)
            self.assertEqual(self.client.post('/api/admin/computers/naming-notice', json={}).status_code, 403)


if __name__ == '__main__':
    unittest.main()
