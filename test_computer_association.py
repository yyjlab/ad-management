import importlib
import json
import logging
import os
import sys
import types
import unittest
from unittest.mock import Mock, patch

import ldap3
import gitlab_accounts as gitlab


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


if __name__ == '__main__':
    unittest.main()
