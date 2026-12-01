import importlib
import logging
import os
import sys
import types
import unittest
from unittest.mock import patch

import ldap3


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
