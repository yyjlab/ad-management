from io import BytesIO
import unittest
import uuid
from unittest.mock import patch

import ldap3
from openpyxl import Workbook, load_workbook

import ad_profiles as profiles
import test_domain_password_policy as domain_tests


OU = 'OU=Staff,DC=example,DC=test'
API = '/api/admin/ad-users/profile-import/'
CHECK = '/api/admin/ad-users/profile-check'


def excel(rows):
    book = Workbook()
    for values in rows:
        book.active.append(values)
    output = BytesIO()
    book.save(output)
    return output.getvalue()


class ProfileImportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        domain_tests.DomainPasswordPolicyTests.setUpClass.__func__(cls)

    def setUp(self):
        domain_tests.DomainPasswordPolicyTests.setUp(self)
        self.config = patch.dict(self.platform.app.config, AD_USER_OU=OU, AD_BASE_DN='DC=example,DC=test')
        self.config.start()
        self.addCleanup(self.config.stop)
        self.ad = ldap3.Connection(ldap3.Server('mock.test', get_info=ldap3.NONE), client_strategy=ldap3.MOCK_SYNC)
        self.add_user('IT01', description='张三', info='备注：保留', department='IT')
        self.add_user('IT02', description='待分配', logonCount='1', mail='taken@example.test')
        self.add_user('IT03', description='预建待分配')
        self.add_user('IT04', description='Admin', adminCount=1)
        self.add_user('IT05', userAccountControl=514)
        self.add_user('IT06', description='李四', manager='CN=IT01,' + OU)
        self.add_user('IT07', description='=test')
        self.ad.bind()
        self.get_connection.side_effect = self.connection
        self.headers = {'X-CSRF-Token':self.client.get(CHECK).json['csrf']}
        modifier = patch.object(self.ad, 'modify', wraps=self.ad.modify)
        self.modify = modifier.start()
        self.addCleanup(modifier.stop)

    def add_user(self, account, **extra):
        attrs = {'sAMAccountName':account, 'objectClass':['user'], 'objectCategory':'person',
                 'distinguishedName':'CN=' + account + ',' + OU,
                 'userAccountControl':512, 'objectGUID':uuid.uuid4().bytes_le, **extra}
        self.ad.strategy.add_entry('CN=' + account + ',' + OU, attrs)

    def connection(self):
        self.ad.bind()
        return self.ad

    def preview(self, data):
        args = {'data':data, 'content_type':'application/octet-stream'} if isinstance(data, bytes) else {'json':data}
        return self.client.post(API + 'preview', headers=self.headers, **args)

    def apply(self, rows):
        return self.client.post(API + 'apply', headers=self.headers,
                                json={'tokens':[r['token'] for r in rows], 'confirm_text':'确认补全'})

    def read(self, account):
        conn = self.connection()
        entry, = self.platform.employee_entries(conn, OU, account)
        return entry.entry_raw_attributes

    def test_download_and_roundtrip(self):
        response = self.client.get(API + 'template')
        self.assertEqual(response.status_code, 200)
        sheet = load_workbook(BytesIO(response.data)).active
        self.assertEqual(tuple(c.value for c in sheet[1]), tuple(profiles.COLUMNS.values()))
        exported = {row[0].value:row for row in list(sheet.rows)[1:]}
        self.assertNotIn('IT03', exported)
        self.assertNotIn('IT04', exported)
        self.assertNotIn('IT05', exported)
        self.assertEqual(exported['IT01'][2].value, 'IT')
        self.assertEqual(exported['IT07'][1].data_type, 's')
        self.assertEqual(exported['IT07'][1].value, '=test')
        self.assertEqual(self.preview(response.data).status_code, 200)
        self.modify.assert_not_called()

    def test_excel_only_missing_fields_notes_and_no_replay(self):
        data = excel([['部门','姓名','工号','邮箱','直属领导','其他'], ['销售','张三','it01','a@example.test','王五','忽略'],
                      ['', '赵六','IT02','','','']])
        response = self.preview(data)
        rows = response.json['rows']
        self.assertEqual(rows[0]['changes'], {'email':'a@example.test', 'manager':'王五'})
        self.assertEqual(rows[1]['changes'], {'name':'赵六'})
        self.modify.assert_not_called()
        result = self.apply(rows)
        self.assertEqual([r['status'] for r in result.json['results']], ['success','success'], result.json)
        self.assertEqual(self.read('IT01')['info'], ['直属领导：王五；备注：保留'.encode()])
        self.assertEqual(self.read('IT01')['department'], [b'IT'])
        self.assertEqual(self.read('IT02')['description'], ['赵六'.encode()])
        self.assertEqual(self.read('IT02')['mail'], [b'taken@example.test'])
        self.assertEqual(self.apply(rows).json['results'][0]['status'], 'skipped')
        self.assertEqual(self.modify.call_count, 2)
        self.assertEqual(self.platform.AdminActionLog.query.filter_by(action='批量补全员工资料').count(), 2)
        logs = self.client.get('/api/admin/logs', query_string={
            'target':response.json['batch'], 'action':'批量补全员工资料'}).json['logs']['admin']
        self.assertEqual({r['target_employee_id'] for r in logs}, {'IT01', 'IT02'})
        log = next(r for r in logs if r['target_employee_id'] == 'IT01')
        self.assertIn(dict(label='直属领导', before='', after='王五'), log['changes'])
        self.assertNotIn('备注：保留', str(log['changes']))

    def test_user_change_history_records_old_values_and_blank_fields(self):
        data = dict(employee_id='IT01', full_name='张三', department='', email='staff@example.test', manager='主管')
        result = self.client.post('/api/admin/update_user', json=data)
        self.assertTrue(result.json['success'], result.json)
        items = self.client.get('/api/admin/logs', query_string={'action':'变更对比'}).json['logs']['admin']
        self.assertEqual(items[0]['changes'], [dict(label='部门', before='IT', after=''),
                                             dict(label='邮箱', before='', after='staff@example.test'),
                                             dict(label='直属领导', before='', after='主管')])

    def test_clipboard_bad_rows_do_not_get_tokens(self):
        response = self.preview({'text':'工号\t邮箱\nIT02\ta@example.test\nit02\tb@example.test\n'
                                'IT01\ttaken@example.test\nit06\tbad\nIT03\tc@example.test\n'
                                'IT04\td@example.test\nIT05\te@example.test\nmissing\tf@example.test'})
        rows = response.json['rows']
        self.assertEqual([r['status'] for r in rows], ['invalid']*4 + ['skipped']*3 + ['invalid'])
        self.assertFalse(any('token' in r for r in rows))
        self.modify.assert_not_called()

    def test_fill_selection_preserves_existing_manager(self):
        rows = self.preview({'accounts':['IT01','IT06'], 'department':'采购', 'manager':'张总'}).json['rows']
        self.assertEqual(rows[0]['changes'], {'manager':'张总'})
        self.assertEqual(rows[1]['changes'], {'department':'采购'})
        self.assertTrue(all(r['status']=='success' for r in self.apply(rows).json['results']))
        self.assertNotIn('info', self.modify.call_args_list[1].args[1])
        self.assertEqual(self.read('IT06')['manager'], [('CN=IT01,' + OU).encode()])

    def test_stale_preview_and_account_replacement(self):
        rows = self.preview({'text':'工号\t部门\nIT02\t采购\nIT06\t采购'}).json['rows']
        self.ad.strategy.entries['CN=IT02,' + OU]['department'] = [b'Sales']
        self.ad.strategy.entries['CN=IT06,' + OU]['objectGUID'] = [uuid.uuid4().bytes_le]
        self.assertEqual([r['status'] for r in self.apply(rows).json['results']], ['skipped','skipped'])
        self.modify.assert_not_called()

    def test_reject_bad_files_formulas_and_wrong_names(self):
        for content in (b'not a workbook', excel([['姓名','部门'],['张三','IT']]),
                        excel([['工号','邮箱','企业邮箱']]), {'text':'工号\t姓名\n'}):
            self.assertEqual(self.preview(content).status_code, 400)
        rows = self.preview(excel([['工号','姓名','部门'],['IT01','错误姓名','销售'],['IT06','','=1+2']])).json['rows']
        self.assertTrue(all(r['status']=='invalid' for r in rows))
        self.modify.assert_not_called()

    def test_csrf_permission_and_preview_validation(self):
        self.assertEqual(self.client.post(API+'preview', json={}).status_code, 403)
        row, = self.preview({'text':'工号\t邮箱\nIT01\tnew@example.test'}).json['rows']
        self.assertEqual(self.apply([{'token':'invalid'}]).status_code, 409)
        self.user.role = 'admin'
        self.platform.db.session.commit()
        self.assertEqual(self.apply([row]).status_code, 403)
        self.assertEqual(self.client.get(API+'template').status_code, 403)
        self.modify.assert_not_called()

    def test_unknown_result_stops_and_is_logged(self):
        rows = self.preview({'text':'工号\t邮箱\nIT01\ta@example.test\nIT06\tb@example.test'}).json['rows']
        self.modify.side_effect = TimeoutError()
        result, = self.apply(rows).json['results']
        self.assertEqual(result['status'], 'unknown')
        self.modify.assert_called_once()
        self.assertIn('核实', self.platform.AdminActionLog.query.filter_by(action='批量补全员工资料').one().message)
