import unittest
import uuid
from contextlib import nullcontext
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock, patch

import ldap3

import ad_recycle_bin as bin_ad
import test_domain_password_policy as domain_tests


BASE = 'DC=example,DC=test'
CONFIG = 'CN=Configuration,' + BASE
PARENT = 'OU=People,' + BASE
GUID = '01234567-89ab-cdef-0123-456789abcdef'
DELETED_DN = 'CN=Test\\0ADEL:' + GUID + ',CN=Deleted Objects,' + BASE
FEATURE = 'CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,' + CONFIG
API = '/api/admin/recycle-bin'


def entry(dn='', **attributes):
    def raw(values):
        return [v if isinstance(v, bytes) else str(v).encode()
                for v in (values if isinstance(values, list) else [values])]
    return SimpleNamespace(entry_dn=dn, entry_raw_attributes={k: raw(v) for k, v in attributes.items()})


def deleted(**overrides):
    attributes = {'objectGUID': uuid.UUID(GUID).bytes_le, 'objectClass': ['top', 'person', 'user'],
                  'isDeleted': 'TRUE', 'sAMAccountName': 'test01', 'msDS-LastKnownRDN': 'Test, One',
                  'lastKnownParent': PARENT, 'userAccountControl': 512, 'uSNChanged': 123,
                  'whenChanged': datetime.utcnow().strftime('%Y%m%d%H%M%S.0Z')}
    return entry(DELETED_DN, **{**attributes, **overrides})


class DirectoryTests(unittest.TestCase):
    def test_plain_ldap_uri_cannot_override_tls_before_bind(self):
        with patch.dict(bin_ad.os.environ, {'GPO_LDAP_SERVER':'ldap://dc.example.test', 'GPO_LDAP_CA_CERTS_FILE':''}), \
                patch.object(ldap3, 'Connection') as bind, self.assertRaisesRegex(bin_ad.RecycleError, '只支持 LDAPS'):
            with bin_ad.open_bin({}, None):
                self.fail('insecure bind')
        bind.assert_not_called()

    def directory(self, enabled=True, **lifetime):
        root = entry(defaultNamingContext=BASE, configurationNamingContext=CONFIG, dnsHostName='dc.example.test')
        partitions = entry(**{'msDS-EnabledFeature': FEATURE if enabled else []})
        self.responses = [[root], [partitions]]
        if enabled:
            self.responses.append([entry(**lifetime)])
        self.conn = Mock(response=[])

        def search(*args, **kwargs):
            rows = self.responses.pop(0)
            self.conn.result = {'result': rows if isinstance(rows, int) else 0}
            self.conn.entries = rows if isinstance(rows, list) else []
            if self.conn.entries and self.responses and kwargs.get('paged_size'):
                self.conn.result['controls'] = {bin_ad.PAGED: {'value': {'cookie': b'next'}}}

        self.conn.search.side_effect = search
        self.parent = entry(objectGUID=uuid.uuid4().bytes_le)
        return bin_ad.RecycleBin(self.conn, BASE, lambda name, os, parent: name.startswith('DC'))

    def test_disabled_bin_does_not_query_deleted_objects(self):
        directory = self.directory(enabled=False)
        self.assertFalse(directory.enabled)
        self.assertEqual(directory.list_deleted(), [])
        with self.assertRaises(bin_ad.RecycleError):
            directory.prepare(GUID)
        self.assertEqual(self.conn.search.call_count, 2)
        self.conn.modify.assert_not_called()

    def test_paging_and_supported_types(self):
        directory = self.directory(tombstoneLifetime=60, **{'msDS-DeletedObjectLifetime': 90})
        self.responses.extend([[deleted()], [deleted(objectClass=['user', 'computer'], sAMAccountName='PC01$')]])
        user, computer = directory.list_deleted()
        self.assertEqual((user['kind'], user['guid'], user['remaining']), ('user', GUID, 90))
        self.assertEqual((computer['kind'], computer['account']), ('computer', 'PC01'))
        self.assertEqual(self.conn.search.call_args.kwargs['paged_cookie'], b'next')
        self.assertEqual(self.conn.search.call_args.kwargs['controls'], [bin_ad.SHOW_DELETED])
        self.assertIn('(!(isRecycled=TRUE))', self.conn.search.call_args.args[1])

    def test_no_read_permission_is_not_an_empty_bin(self):
        directory = self.directory(tombstoneLifetime=60)
        self.assertEqual(directory.days, 60)
        self.responses.append(50)
        with self.assertRaisesRegex(bin_ad.RecycleError, '读取属性权限'):
            directory.list_deleted()

    def test_protected_unrecoverable_and_foreign_targets(self):
        for attrs in [{'adminCount':1}, {'isCriticalSystemObject':'TRUE'}, {'userAccountControl':8192},
                      {'lastKnownParent':'OU=Bad,DC=other,DC=test'}, {'isRecycled':'TRUE'},
                      {'objectClass':['user', 'computer'], 'msDS-LastKnownRDN':'DC02'},
                      {'objectClass':['user', 'msDS-ManagedServiceAccount']}, {'uSNChanged':''}]:
            with self.subTest(attrs=attrs):
                directory = self.directory()
                self.responses.append([deleted(**attrs)])
                with self.assertRaises(bin_ad.RecycleError):
                    directory.prepare(GUID)
                self.conn.modify.assert_not_called()

    def test_no_parent_conflicting_dn_or_login_stops_restore(self):
        for conflict in ('parent', 'dn', 'login'):
            with self.subTest(conflict=conflict):
                directory = self.directory()
                self.responses.extend([[deleted()], 32 if conflict == 'parent' else [self.parent],
                                       [entry()] if conflict == 'dn' else 32, [entry()]])
                with self.assertRaises(bin_ad.RecycleError):
                    directory.prepare(GUID)
                self.conn.modify.assert_not_called()

    def test_restore_is_one_modify_and_verifies_live_guid(self):
        directory = self.directory()
        self.responses.extend([[deleted(userPrincipalName='test@example.test')], [self.parent], 32, [],
                               [entry(objectGUID=uuid.UUID(GUID).bytes_le)]])
        row, dn, _ = directory.prepare(GUID)
        self.assertIn('userPrincipalName=test@example.test', self.conn.search.call_args.args[1])
        self.assertIn(r'(objectGUID=\67\45\23\01', self.conn.search.call_args_list[3].args[1])
        self.assertEqual(row['target'], r'CN=Test\, One,' + PARENT)
        self.conn.modify.assert_not_called()
        directory.restore(row, dn)
        self.conn.modify.assert_called_once_with(DELETED_DN, {
            'isDeleted': [(ldap3.MODIFY_DELETE, [])],
            'distinguishedName': [(ldap3.MODIFY_REPLACE, [row['target']])]}, controls=[bin_ad.SHOW_DELETED])
        self.assertEqual(self.conn.search.call_args.args[0], row['target'])

    def test_purge_targets_only_deleted_dn_and_verifies_recycled_guid(self):
        directory = self.directory()
        obj = deleted()
        self.responses.extend([[obj], [entry(objectGUID=uuid.UUID(GUID).bytes_le, isRecycled='TRUE')]])
        directory.purge(directory.describe(obj))
        self.conn.delete.assert_called_once_with(DELETED_DN, controls=[bin_ad.SHOW_DELETED])
        self.assertEqual(self.conn.search.call_args.kwargs['controls'], [bin_ad.SHOW_RECYCLED])
        self.conn.modify.assert_not_called()

    def test_never_purge_live_renamed_updated_or_protected_objects(self):
        for rows in [[], [deleted(isDeleted='FALSE')], [deleted(uSNChanged=125)], [deleted(adminCount=1)],
                     [deleted(isRecycled='TRUE')], [deleted(objectGUID=uuid.uuid4().bytes_le)],
                     [deleted(lastKnownParent='OU=Different,' + BASE)]]:
            with self.subTest(rows=rows):
                directory = self.directory()
                self.responses.append(rows)
                with self.assertRaises(bin_ad.RecycleError):
                    directory.purge(directory.describe(deleted()))
                self.conn.delete.assert_not_called()
        obj = deleted()
        obj.entry_dn = 'CN=Test,' + PARENT
        self.responses.append([obj])
        with self.assertRaises(bin_ad.RecycleError):
            directory.purge(directory.describe(obj))
        self.conn.delete.assert_not_called()

    def test_age_rechecked_and_missing_readback_is_not_success(self):
        directory = self.directory()
        for when in ('', datetime.utcnow().strftime('%Y%m%d%H%M%S.0Z')):
            obj = deleted(whenChanged=when)
            self.responses.append([obj])
            with self.assertRaises(bin_ad.RecycleError):
                directory.purge(directory.describe(obj), automatic=True)
            self.conn.delete.assert_not_called()
        obj = deleted(whenChanged='20200101000000.0Z')
        self.responses.extend([[obj], []])
        with self.assertRaises(bin_ad.Unconfirmed):
            directory.purge(directory.describe(obj), automatic=True)
        self.conn.delete.assert_called_once()

    def test_mismatch_and_connection_loss_are_not_success(self):
        directory = self.directory()
        row = directory.describe(deleted())
        self.responses.append([entry(objectGUID=uuid.uuid4().bytes_le)])
        with self.assertRaises(bin_ad.Unconfirmed):
            directory.restore(row, DELETED_DN)
        self.conn.modify.side_effect = TimeoutError()
        with self.assertRaises(bin_ad.Unconfirmed):
            directory.restore(row, DELETED_DN)
        self.assertEqual(self.conn.modify.call_count, 2)


class RecycleApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        domain_tests.DomainPasswordPolicyTests.setUpClass.__func__(cls)

    def setUp(self):
        domain_tests.DomainPasswordPolicyTests.setUp(self)
        settings = patch.dict(self.platform.app.config, {'AD_BASE_DN': BASE})
        settings.start()
        self.addCleanup(settings.stop)
        self.directory = Mock(enabled=True, days=90, dc='dc.example.test')
        self.version = 'version1'
        self.changed = datetime.utcnow()
        self.directory.list_deleted.side_effect = lambda: [self.row()]
        self.directory.prepare.side_effect = lambda guid: (self.row(), DELETED_DN, self.version)
        bind = patch.object(self.platform.recycle, 'open_bin', return_value=nullcontext(self.directory))
        self.bind = bind.start()
        self.addCleanup(bind.stop)

    def row(self):
        return dict(account='test01', guid=GUID, kind='user', changed=self.changed, target='CN=Test,' + PARENT,
                    blocked='', revision=self.version, name='Test')

    def preview(self):
        response = self.client.get(API)
        self.assertEqual(response.headers['Cache-Control'], 'no-store')
        self.headers = {'X-CSRF-Token': response.json['csrf']}
        preview = self.client.post(API + '/preview', json={'guid': GUID}, headers=self.headers)
        self.assertTrue(preview.json['success'], preview.json)
        self.directory.restore.assert_not_called()
        return {'guid': GUID, 'ticket':preview.json['ticket'], 'confirm_text':'YES'}

    def restore(self, body):
        return self.client.post(API + '/restore', json=body, headers=self.headers)

    def test_only_active_super_admin(self):
        self.user.role = 'admin'
        self.platform.db.session.commit()
        for path in ('', '/history', '/preview', '/restore'):
            method = self.client.get if path in ('', '/history') else self.client.post
            self.assertEqual(method(API + path).status_code, 403)
        self.bind.assert_not_called()

    def test_requires_session_preview_and_rechecks_directory(self):
        self.assertEqual(self.client.post(API + '/preview', json={'guid': GUID}).status_code, 403)
        data = self.preview()
        for updates in ({'target': 'CN=Other,' + BASE}, {'confirm_text': 'NO'}, {'guid':str(uuid.uuid4())},
                        {'ticket':'tampered'}):
            self.assertFalse(self.restore({**data, **updates}).json['success'])
        self.version = 'different'
        self.assertEqual(self.restore(data).status_code, 409)
        self.directory.restore.assert_not_called()

    def test_preview_expires(self):
        data = self.preview()
        signer = self.platform.URLSafeTimedSerializer(self.platform.app.secret_key, salt='ad-recycle-preview')
        proof = signer.loads(data['ticket'])
        # Backdate only this ticket, not the Flask session cookie.
        with patch.object(signer.signer, 'get_timestamp', return_value=1000000000):
            data['ticket'] = signer.dumps(proof)
        result = self.restore(data)
        self.assertEqual(result.status_code, 409)
        self.assertIn('已失效', result.json['message'])
        self.directory.restore.assert_not_called()

    def test_role_changed_during_final_check(self):
        data = self.preview()

        def demote(guid):
            self.user.role = 'readonly'
            self.platform.db.session.commit()
            return self.row(), DELETED_DN, self.version

        self.directory.prepare.side_effect = demote
        self.assertEqual(self.restore(data).status_code, 403)
        self.directory.restore.assert_not_called()
        self.directory.restore.assert_not_called()

    def test_writes_both_logs_and_rejects_replay(self):
        data = self.preview()
        response = self.restore(data)
        self.assertTrue(response.json['success'], response.json)
        self.assertEqual(self.restore(data).status_code, 409)
        self.directory.restore.assert_called_once()
        self.bind.reset_mock()
        record, = self.client.get(API + '/history').json['rows']
        self.bind.assert_not_called()
        self.assertEqual((record['guid'], record['status'], record['operator']), (GUID, 'success', self.user.username))
        self.assertEqual(self.platform.AdminActionLog.query.filter_by(action='恢复AD用户').count(), 1)

    def test_uncertain_outcome_and_rejected_write(self):
        self.directory.restore.side_effect = [bin_ad.Unconfirmed('待核实', 503), bin_ad.RecycleError('权限不足')]
        for status in ('unknown', 'failed'):
            self.directory.restore.reset_mock()
            response = self.restore(self.preview())
            self.assertFalse(response.json['success'])
            self.assertEqual(response.json['status'], status)
            self.directory.restore.assert_called_once()
            self.assertEqual(self.platform.AdRestoreRecord.query.filter_by(status=status).count(), 1)

    def test_only_unique_nearby_operator_is_displayed(self):
        p = self.platform
        for operator, expected in [('one', 'one'), ('two', '')]:
            p.db.session.add(p.AdminActionLog(action='删除账号', target_employee_id='test01',
                             admin_username=operator, message='ok', created_at=self.changed))
            p.db.session.commit()
            self.assertEqual(self.client.get(API).json['rows'][0]['operator'], expected)

    def policy(self, enabled):
        return self.client.post(API + '/auto-purge', headers=self.headers, json={
            'enabled': enabled, 'confirm_text':'开启30天清理' if enabled else '关闭30天清理'})

    def purge_preview(self, rows):
        self.headers = {'X-CSRF-Token': self.client.get(API).json['csrf']}
        return self.client.post(API + '/purge-preview', headers=self.headers, json={
            'kind':'user', 'targets':[dict(guid=r['guid'], revision=r['revision']) for r in rows]})

    def purge(self, data, confirm):
        return self.client.post(API + '/purge', headers=self.headers, json={
            'ticket':data['tickets'][0], 'confirm_text':confirm})

    def test_purge_authorization_and_single_confirmation(self):
        self.assertEqual(self.client.post(API + '/purge-preview', json={}).status_code, 403)
        preview = self.purge_preview([self.row()]).json
        self.assertEqual(preview['confirm'], 'test01')
        self.assertEqual(self.purge(preview, 'YES').status_code, 403)
        self.assertEqual(self.purge({'tickets':['invalid']}, 'test01').status_code, 409)
        self.directory.purge.assert_not_called()
        self.platform.set_setting('allow_delete_user', 'false')
        self.platform.db.session.commit()
        self.assertEqual(self.purge(preview, 'test01').status_code, 403)
        self.assertEqual(self.policy(True).status_code, 403)
        self.user.role = 'admin'
        self.platform.db.session.commit()
        self.assertEqual(self.purge(preview, 'test01').status_code, 403)
        self.directory.purge.assert_not_called()

    def test_batch_scoped_one_time_audited_and_excludes_later_additions(self):
        rows = [self.row(), dict(self.row(), account='test02', guid=str(uuid.uuid4()), revision='2')]
        self.directory.list_deleted.side_effect = lambda: [r.copy() for r in rows]
        data = self.purge_preview(rows).json
        self.assertEqual(data['confirm'], '永久删除 2')
        rows.append(dict(self.row(), guid=str(uuid.uuid4()), revision='3'))
        self.assertEqual(self.purge(data, '永久删除 3').status_code, 403)
        self.assertEqual(len(self.purge(data, data['confirm']).json['results']), 2)
        self.assertEqual(self.purge(data, data['confirm']).status_code, 409)
        self.assertEqual(self.directory.purge.call_count, 2)
        logs = self.client.get('/api/admin/logs', query_string={'action':'永久删除'}).json['logs']['admin']
        self.assertEqual([r['target_employee_id'] for r in logs], ['test02', 'test01'])
        self.assertTrue(all('回读确认' in r['message'] for r in logs))

    def test_no_implicit_retry_after_unknown_result(self):
        rows = [self.row(), dict(self.row(), account='test02', guid=str(uuid.uuid4()), revision='2')]
        self.directory.list_deleted.side_effect = lambda: [r.copy() for r in rows]
        self.directory.purge.side_effect = bin_ad.Unconfirmed('无法核实')
        data = self.purge_preview(rows).json
        result = self.purge(data, data['confirm'])
        self.assertEqual(result.status_code, 503)
        self.assertFalse(result.json['success'])
        self.assertEqual(result.json['results'][0]['status'], 'unknown')
        self.assertEqual(self.purge(self.purge_preview(rows).json, data['confirm']).status_code, 409)
        self.directory.purge.assert_called_once()

    def test_purge_rejects_mixed_or_stale_list(self):
        for overrides in [{'kind':'computer'}, {'revision':'2'}, {'blocked':'protected'}]:
            self.directory.list_deleted.side_effect = lambda: [dict(self.row(), **overrides)]
            self.assertEqual(self.purge_preview([self.row()]).status_code, 409)
        self.directory.purge.assert_not_called()

    def test_daily_cleanup_opt_in_once_per_day_skips_recent_and_protected(self):
        p = self.platform
        self.headers = {'X-CSRF-Token': self.client.get(API).json['csrf']}
        now = p.local_now()
        p.run_recycle_cleanup(now)
        self.directory.purge.assert_not_called()
        self.assertTrue(self.policy(True).json['success'])
        self.assertEqual(self.client.get(API).json['rows'][0]['remaining'], 30)
        self.assertEqual(p.recycle_list_rows([dict(self.row(), remaining=8)], True)[0]['remaining'], 8)
        self.assertEqual(p.recycle_list_rows([dict(self.row(), remaining=90, blocked='protected')], True)[0]['remaining'], 90)
        old = datetime.utcnow() - timedelta(days=30)
        self.directory.list_deleted.side_effect = lambda: [
            dict(self.row(), changed=old + timedelta(hours=1)), dict(self.row(), changed=None),
            dict(self.row(), changed=old, blocked='protected'), dict(self.row(), changed=old, kind='computer')]
        p.run_recycle_cleanup(now)
        p.run_recycle_cleanup(now)
        self.directory.purge.assert_called_once_with(dict(self.row(), changed=old, kind='computer'), True)
        self.assertEqual(p.AdminActionLog.query.filter_by(action='自动永久删除AD计算机').one().admin_username,
                         'system-auto')
        self.assertTrue(self.policy(False).json['success'])
        p.run_recycle_cleanup(now + timedelta(days=1))
        self.assertEqual(p.SchedulerJobLock.query.count(), 1)

    def test_delete_log_search_not_buried_in_other_sources(self):
        p = self.platform
        first = datetime.utcnow() - timedelta(days=20)
        for i in range(230):
            p.db.session.add(p.AdminLoginLog(admin_username='other'))
            p.db.session.add(p.RegisterLog(employee_id='test01', status='success'))
            p.db.session.add(p.AdminActionLog(admin_username='other', action='审批通过', target_employee_id='test01'))
        for action, message in [('删除账号','姓名:王五'), ('批量删除用户','用户已删除并回读确认；姓名:王五'),
                                ('批量删除用户','跳过：王五'), ('发起删除审批','王五')]:
            p.db.session.add(p.AdminActionLog(admin_username='earlier', target_employee_id='Test01',
                             created_at=first, action=action, message=message))
        p.db.session.commit()
        def logs(**params):
            return self.client.get('/api/admin/logs', query_string=params).json
        initial = logs()
        self.assertIn('earlier', initial['operators'])
        self.assertTrue(initial['has_more'])
        self.assertEqual(sum(map(len, initial['logs'].values())), 50)
        for target in ('TEST01', '王五'):
            matches = logs(action='删除账号', target=target)
            self.assertEqual(sum(map(len, matches['logs'].values())), 2)
            self.assertTrue(all(r['admin_username']=='earlier' for r in matches['logs']['admin']))
        self.assertEqual(len(logs(target='test01', operator='earlier')['logs']['admin']), 4)
        self.assertEqual(len(logs(action='审批', page=5)['logs']['admin']), 31)
        self.assertFalse(logs(action='删除账号', target='%')['logs']['admin'])
