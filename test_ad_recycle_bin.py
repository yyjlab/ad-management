import unittest
import uuid
from contextlib import nullcontext
from datetime import datetime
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
        self.directory = Mock(enabled=True, days=90, dc='dc.example.test')
        self.version = 'version1'
        self.changed = datetime.utcnow()
        self.directory.list_deleted.side_effect = lambda: [self.row()]
        self.directory.prepare.side_effect = lambda guid: (self.row(), DELETED_DN, self.version)
        bind = patch.object(self.platform.recycle, 'open_bin', return_value=nullcontext(self.directory))
        self.bind = bind.start()
        self.addCleanup(bind.stop)

    def row(self):
        return dict(account='test01', guid=GUID, kind='user', changed=self.changed, target='CN=Test,' + PARENT)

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
