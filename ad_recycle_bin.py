"""Native AD recycle bin. Resolve all restore targets on the selected DC."""
import hashlib
import json
import math
import os
import ssl
import uuid
from contextlib import contextmanager, suppress
from datetime import datetime, timedelta

import ldap3
from ldap3.core.exceptions import LDAPException
from ldap3.utils.dn import escape_rdn
from ldap3.utils.conv import escape_filter_chars

from ad_bulk_delete import DOMAIN_SCOPE, attribute_values, dn_parts, entry_text, in_ou, utc_time


SHOW_DELETED = ('1.2.840.113556.1.4.417', True, None)
SHOW_RECYCLED = ('1.2.840.113556.1.4.2064', True, None)
PURGE_AFTER = timedelta(days=30)
PAGED = '1.2.840.113556.1.4.319'
DELETED = ('(&(isDeleted=TRUE)(!(isRecycled=TRUE))(objectClass=user)'
           '(!(objectClass=msDS-ManagedServiceAccount))(!(objectClass=msDS-GroupManagedServiceAccount)))')
ATTRIBUTES = ['objectGUID', 'objectClass', 'isDeleted', 'isRecycled', 'sAMAccountName',
              'msDS-LastKnownRDN', 'lastKnownParent', 'description', 'displayName', 'whenChanged',
              'uSNChanged', 'adminCount', 'isCriticalSystemObject', 'userAccountControl',
              'operatingSystem', 'userPrincipalName', 'dNSHostName']


class RecycleError(Exception):
    def __init__(self, message, status=409):
        super().__init__(message)
        self.status = status


class Unconfirmed(RecycleError):
    """The write might have succeeded; never retry automatically."""


def object_id(entry):
    values = attribute_values(entry, 'objectGUID')
    if len(values) != 1 or not isinstance(values[0], bytes) or len(values[0]) != 16:
        raise RecycleError('无法读取 AD 对象 GUID，请检查读取权限', 503)
    return str(uuid.UUID(bytes_le=values[0]))


def guid_filter(guid):
    return '(objectGUID=' + ''.join('\\%02x' % b for b in uuid.UUID(guid).bytes_le) + ')'


def is_true(entry, name):
    return entry_text(entry, name).upper() in ('TRUE', '1')


@contextmanager
def open_bin(config, infra_check):
    host = config.get('GPO_LDAP_SERVER', os.getenv('GPO_LDAP_SERVER')) or config['AD_SERVER']
    try:
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=config.get('GPO_LDAP_CA_CERTS_FILE') or None)
        server = ldap3.Server(host, port=config.get('AD_PORT', 636), use_ssl=True, tls=tls, get_info=ldap3.NONE, connect_timeout=8)
        if not server.ssl:
            raise RecycleError('回收站只支持 LDAPS，请将 GPO_LDAP_SERVER 配置为域控主机名', 503)
        conn = ldap3.Connection(server, user=config['AD_BIND_USER'], password=config['AD_BIND_PASSWORD'],
                                authentication=ldap3.SIMPLE, auto_bind=True, auto_referrals=False,
                                check_names=False, receive_timeout=15)
    except (LDAPException, OSError, ValueError):
        raise RecycleError('无法安全连接域控，请检查 LDAPS 地址、证书信任和绑定账号', 503) from None
    try:
        yield RecycleBin(conn, config['AD_BASE_DN'], infra_check)
    finally:
        with suppress(LDAPException, OSError):
            conn.unbind()


class RecycleBin:
    def __init__(self, conn, base, infra_check):
        self.conn, self.base, self.infra_check = conn, base, infra_check
        self.container = 'CN=Deleted Objects,' + base
        root = self.one('', ['defaultNamingContext', 'configurationNamingContext', 'dnsHostName'])
        self.dc = entry_text(root, 'dnsHostName').lower()
        config = entry_text(root, 'configurationNamingContext')
        if not config or not self.dc or dn_parts(entry_text(root, 'defaultNamingContext')) != dn_parts(base):
            raise RecycleError('域控与平台配置的 AD 域不一致，已停止操作', 503)
        services = 'CN=Directory Service,CN=Windows NT,CN=Services,' + config
        partitions = self.one('CN=Partitions,' + config, ['msDS-EnabledFeature'])
        feature = dn_parts('CN=Recycle Bin Feature,CN=Optional Features,' + services)
        self.enabled = any(dn_parts(v.decode()) == feature for v in attribute_values(partitions, 'msDS-EnabledFeature'))
        self.days = None
        if self.enabled:
            settings = self.one(services, ['msDS-DeletedObjectLifetime', 'tombstoneLifetime'])
            value = entry_text(settings, 'msDS-DeletedObjectLifetime') or entry_text(settings, 'tombstoneLifetime')
            if value.isdigit() and 0 < int(value) <= 365000:
                self.days = int(value)

    def search(self, base, query, attrs, scope=ldap3.BASE, *, controls=None, missing=False, **paging):
        try:
            self.conn.search(base, query, scope, attributes=attrs, controls=controls, **paging)
        except (LDAPException, OSError):
            raise RecycleError('域控查询失败，请检查 LDAPS 连接及目录读取权限', 503) from None
        code = self.conn.result.get('result')
        if code == 32 and missing:
            return []
        if code in (32, 50) and base == self.container:
            raise RecycleError('无法读取 Deleted Objects，请检查绑定账号的列出内容及读取属性权限', 403)
        if code != 0 or any(r.get('type') == 'searchResRef' for r in self.conn.response):
            raise RecycleError(f'AD 查询不完整（LDAP {code}），请检查域控和权限', 503)
        return list(self.conn.entries)

    def one(self, base, attrs):
        rows = self.search(base, '(objectClass=*)', attrs)
        if len(rows) != 1:
            raise RecycleError('无法确认 AD 配置，请检查域控读取权限', 503)
        return rows[0]

    def describe(self, entry):
        classes = {v.decode().lower() for v in attribute_values(entry, 'objectClass')}
        if ('user' not in classes or not is_true(entry, 'isDeleted') or is_true(entry, 'isRecycled')
                or classes.intersection({'msds-managedserviceaccount', 'msds-groupmanagedserviceaccount'})):
            raise RecycleError('对象不是可恢复的 AD 用户或计算机')
        computer = 'computer' in classes
        sam = entry_text(entry, 'sAMAccountName')
        name = entry_text(entry, 'msDS-LastKnownRDN')
        parent = entry_text(entry, 'lastKnownParent')
        uac = entry_text(entry, 'userAccountControl')
        blocked = ''
        target = ''
        if not name or not parent or not sam or not uac.isdigit() or not entry_text(entry, 'uSNChanged'):
            blocked = '原始属性不完整'
        elif not (dn_parts(parent) == dn_parts(self.base) or in_ou(parent, self.base)):
            blocked = '原位置不在当前域'
        elif (is_true(entry, 'isCriticalSystemObject') or entry_text(entry, 'adminCount') == '1'
              or int(uac) & (0x800 | 0x2000 | 0x04000000) or
              (computer and self.infra_check(name, entry_text(entry, 'operatingSystem'), parent))):
            blocked = '受保护对象或服务器，请在域控上核实'
        else:
            target = 'CN=' + escape_rdn(name) + ',' + parent
        try:
            changed = utc_time(entry_text(entry, 'whenChanged'))
        except ValueError:
            changed = None
        remaining = None
        if self.days and changed:
            remaining = max(0, math.ceil((changed + timedelta(days=self.days) - datetime.utcnow()).total_seconds() / 86400))
        guid = object_id(entry)
        revision = [self.dc, guid, entry.entry_dn, entry_text(entry, 'uSNChanged'), sam, name, parent]
        return dict(guid=guid, kind='computer' if computer else 'user',
                    revision=hashlib.sha256(json.dumps(revision).encode()).hexdigest(),
                    account=sam.removesuffix('$') if computer else sam,
                    name=name, description=entry_text(entry, 'description') or entry_text(entry, 'displayName'),
                    parent=parent, target=target, changed=changed, remaining=remaining, blocked=blocked,
                    disabled=bool(int(uac) & 2) if uac.isdigit() else None)

    def list_deleted(self):
        if not self.enabled:
            return []
        cookie, rows = None, []
        for _ in range(100):
            entries = self.search(self.container, DELETED, ATTRIBUTES, ldap3.LEVEL,
                                  controls=[SHOW_DELETED], paged_size=500, paged_cookie=cookie,
                                  paged_criticality=True)
            rows.extend(self.describe(entry) for entry in entries)
            cookie = self.conn.result.get('controls', {}).get(PAGED, {}).get('value', {}).get('cookie')
            if not cookie:
                return rows
        raise RecycleError('回收站对象数量超出查询上限，未展示不完整结果', 503)

    def deleted_object(self, guid):
        if not self.enabled:
            raise RecycleError('当前域未检测到已启用的 AD 回收站')
        entries = self.search(self.container, f'(&{DELETED}{guid_filter(guid)})', ATTRIBUTES,
                              ldap3.LEVEL, controls=[SHOW_DELETED])
        if len(entries) != 1 or object_id(entries[0]) != guid:
            raise RecycleError('该对象已恢复、已过期或不可见，请刷新')
        entry = entries[0]
        row = self.describe(entry)
        if row['blocked']:
            raise RecycleError(row['blocked'])
        return row, entry

    def prepare(self, guid):
        row, entry = self.deleted_object(guid)
        parent = self.search(row['parent'], '(|(objectClass=organizationalUnit)(objectClass=container)'
                             '(objectClass=domainDNS))', ['objectGUID'], missing=True)
        if len(parent) != 1:
            raise RecycleError('原 OU 或容器不存在或无权访问，请先核实原位置')
        if self.search(row['target'], '(objectClass=*)', ['objectGUID'], missing=True):
            raise RecycleError('原位置已存在同名对象，不能覆盖')
        checks = ''.join(f'({key}={escape_filter_chars(entry_text(entry, key))})'
                         for key in ('sAMAccountName', 'userPrincipalName', 'dNSHostName') if entry_text(entry, key))
        if self.search(self.base, f'(|{checks})', ['objectGUID'], ldap3.SUBTREE, controls=[DOMAIN_SCOPE]):
            raise RecycleError('域内已有相同的登录账号、UPN 或 DNS 名称，不能覆盖')
        # A move/recreation of the parent or re-deletion of the object invalidates a preview.
        version = [self.dc, guid, entry.entry_dn, entry_text(entry, 'uSNChanged'), row['target'], object_id(parent[0])]
        return row, entry.entry_dn, hashlib.sha256(json.dumps(version).encode()).hexdigest()

    def restore(self, row, deleted_dn):
        try:
            # AD requires both changes in a single Modify, never a create followed by a rename.
            ok = self.conn.modify(deleted_dn, {
                'isDeleted': [(ldap3.MODIFY_DELETE, [])],
                'distinguishedName': [(ldap3.MODIFY_REPLACE, [row['target']])]
            }, controls=[SHOW_DELETED])
            code = self.conn.result.get('result')
            if code not in (None, 0):
                reason = {50:'绑定账号缺少恢复或原容器写入权限', 68:'原位置已被占用',
                          32:'原位置或已删除对象不存在', 19:'账号或属性冲突', 53:'域控拒绝恢复，请核对对象及可写域控'}
                raise RecycleError(reason.get(code, f'域控拒绝恢复（LDAP {code}）'))
            if not ok or code != 0:
                raise Unconfirmed('域控返回结果不明确，请先核实原位置', 503)
            try:
                live = self.one(row['target'], ['objectGUID', 'isDeleted'])
                if object_id(live) == row['guid'] and not is_true(live, 'isDeleted'):
                    return
            except RecycleError:
                pass
            raise Unconfirmed('域控已接受恢复，但原位置 GUID 未核实，请勿重复操作', 503)
        except (LDAPException, OSError):
            raise Unconfirmed('恢复连接中断，结果待核实，请勿重复操作', 503) from None

    def purge(self, snapshot, automatic=False):
        # Never delete by account, live DN or GUID binding. Use only the current mangled DN
        # in Deleted Objects, so a simultaneous restore cannot redirect the delete to a live account.
        guid = snapshot['guid']
        row, entry = self.deleted_object(guid)
        parts = dn_parts(entry.entry_dn)
        if (row['revision'] != snapshot['revision'] or row['kind'] != snapshot['kind']
                or row['account'] != snapshot['account'] or parts[1:] != dn_parts(self.container)
                or not parts[0][1].endswith('\\0adel:' + guid)):
            raise RecycleError('对象已变化或不在回收站，请重新核对')
        if automatic and (not row['changed'] or row['changed'] > datetime.utcnow() - PURGE_AFTER):
            raise RecycleError('无法确认已满 30 天，已跳过')
        try:
            ok = self.conn.delete(entry.entry_dn, controls=[SHOW_DELETED])
            code = self.conn.result.get('result')
        except (LDAPException, OSError):
            raise Unconfirmed('永久删除连接中断，结果待核实', 503) from None
        if code not in (0, None):
            reason = {50:'绑定账号无权永久删除', 32:'对象已恢复或已被处理', 53:'域控拒绝永久删除'}
            raise RecycleError(reason.get(code, f'域控拒绝永久删除（LDAP {code}）'))
        if ok and code == 0:
            try:
                rows = self.search(self.container, guid_filter(guid), ['objectGUID', 'isRecycled'],
                                   ldap3.LEVEL, controls=[SHOW_RECYCLED])
                if len(rows) == 1 and object_id(rows[0]) == guid and is_true(rows[0], 'isRecycled'):
                    return
            except RecycleError:
                pass
        raise Unconfirmed('未核实不可恢复状态，请在域控核查，勿重复提交', 503)
