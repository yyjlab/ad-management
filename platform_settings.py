"""Allowlisted business settings. Deployment secrets and Flask configuration stay separate."""
import base64
import hashlib
import hmac
import json
import os
import re
import smtplib
import ssl
import tempfile
import uuid
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import urlsplit

import ldap3
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.serialization import Encoding
from flask import current_app, has_request_context, request

from dingtalk_auth import DingTalkClient, DingTalkConfig
from gpo_password_policy import GpoPasswordPolicy
from gpo_endpoint_policy import GpoEndpointPolicy
import system_health


LABELS = dict(identity='工号规则', ad='AD 连接', mail='发件邮箱', notice='通知设置',
              gpo='组策略连接', links='网络与快捷入口', dingtalk='钉钉登录', health='健康检查告警')
SECTIONS = {
    'identity': ('EMPLOYEE_PREFIX', 'EMPLOYEE_DIGITS', 'SEQUENCE_START', 'SEQUENCE_END',
                 'UPN_SUFFIX', 'AD_PRECREATE_DEFAULT_PASSWORD'),
    'ad': ('AD_SERVER', 'AD_PORT', 'AD_BASE_DN', 'AD_USER_OU', 'AD_COMPUTER_OU',
           'AD_BIND_USER', 'AD_BIND_PASSWORD', 'GPO_LDAP_SERVER', 'GPO_LDAP_CA_CERTS_FILE'),
    'mail': ('MAIL_SERVER', 'MAIL_PORT', 'MAIL_USERNAME', 'MAIL_PASSWORD'),
    'notice': ('BASE_URL', 'PASSWORD_CHANGE_BASE_URL', 'DEFAULT_CC_EMAIL', 'DOMAIN_DEFAULT_CC_EMAIL'),
    'dingtalk': ('DINGTALK_LOGIN_ENABLED', 'DINGTALK_LOGIN_CLIENT_ID', 'DINGTALK_LOGIN_CLIENT_SECRET',
                 'DINGTALK_LOGIN_REDIRECT_URI', 'DINGTALK_LOGIN_TIMEOUT_SECONDS', 'DINGTALK_LOGIN_STATE_TTL_SECONDS'),
    'gpo': ('GPO_PASSWORD_POLICY_ENABLED', 'GPO_PASSWORD_POLICY_WRITE_ENABLED', 'GPO_PASSWORD_POLICY_GUID',
            'GPO_ENDPOINT_POLICY_ENABLED', 'GPO_ENDPOINT_POLICY_WRITE_ENABLED',
            'GPO_ENDPOINT_LOCK_GUID', 'GPO_ENDPOINT_USB_GUID', 'GPO_ENDPOINT_SOFTWARE_GUID',
            'GPO_SOFTWARE_SOURCE_ROOT', 'GPO_SMB_USERNAME', 'GPO_SMB_PASSWORD'),
    'links': ('VPN_URL', 'ASSET_URL', 'SHARE_URL', 'AD_URL', 'WIFI_OFFICE', 'WIFI_MOBILE'),
    'health': ('HEALTH_DINGTALK_ENABLED', 'HEALTH_DINGTALK_WEBHOOK', 'HEALTH_DINGTALK_SECRET')
}
SECRETS = {'AD_BIND_PASSWORD', 'MAIL_PASSWORD', 'GPO_SMB_PASSWORD', 'DINGTALK_LOGIN_CLIENT_SECRET',
           'AD_PRECREATE_DEFAULT_PASSWORD', 'HEALTH_DINGTALK_WEBHOOK', 'HEALTH_DINGTALK_SECRET'}
CERT = 'GPO_LDAP_CA_CERTS_FILE'
FLAGS = {key for keys in SECTIONS.values() for key in keys if key.endswith('_ENABLED')}
NUMBERS = {'AD_PORT': (1, 65535), 'MAIL_PORT': (1, 65535), 'EMPLOYEE_DIGITS': (3, 12),
           'SEQUENCE_START': (0, 999999999999), 'SEQUENCE_END': (1, 999999999999),
           'DINGTALK_LOGIN_TIMEOUT_SECONDS': (1, 30), 'DINGTALK_LOGIN_STATE_TTL_SECONDS': (60, 1800)}
PASSWORD_GUID = '31b2f340-016d-11d2-945f-00c04fb984f9'


def defaults(config):
    # Only pre-existing installations have an external config module.
    legacy = config.get('LEGACY_INSTALL', False)
    domain = '.'.join(re.findall(r'(?:^|,)\s*DC=([^,]+)', config.get('AD_BASE_DN') or '', re.I)).lower()
    wfq = legacy and domain == 'wfq.com'
    values = dict(EMPLOYEE_PREFIX='wfq' if legacy else 'emp', EMPLOYEE_DIGITS=6,
                  SEQUENCE_START=102179 if legacy else 1, SEQUENCE_END=102999 if legacy else 999999,
                  UPN_SUFFIX=domain, AD_PORT=636, MAIL_PORT=465,
                  GPO_PASSWORD_POLICY_GUID=PASSWORD_GUID, DINGTALK_LOGIN_TIMEOUT_SECONDS=10,
                  DINGTALK_LOGIN_STATE_TTL_SECONDS=600, WIFI_OFFICE='WIFI-OA', WIFI_MOBILE='WIFI-Mobile')
    if wfq:
        from account_notifications import DEFAULT_CC_EMAIL, DOMAIN_DEFAULT_CC_EMAIL
        values.update(DEFAULT_CC_EMAIL=DEFAULT_CC_EMAIL, DOMAIN_DEFAULT_CC_EMAIL=DOMAIN_DEFAULT_CC_EMAIL,
                      ASSET_URL='http://asset.wfq.com/', SHARE_URL='http://share.wfq.com/',
                      AD_URL='http://ad.wfq.com/', VPN_URL='https://192.168.110.1/cgi-bin/luci/')
    for keys in SECTIONS.values():
        for key in keys:
            value = config.get(key, values.get(key, ''))
            if legacy and (key.startswith(('GPO_', 'DINGTALK_')) or key in (
                    'PASSWORD_CHANGE_BASE_URL', 'AD_PRECREATE_DEFAULT_PASSWORD')):
                value = os.environ.get(key, value)
            if key in FLAGS:
                value = str(value).lower() in ('1', 'true', 'yes')
            elif key in NUMBERS and str(value).isdigit():
                value = int(value)
            values[key] = '' if value is None else value
    return values


def cipher(section):
    key = hmac.digest(current_app.secret_key.encode(), ('platform-settings:' + section).encode(), 'sha256')
    return Fernet(base64.urlsafe_b64encode(key))


def encode(section, values):
    subset = {key: values[key] for key in SECTIONS[section]}
    return cipher(section).encrypt(json.dumps(subset, ensure_ascii=False).encode()).decode()


def define_settings(db):
    class PlatformSection(db.Model):
        name = db.Column(db.String(32), primary_key=True)
        revision = db.Column(db.Integer, nullable=False, default=1)
        payload = db.Column(db.Text, nullable=False)
        __mapper_args__ = {'version_id_col': revision}

    return PlatformSection


def seed(model, db):
    values = defaults(current_app.config)
    existing = {name for name, in db.session.query(model.name)}
    for section in SECTIONS.keys() - existing:
        db.session.add(model(name=section, payload=encode(section, values)))


def snapshot():
    # A request sees one consistent configuration. Other workers read again on their next request.
    cache = request.environ if has_request_context() else {}
    if 'platform.snapshot' not in cache:
        model = current_app.extensions['platform_sections']
        config = current_app.config
        rows = model.query.populate_existing().all()
        values = defaults(config) if len(rows) != len(SECTIONS) else {}
        versions = {}
        for row in rows:
            if row.name in SECTIONS:
                values.update(json.loads(cipher(row.name).decrypt(row.payload.encode())))
                versions[row.name] = row.revision
        values['VERIFIED_AD'] = not config['LEGACY_INSTALL'] or versions.get('ad', 0) > 1
        cache['platform.snapshot'] = (values, versions)
    return cache['platform.snapshot']


def runtime():
    return snapshot()[0]


def public(values):
    result = {key: val for key, val in values.items() if key not in SECRETS and key != CERT}
    result['configured'] = [key for key in SECRETS | {CERT} if values.get(key)]
    return result


def valid_host(value):
    return bool(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', value)) and '..' not in value


def validate_url(value):
    parts = urlsplit(value)
    if (parts.scheme not in ('https', 'http') or not parts.hostname or parts.username is not None
            or parts.password is not None or parts.query or parts.fragment or '\\' in value
            or any(c.isspace() for c in value) or ';stok=' in value.lower()):
        raise ValueError('请填写不含密码、临时令牌或参数的 HTTP(S) 地址')
    parts.port


def candidate(section, fields, original, *, restoring=False):
    allowed = set(SECTIONS[section]) - {CERT}
    if not isinstance(fields, dict) or fields.keys() - allowed:
        raise ValueError('存在不支持的配置项')
    v = original.copy()
    for key, value in fields.items():
        if key in FLAGS:
            if type(value) is not bool:
                raise ValueError('开关值无效')
        elif key in NUMBERS:
            low, high = NUMBERS[key]
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f'{key} 应在 {low} 至 {high} 之间')
        else:
            if not isinstance(value, str) or len(value) > 1024 or any(ord(c) < 32 for c in value):
                raise ValueError('设置内容过长或包含控制字符')
            if key in SECRETS:
                if not value:
                    continue
            else:
                value = value.strip()
            if key.endswith('_URL') and value:
                validate_url(value)
                value = value.rstrip('/')
        v[key] = value
    if restoring and section in ('ad', 'mail') and not any(v[k] for k in fields if k not in NUMBERS):
        return v
    if section == 'health':
        if v['HEALTH_DINGTALK_WEBHOOK'] != original['HEALTH_DINGTALK_WEBHOOK'] and not fields.get('HEALTH_DINGTALK_SECRET'):
            v['HEALTH_DINGTALK_SECRET'] = ''
        if v['HEALTH_DINGTALK_ENABLED'] or v['HEALTH_DINGTALK_WEBHOOK']:
            system_health.webhook_token(v['HEALTH_DINGTALK_WEBHOOK'])
    if section == 'identity':
        v['EMPLOYEE_PREFIX'] = v['EMPLOYEE_PREFIX'].lower()
        v['UPN_SUFFIX'] = v['UPN_SUFFIX'].lower().lstrip('@')
        if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,16}', v['EMPLOYEE_PREFIX']):
            raise ValueError('工号前缀须以字母或数字开头，可包含短横线和下划线')
        if len(v['EMPLOYEE_PREFIX']) + v['EMPLOYEE_DIGITS'] > 20:
            raise ValueError('工号总长度不能超过 20 位')
        if not v['SEQUENCE_START'] <= v['SEQUENCE_END'] < 10 ** v['EMPLOYEE_DIGITS']:
            raise ValueError('请核对起止编号和工号位数')
        if v['UPN_SUFFIX'] and not valid_host(v['UPN_SUFFIX']):
            raise ValueError('域后缀格式不正确')
    if section == 'ad':
        if not valid_host(v['AD_SERVER']) or (v['GPO_LDAP_SERVER'] and not valid_host(v['GPO_LDAP_SERVER'])):
            raise ValueError('域控地址请填写主机名或 IPv4 地址')
        if not v['AD_BIND_PASSWORD'] or not v['AD_BIND_USER']:
            raise ValueError('请填写 AD 绑定账号和密码')
        if not re.fullmatch(r'(?i)DC=[a-z0-9-]+(?:,\s*DC=[a-z0-9-]+)*', v['AD_BASE_DN']):
            raise ValueError('域 DN 格式不正确')
        for key in ('AD_USER_OU', 'AD_COMPUTER_OU'):
            if key == 'AD_COMPUTER_OU' and not v[key]:
                continue
            if not v[key].lower().endswith(',' + v['AD_BASE_DN'].lower()):
                raise ValueError('员工和计算机目录须位于所选域内')
    if section == 'mail' and (not valid_host(v['MAIL_SERVER']) or not v['MAIL_PASSWORD']
                              or not re.fullmatch(r'[^@\s,]+@[^@\s,]+', v['MAIL_USERNAME'])):
        raise ValueError('请填写 SMTP 主机、完整发件邮箱和授权码')
    if section == 'notice':
        from account_notifications import NoticeError, cc_address_list
        if (not restoring and not v['BASE_URL']) or any(urlsplit(v[k]).path not in ('', '/') for k in ('BASE_URL', 'PASSWORD_CHANGE_BASE_URL')):
            raise ValueError('请填写站点根地址，不含页面路径')
        for key in ('DEFAULT_CC_EMAIL', 'DOMAIN_DEFAULT_CC_EMAIL'):
            try:
                v[key] = cc_address_list(v[key].replace('，', ','))
            except NoticeError as exc:
                raise ValueError(str(exc)) from None
    if section == 'links':
        if not all(0 < len(v[k]) <= 32 for k in ('WIFI_OFFICE', 'WIFI_MOBILE')) or v['WIFI_OFFICE'] == v['WIFI_MOBILE']:
            raise ValueError('请填写两个不同的 Wi-Fi 名称')
    if section == 'gpo':
        guids = []
        for key in SECTIONS['gpo']:
            if key.endswith('_GUID') and v[key]:
                try:
                    v[key] = str(uuid.UUID(v[key]))
                except ValueError:
                    raise ValueError('GPO GUID 格式不正确') from None
                guids.append(v[key])
        if len(guids) != len(set(guids)) or (PASSWORD_GUID in guids and v['GPO_PASSWORD_POLICY_GUID'] != PASSWORD_GUID):
            raise ValueError('各项 GPO GUID 必须独立，不得复用默认域策略')
        for kind in ('PASSWORD', 'ENDPOINT'):
            if not v[f'GPO_{kind}_POLICY_ENABLED']:
                v[f'GPO_{kind}_POLICY_WRITE_ENABLED'] = False
        if v['GPO_PASSWORD_POLICY_ENABLED'] and not v['GPO_PASSWORD_POLICY_GUID']:
            raise ValueError('请填写密码策略 GUID')
        if v['GPO_ENDPOINT_POLICY_ENABLED'] and not any(v[f'GPO_ENDPOINT_{k}_GUID'] for k in ('LOCK','USB','SOFTWARE')):
            raise ValueError('请至少配置一项设备策略 GUID')
        if not v['GPO_SMB_USERNAME']:
            v['GPO_SMB_PASSWORD'] = ''
        elif not v['GPO_SMB_PASSWORD']:
            raise ValueError('请输入 SMB 密码')
    return v


def parse_ca(upload):
    if not isinstance(upload, str) or len(upload) > 131072:
        raise ValueError('证书文件过大')
    try:
        raw = base64.b64decode(upload, validate=True)
        if b'PRIVATE KEY' in raw:
            raise ValueError()
        certs = (x509.load_pem_x509_certificates(raw) if b'-----BEGIN CERTIFICATE' in raw
                 else [x509.load_der_x509_certificate(raw)])
        pem = b''.join(cert.public_bytes(Encoding.PEM) for cert in certs)
        ssl.create_default_context(cadata=pem.decode('ascii'))
        return pem
    except (ValueError, ssl.SSLError):
        raise ValueError('请上传 PEM 或 DER 格式的 CA 公钥证书') from None


@contextmanager
def uploaded_ca(values, upload, testing):
    if not upload:
        yield
        return
    pem = parse_ca(upload)
    folder = Path(current_app.instance_path) / 'ad-ca'
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as tmp:
        tmp.write(pem)
    path = Path(tmp.name)
    try:
        values[CERT] = str(path)
        yield
        if testing:
            return
        dest = folder / (hashlib.sha256(pem).hexdigest() + '.pem')
        path.replace(dest)
        values[CERT] = str(dest)
    finally:
        path.unlink(missing_ok=True)


def directory(values, gpo=False):
    host = (values['GPO_LDAP_SERVER'] if gpo else '') or values['AD_SERVER']
    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=values[CERT] or None)
    server = ldap3.Server(host, port=values['AD_PORT'], use_ssl=True, tls=tls,
                          get_info=ldap3.ALL, connect_timeout=8)
    if not server.ssl:
        raise ValueError('域控只支持 LDAPS')
    return ldap3.Connection(server, user=values['AD_BIND_USER'], password=values['AD_BIND_PASSWORD'],
                            authentication=ldap3.SIMPLE, auto_bind=True, auto_referrals=False, receive_timeout=12)


def probe(section, v, *, read_certificate=False):
    if section == 'mail':
        with smtplib.SMTP_SSL(v['MAIL_SERVER'], v['MAIL_PORT'], timeout=10,
                              context=ssl.create_default_context()) as smtp:
            smtp.login(v['MAIL_USERNAME'], v['MAIL_PASSWORD'])
    elif section == 'health':
        system_health.send_dingtalk(v, '系统健康检查：钉钉告警测试成功')
    elif section == 'dingtalk':
        client = DingTalkClient(DingTalkConfig.load(dict(v, DINGTALK_LOGIN_ENABLED=True), use_env=False))
        client.app_access_token()
    elif section in ('ad', 'gpo'):
        if not v['AD_SERVER'] or not v['AD_BIND_PASSWORD']:
            raise ValueError('请先配置 AD 连接')
        hosts = [True] if section == 'gpo' else [False]
        if section == 'ad' and not read_certificate and v['GPO_LDAP_SERVER'] and v['GPO_LDAP_SERVER'] != v['AD_SERVER']:
            hosts.append(True)
        for gpo in hosts:
            conn = directory(v, gpo)
            try:
                domain = conn.server.info.other['defaultNamingContext'][0]
                if domain.lower() != v['AD_BASE_DN'].lower():
                    raise ValueError('域控返回的域 DN 与所填内容不一致')
                for key in ('AD_USER_OU', 'AD_COMPUTER_OU'):
                    if v[key] and not conn.search(v[key], '(objectClass=*)', ldap3.BASE, attributes=['distinguishedName']):
                        raise ValueError('无法读取指定员工或计算机目录')
                if read_certificate:
                    return conn.socket.getpeercert(binary_form=True)
                if section == 'gpo':
                    credentials = dict(username=v['GPO_SMB_USERNAME'] or v['AD_BIND_USER'],
                                       password=v['GPO_SMB_PASSWORD'] or v['AD_BIND_PASSWORD'])
                    if v['GPO_PASSWORD_POLICY_ENABLED']:
                        GpoPasswordPolicy(conn, os.path.join(current_app.instance_path, 'gpo_password_policy_backups'),
                                          guid=v['GPO_PASSWORD_POLICY_GUID'], **credentials).read()
                    if v['GPO_ENDPOINT_POLICY_ENABLED']:
                        for kind in ('lock', 'usb', 'software'):
                            guid = v[f'GPO_ENDPOINT_{kind.upper()}_GUID']
                            if guid:
                                GpoEndpointPolicy(conn, os.path.join(current_app.instance_path, 'gpo_endpoint_backups'),
                                                  kind=kind, guid=guid, domain_dn=domain,
                                                  software_root=v['GPO_SOFTWARE_SOURCE_ROOT'], **credentials).read()
            finally:
                conn.unbind()


def check_destination(section, old, new, fields, upload):
    # Never submit a saved credential to a replacement host/account during a connection test.
    targets = {'ad': ('AD_BIND_PASSWORD', ('AD_SERVER', 'AD_PORT', 'GPO_LDAP_SERVER', 'AD_BIND_USER')),
               'mail': ('MAIL_PASSWORD', ('MAIL_SERVER', 'MAIL_PORT', 'MAIL_USERNAME')),
               'dingtalk': ('DINGTALK_LOGIN_CLIENT_SECRET', ('DINGTALK_LOGIN_CLIENT_ID',)),
               'gpo': ('GPO_SMB_PASSWORD', ('GPO_SMB_USERNAME',))}
    if section in targets:
        secret, names = targets[section]
        changed = upload or any(new[k] != old[k] for k in names)
        if changed and new[secret] and not fields.get(secret):
            raise ValueError('连接目标、账号或证书变更，请重新输入对应密码或密钥')
        if section == 'ad' and changed and old['GPO_SMB_PASSWORD']:
            raise ValueError('请先在组策略中清空独立 SMB 账号，再更换域控或证书')


def prepare(section, fields, original, upload, testing):
    values = candidate(section, fields, original)
    if upload and section != 'ad':
        raise ValueError('仅 AD 连接支持上传证书')
    check_destination(section, original, values, fields, upload)
    with uploaded_ca(values, upload, testing):
        active = {'ad': True, 'mail': True, 'gpo': values['GPO_PASSWORD_POLICY_ENABLED'] or
                  values['GPO_ENDPOINT_POLICY_ENABLED'], 'dingtalk': values['DINGTALK_LOGIN_ENABLED']}
        if testing or active.get(section):
            try:
                probe(section, values)
            except Exception:
                if section == 'health':
                    raise ValueError('发送失败，请检查钉钉 Webhook、加签密钥和机器人安全设置') from None
                raise ValueError('连接验证失败，请检查地址、凭据、证书或权限。原配置未更改。') from None
        if testing:
            # Do not persist the certificate or modify any settings on a test.
            return None
    return values
