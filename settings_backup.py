"""Portable, password-protected system settings, independent of the source Flask key."""
import base64
import json
import os
import re
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

import computer_usage
import gitlab_accounts as gitlab
import platform_settings as enterprise
from dingtalk_auth import DingTalkConfig, DingTalkError

HEADER = 'AD-CONFIG:1:'
MAX_BYTES = 768 * 1024
SYSTEM_KEYS = {
    'company_name', 'admin_title', 'admin_session_minutes', 'super_admin_session_minutes',
    'allow_delete_user', 'security_brand', 'security_notice', 'password_expire_days',
    'password_reminder_days', 'password_reminder_enabled', 'password_reminder_batch_size',
    'password_reminder_auto_time', 'computer_match_rule', 'computer_usage',
}
TOKEN_KEYS = {'password_reminder_auto_token', 'client_checkin_token'}
CURSOR = re.compile(r'employee_id_sequence_last_issued(?::[a-z0-9_-]{1,17}:[0-9]{1,2})?')


class BackupError(ValueError):
    """Errors suitable for display, with no imported values."""


def included(key):
    return key in SYSTEM_KEYS or key in TOKEN_KEYS or bool(CURSOR.fullmatch(key))


def file_cipher(password, salt):
    if not isinstance(password, str) or not 12 <= len(password) <= 256 or not password.strip():
        raise BackupError('备份密码须为 12 至 256 个字符')
    kdf = Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=65536)
    return Fernet(base64.urlsafe_b64encode(kdf.derive(password.encode('utf-8'))))


def encrypt(data, password):
    salt = os.urandom(16)
    raw = json.dumps(data, ensure_ascii=False, allow_nan=False).encode()
    token = file_cipher(password, salt).encrypt(raw)
    content = HEADER + base64.urlsafe_b64encode(salt).decode() + ':' + token.decode()
    if len(content) > MAX_BYTES:
        raise BackupError('配置超出备份文件大小限制')
    return content


def read(content, password):
    if not isinstance(content, str) or not content or len(content.encode()) > MAX_BYTES:
        raise BackupError('请上传不超过 768 KB 的配置备份')
    if content.lstrip().startswith('{'):
        try:
            data = json.loads(content)
            data = data.get('backup', data)
            items = data['settings']
            if not isinstance(items, list):
                raise ValueError()
            # Legacy exports mixed settings, users and audit data. Only ordinary settings are portable.
            values = {row['key']: row['value'] for row in items if row['key'] in SYSTEM_KEYS}
            if not values:
                raise ValueError()
            return dict(system=values, legacy=True, exported_at=str(data.get('exported_at', ''))[:32])
        except (ValueError, KeyError, TypeError, RecursionError):
            raise BackupError('旧版 JSON 中没有可恢复的系统设置') from None
    if not content.startswith(HEADER):
        raise BackupError('不支持的备份格式或版本')
    try:
        encoded, token = content[len(HEADER):].split(':', 1)
        salt = base64.b64decode(encoded, altchars=b'-_', validate=True)
        if len(salt) != 16 or base64.urlsafe_b64encode(salt).decode() != encoded:
            raise ValueError()
        raw = base64.b64decode(token, altchars=b'-_', validate=True)
        if base64.urlsafe_b64encode(raw).decode() != token:
            raise ValueError()
        data = json.loads(file_cipher(password, salt).decrypt(token.encode()))
    except (ValueError, InvalidToken, RecursionError):
        raise BackupError('备份密码错误或文件损坏') from None
    if (not isinstance(data, dict) or set(data) != {'exported_at', 'system', 'sections', 'ca', 'gitlab'}
            or not isinstance(data['exported_at'], str)):
        raise BackupError('配置备份结构不完整')
    return data


def capture(values, system, gitlab_config, exported_at):
    sections = {name: {key: values[key] for key in keys if key != enterprise.CERT}
                for name, keys in enterprise.SECTIONS.items()}
    ca = ''
    if values[enterprise.CERT]:
        with Path(values[enterprise.CERT]).open('rb') as f:
            ca = base64.b64encode(f.read(98305)).decode()
        # Re-encode public certificates only. Never copy a server path or private key.
        ca = base64.b64encode(enterprise.parse_ca(ca)).decode()
    return dict(exported_at=exported_at, system=system, sections=sections, ca=ca, gitlab=gitlab_config)


def validate_system(system, validate_rule):
    for key, val in system.items():
        if not included(key) or not isinstance(val, str) or len(val) > 500:
            raise ValueError('系统设置格式错误')
        if key in ('company_name', 'admin_title') and (not val.strip() or len(val) > 100 or '\n' in val or '\r' in val):
            raise ValueError('公司名称或标题无效')
        if key in ('allow_delete_user', 'password_reminder_enabled') and val not in ('true', 'false'):
            raise ValueError('开关格式错误')
        if key.endswith('_minutes') or key in ('password_expire_days', 'password_reminder_batch_size'):
            if not re.fullmatch(r'[1-9][0-9]{0,4}', val):
                raise ValueError('设置中的时间或数量无效')
        if key == 'password_reminder_auto_time' and not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]', val):
            raise ValueError('提醒时间无效')
        if key == 'password_reminder_days' and not all(
                re.fullmatch(r'[0-9]+', part.strip()) for part in val.split(',')):
            raise ValueError('提醒天数请填写逗号分隔的非负整数')
        if key == 'computer_usage':
            system[key] = json.dumps(computer_usage.validate(json.loads(val)))
        if key == 'computer_match_rule':
            system[key] = json.dumps(validate_rule(json.loads(val)))
        if CURSOR.fullmatch(key) and not re.fullmatch(r'[0-9]{1,12}', val):
            raise ValueError('发号进度无效')
        if key in TOKEN_KEYS and not val:
            raise ValueError('自动任务凭据为空')


def validate(data, validate_rule):
    system = data['system']
    if not isinstance(system, dict) or not system:
        raise ValueError('没有系统设置')
    validate_system(system, validate_rule)
    if data.get('legacy'):
        return
    if not {'company_name', 'admin_title'} <= system.keys():
        raise ValueError('企业信息不完整')
    sections = data['sections']
    # Earlier v1 files predate health alerts. Leave the destination robot unchanged for those files.
    expected = enterprise.SECTIONS.keys()
    if not isinstance(sections, dict) or sections.keys() not in (expected, expected - {'health'}):
        raise ValueError('企业设置分组不完整')
    for name, fields in sections.items():
        if not isinstance(fields, dict) or fields.keys() != set(enterprise.SECTIONS[name]) - {enterprise.CERT}:
            raise ValueError('企业配置字段不匹配')
        # Blank passwords must not borrow credentials from the destination server.
        sections[name] = enterprise.candidate(name, fields, fields, restoring=True)
        if name == 'dingtalk':
            try:
                DingTalkConfig.load(fields, use_env=False)
            except DingTalkError:
                raise ValueError('钉钉配置无效') from None
    if not isinstance(data['ca'], str):
        raise ValueError('证书格式无效')
    if data['ca']:
        enterprise.parse_ca(data['ca'])
    git = data['gitlab']
    if git is not None:
        if not isinstance(git, dict) or set(git) != {'url', 'token'} or not isinstance(git['token'], str):
            raise ValueError('GitLab 格式无效')
        url = gitlab.server_url(git['url'])
        if url != git['url'] or gitlab.resolve_token('', url, git['token'], None) != git['token']:
            raise ValueError('GitLab 配置无效')
