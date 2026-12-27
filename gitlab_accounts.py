"""Read-only GitLab Users API and AD identity mapping."""
import base64
import hashlib
import hmac
import http.client
import json
import re
import ssl
import time
from urllib.parse import urlsplit

from cryptography.fernet import Fernet, InvalidToken
from ldap3.core.exceptions import LDAPInvalidDnError
from ldap3.utils.dn import parse_dn


class GitLabError(Exception):
    pass


def server_url(value):
    url = str(value or '').strip().rstrip('/').removesuffix('/api/v4')
    try:
        parts = urlsplit(url)
        if (parts.scheme == 'https' and parts.hostname and parts.username is None
                and not parts.query and not parts.fragment and parts.port != 0
                and re.fullmatch(r'https://[a-zA-Z0-9.\-:\[\]_]+(?:/[\w.-]+)*', url)
                and '..' not in parts.path.split('/') and len(url) <= 500):
            return url
    except ValueError:
        pass
    raise GitLabError('请输入 GitLab HTTPS 地址，例如 https://gitlab.example.com')


def token_cipher(secret, url):
    # Bind the encrypted token to its original server, outside exported system settings.
    key = hmac.new(str(secret).encode(), ('gitlab-token:' + url).encode(), hashlib.sha256).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def resolve_token(secret, url, supplied, config):
    token = str(supplied or '').strip()
    if token:
        if not re.fullmatch(r'[!-~]{1,512}', token):
            raise GitLabError('访问令牌格式不正确')
        return token
    if not config or config.url != url:
        raise GitLabError('首次配置或更换地址时，请填写新的访问令牌')
    try:
        return token_cipher(secret, url).decrypt(config.token.encode()).decode()
    except InvalidToken:
        raise GitLabError('无法解密 GitLab 令牌，请重新填写') from None


def fetch_users(url, token, test=False):
    base = urlsplit(server_url(url))
    users = []
    limit = 1 if test else 100
    deadline = time.monotonic() + 40
    for page in range(1, 501):
        if time.monotonic() >= deadline:
            raise GitLabError('GitLab 分页查询超时，请稍后重试')
        # Only request a fixed endpoint on the configured host. Never forward the token to redirects.
        client = http.client.HTTPSConnection(base.hostname, base.port, timeout=8)
        try:
            path = f'{base.path}/api/v4/users?per_page={limit}&page={page}&order_by=id&sort=asc'
            client.request('GET', path, headers={'PRIVATE-TOKEN': token, 'Accept': 'application/json'})
            response = client.getresponse()
            if response.status in (401, 403):
                raise GitLabError('GitLab 拒绝访问，请检查令牌有效期和管理员只读权限')
            if response.status != 200:
                raise GitLabError(f'GitLab 返回 HTTP {response.status}，请检查地址和访问限制')
            batch = json.loads(response.read(8 * 1024 * 1024))
            if not isinstance(batch, list) or (not batch and page == 1):
                raise GitLabError('GitLab 未返回有效用户列表')
            for user in batch:
                if not isinstance(user, dict) or not user.get('username'):
                    raise GitLabError('GitLab 用户数据格式异常')
                if not isinstance(user.get('identities'), list) or 'current_sign_in_at' not in user:
                    raise GitLabError('缺少 LDAP 身份或登录字段，请使用可读取全部用户详情的管理员 read_api 令牌')
            users.extend(batch)
            next_page = response.getheader('X-Next-Page')
            if test or not batch or next_page == '' or (next_page is None and len(batch) < limit):
                return users
        except ssl.SSLCertVerificationError:
            raise GitLabError('GitLab 证书验证失败，请检查证书域名和后端信任链') from None
        except (OSError, http.client.HTTPException, ValueError):
            raise GitLabError('无法读取 GitLab API，请检查地址、网络和返回格式') from None
        finally:
            client.close()
    raise GitLabError('用户列表超过分页限制，未覆盖上次同步结果')


def dn_key(dn):
    try:
        return tuple((key.lower(), value.casefold(), sep) for key, value, sep in parse_dn(dn, strip=True))
    except (LDAPInvalidDnError, TypeError):
        return None


def associate(users, directory):
    by_dn = {}
    for sam, name, dn in directory:
        key = dn_key(dn)
        if key:
            by_dn[key] = (sam, name)
    rows = []
    for user in users:
        ldap = [i for i in user['identities'] if str(i.get('provider', '')).lower().startswith('ldap')]
        matches = {by_dn[key] for identity in ldap
                   if (key := dn_key(identity.get('extern_uid') or '')) in by_dn}
        account, name = next(iter(matches)) if len(matches) == 1 else ('', '')
        rows.append(dict(username=user['username'], state=user.get('state', ''), account=account,
                         name=name, linked=bool(ldap), login=user.get('current_sign_in_at') or user.get('last_sign_in_at'),
                         activity=user.get('last_activity_on')))
    return rows
