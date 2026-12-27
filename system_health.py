"""Read-only probes and redacted notifications for the administrator dashboard."""
import base64
import hashlib
import hmac
import http.client
import json
import re
import smtplib
import ssl
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

from cryptography import x509
from flask import current_app
from ldap3.core.exceptions import LDAPBindError

import gitlab_accounts as gitlab


def webhook_token(url):
    match = re.fullmatch(r'https://oapi\.dingtalk\.com/robot/send\?access_token=([A-Za-z0-9_-]{1,256})', url)
    if not match:
        raise ValueError('请填写钉钉群机器人的完整 Webhook 地址')
    return match.group(1)


def send_dingtalk(config, text):
    params = {'access_token': webhook_token(config['HEALTH_DINGTALK_WEBHOOK'])}
    secret = config['HEALTH_DINGTALK_SECRET']
    if secret:
        stamp = str(int(time.time() * 1000))
        signature = hmac.digest(secret.encode(), f'{stamp}\n{secret}'.encode(), 'sha256')
        params.update(timestamp=stamp, sign=base64.b64encode(signature).decode())
    body = json.dumps({'msgtype': 'text', 'text': {'content': text}}, ensure_ascii=False).encode()
    conn = http.client.HTTPSConnection('oapi.dingtalk.com', timeout=8)
    try:
        conn.request('POST', '/robot/send?' + urlencode(params), body, {'Content-Type': 'application/json'})
        response = conn.getresponse()
        if response.status != 200 or json.loads(response.read(65536)).get('errcode') != 0:
            raise ValueError('钉钉拒绝接收消息')
    finally:
        conn.close()


def notify(config, rows, previous):
    """Only remember successfully delivered issues. Retry on the next check after a failure."""
    issues = [row for row in rows if row['status'] in ('error', 'warn')]
    if not config['HEALTH_DINGTALK_ENABLED'] or not issues:
        return '', False
    identity = [config['HEALTH_DINGTALK_WEBHOOK'],
                [(r['key'], r['status'], r.get('stage')) for r in issues]]
    fingerprint = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    if fingerprint == previous:
        return previous, False
    text = '系统健康检查：' + str(len(issues)) + ' 项需关注\n'
    text += '\n'.join(f"{r['name']}：{r['detail']}" for r in issues)
    try:
        send_dingtalk(config, text)
    except Exception as exc:
        current_app.logger.warning('健康检查钉钉告警发送失败：%s', type(exc).__name__)
        return previous, True
    return fingerprint, False


def row(key, name, status, detail):
    return dict(key=key, name=name, status=status, detail=detail)


def probe_result(key, name, callback, success, failure):
    try:
        callback()
        return row(key, name, 'ok', success)
    except Exception as exc:
        # Library exceptions can contain directory names, URLs and credentials.
        current_app.logger.warning('健康检查 %s：%s', key, type(exc).__name__)
        if isinstance(exc, smtplib.SMTPAuthenticationError):
            failure = '认证失败，请检查发件邮箱和授权码'
        elif isinstance(exc, LDAPBindError):
            failure = '绑定失败，请检查绑定账号和密码'
        elif key == 'ad' and (getattr(exc, 'verify_code', None) == 10 or 'certificate has expired' in str(exc).lower()):
            return row(key, name, 'error', '域控证书链已过期，无法连接')
        elif isinstance(exc, ssl.SSLCertVerificationError) or 'CERTIFICATE_VERIFY_FAILED' in str(exc):
            failure = '证书验证失败，请检查主机名、有效期和信任链'
        elif isinstance(exc, (ValueError, gitlab.GitLabError)) and key == 'gitlab':
            failure = '无法读取 GitLab 用户，请检查地址、令牌和只读权限'
        elif isinstance(exc, TimeoutError):
            failure = '连接超时，请检查网络和服务状态'
        return row(key, name, 'error', failure)


def certificate_result(source, *, ca=False):
    key, name = ('ca', 'AD 信任证书') if ca else ('cert', 'AD 域控证书')
    if not source:
        return row(key, name, 'skip', '未取得域控证书')
    try:
        der = source
        if ca:
            with Path(source).open('rb') as f:
                der = f.read(98304)
        if b'-----BEGIN CERTIFICATE' in der:
            cert = min(x509.load_pem_x509_certificates(der), key=lambda c: c.not_valid_after_utc)
        else:
            cert = x509.load_der_x509_certificate(der)
    except OSError:
        return row(key, name, 'error', '无法读取信任证书文件')
    except ValueError:
        return row(key, name, 'error', '无法解析证书')
    now = datetime.now(timezone.utc)
    remaining = cert.not_valid_after_utc - now
    expires = cert.not_valid_after_utc.astimezone().strftime('%Y-%m-%d %H:%M')
    # A new certificate or a new threshold merits an alert, not each day's countdown.
    stage = next((d for d in (0, 1, 3, 7, 14, 30) if remaining <= timedelta(days=d)), None)
    state = 'warn' if stage else 'ok'
    detail = f'剩余 {remaining.days} 天' if remaining.days else '不足 1 天'
    if stage == 0:
        state, detail = 'error', '已过期'
    elif cert.not_valid_before_utc > now:
        state, detail = 'error', '尚未生效'
    return dict(row(key, name, state, f'{expires} 到期，{detail}'), stage=f'{expires}:{stage}')


def reminder_result(now, enabled, auto_time, latest, enabled_since):
    name = '密码到期提醒'
    if not enabled:
        return row('reminder', name, 'skip', '未启用')
    hour, minute = map(int, auto_time.split(':'))
    due = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if now < due + timedelta(minutes=30):
        due -= timedelta(days=1)
    if not latest or latest.run_date < due.date().isoformat():
        if enabled_since and enabled_since > due:
            return row('reminder', name, 'skip', f'等待首次执行（{auto_time}）')
        return row('reminder', name, 'warn', f'{due:%m-%d %H:%M} 未找到定时执行记录')
    if latest.status == 'running':
        overdue = latest.run_date <= due.date().isoformat()
        return row('reminder', name, 'warn' if overdue else 'skip', '任务长时间未完成' if overdue else '扫描中')
    if latest.status != 'done':
        return row('reminder', name, 'error', f'{latest.run_date} 自动扫描失败')
    failed = re.search(r'失败\s*(\d+)', latest.message or '')
    if failed and int(failed[1]):
        return row('reminder', name, 'warn', f'{latest.run_date} 有 {failed[1]} 封邮件发送失败')
    return row('reminder', name, 'ok', f'{latest.run_date} 自动扫描完成')


def connections(config, probe, git):
    results = []
    cert = None
    if config['AD_SERVER']:
        def read_ad():
            nonlocal cert
            cert = probe('ad', config, read_certificate=True)

        ad = probe_result('ad', 'AD 域控', read_ad, '绑定和目录读取正常', '请检查 LDAPS、域 DN 和目录权限')
    else:
        ad = row('ad', 'AD 域控', 'skip', '未配置')
    results.extend([ad, certificate_result(cert)])
    if config['GPO_LDAP_CA_CERTS_FILE']:
        results.append(certificate_result(config['GPO_LDAP_CA_CERTS_FILE'], ca=True))

    if not (config['GPO_PASSWORD_POLICY_ENABLED'] or config['GPO_ENDPOINT_POLICY_ENABLED']):
        results.append(row('gpo', '组策略', 'skip', '未启用'))
    elif ad['status'] != 'ok':
        results.append(row('gpo', '组策略', 'skip', '等待 AD 连接恢复'))
    else:
        results.append(probe_result('gpo', '组策略', lambda: probe('gpo', config),
                                    '已配置策略读取正常', '请检查策略 GUID、SYSVOL 和读取权限'))

    if config['MAIL_SERVER']:
        results.append(probe_result('mail', 'SMTP 邮件', lambda: probe('mail', config),
                                    '邮箱认证成功', '请检查 SMTP 地址、端口和授权码'))
    else:
        results.append(row('mail', 'SMTP 邮件', 'skip', '未配置'))

    if git:
        def read_gitlab():
            token = gitlab.resolve_token(current_app.secret_key, git.url, '', git)
            gitlab.fetch_users(git.url, token, test=True)

        results.append(probe_result('gitlab', 'GitLab', read_gitlab, '用户接口可读取', '接口访问失败'))
    else:
        results.append(row('gitlab', 'GitLab', 'skip', '未配置'))
    if config['DINGTALK_LOGIN_ENABLED']:
        results.append(probe_result('dingtalk', '钉钉登录', lambda: probe('dingtalk', config),
                                    '应用凭据验证成功', '请检查应用凭据和网络'))
    else:
        results.append(row('dingtalk', '钉钉登录', 'skip', '未启用'))
    return results
