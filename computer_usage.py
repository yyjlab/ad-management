"""Login observations are hints for manual review, never authoritative asset assignments."""
import hashlib
import hmac
import json
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit


PATH = '/api/client/computer_checkin'
ACCOUNT = re.compile(r'[A-Za-z0-9_.-]{1,50}')
COMPUTER = re.compile(r'[A-Za-z0-9_.-]{1,80}')


def defaults(base):
    domain = next((v[3:] for v in base.split(',') if v.lower().startswith('dc=')), '')
    return dict(enabled=False, domain=domain.upper(), days=30, exclude='administrator',
                url='', scope='test', computer='', username='')


def validate(value):
    if not isinstance(value, dict) or type(value.get('enabled')) is not bool:
        raise ValueError('上报设置格式错误')
    days = value.get('days')
    if type(days) is not int or not 3 <= days <= 90:
        raise ValueError('统计周期应为 3 至 90 天')
    scope = value.get('scope')
    if scope not in ('test', 'domain'):
        raise ValueError('请选择上报范围')
    url = str(value.get('url', '')).strip().rstrip('/')
    if url and not url.endswith(PATH):
        url += PATH
    if url:
        try:
            parsed = urlsplit(url)
            valid = (parsed.hostname and parsed.port != 0 and parsed.path == PATH and
                     re.fullmatch(r'https?://[a-zA-Z0-9_.:\[\]-]+' + PATH, url))
        except ValueError:
            valid = False
        if not valid:
            raise ValueError('请填写平台地址或完整的登录上报接口地址')
    domain = str(value.get('domain', '')).strip().upper()
    computer = str(value.get('computer', '')).strip().upper() if scope == 'test' else ''
    username = str(value.get('username', '')).strip().lower() if scope == 'test' else ''
    if value['enabled']:
        if not url or not ACCOUNT.fullmatch(domain):
            raise ValueError('请填写上报地址和 Windows 登录域')
        if scope == 'test' and not (COMPUTER.fullmatch(computer) and ACCOUNT.fullmatch(username)):
            raise ValueError('测试范围必须指定一台计算机和一个域账号')
    excluded = sorted(set(re.split(r'[\s,，]+', str(value.get('exclude', '')).lower())) - {''})
    if any(not ACCOUNT.fullmatch(item) for item in excluded):
        raise ValueError('排除账号请填写域账号，用逗号分隔')
    config = dict(enabled=value['enabled'], days=days, exclude=','.join(excluded), url=url,
                  domain=domain, scope=scope, computer=computer, username=username)
    if len(json.dumps(config)) > 500:
        raise ValueError('上报地址或排除账号列表过长')
    return config


def report_key(secret, config):
    # Only a submission key goes to the client. Changing scope invalidates previous scripts.
    scope = [config[k] for k in ('url', 'domain', 'scope', 'computer', 'username')]
    return hmac.new(str(secret).encode(), ('computer-report:' + json.dumps(scope)).encode(),
                    hashlib.sha256).hexdigest()


def login_script(config, key):
    template = Path(__file__).with_name('computer_logon.ps1').read_text(encoding='utf-8')
    values = dict(config, key=key)
    script = re.sub(r'@@([a-z]+)@@', lambda m: values[m[1]].replace("'", "''"), template)
    return script.replace('\n', '\r\n').encode('utf-8-sig')


def serial_text(value):
    serial = str(value or '').strip()[:80]
    if serial.lower() in ('unknown', 'none', 'default string', 'system serial number',
                          'to be filled by o.e.m.', 'not specified', '0'):
        return ''
    return serial


def summarize(events, config, users):
    """One row per (computer, account, day); multiple sign-ins on one day get one vote."""
    excluded = set(config['exclude'].split(',')) | {'administrator'}
    computers = defaultdict(dict)
    for event in events:
        if event.domain != config['domain']:
            continue
        account = event.username
        key = event.computer_name.upper()
        observed = computers[key]
        item = observed.setdefault(account, dict(account=account, name=users.get(account, ''), days=0,
                                                  excluded=account in excluded, last='', serials=set()))
        item['days'] += 1
        item['last'] = max(item['last'], event.last_seen.strftime('%Y-%m-%d %H:%M:%S'))
        if event.serial:
            item['serials'].add(event.serial.upper())
        if event.other_serial:
            item['serials'].add(event.other_serial.upper())
    result = {}
    for key, accounts in computers.items():
        people = sorted(accounts.values(), key=lambda p: (p['days'], p['last']), reverse=True)
        serials = sorted(set().union(*(p.pop('serials') for p in people)))
        candidates = [p for p in people if not p['excluded']]
        owner = None
        if len(serials) > 1:
            reason = '同名计算机有多个序列号'
        elif not candidates:
            reason = '仅排除账号上报'
        elif not candidates[0]['name']:
            reason = '未找到对应域账号'
        elif candidates[0]['days'] < 3:
            reason = '有效登录不足 3 天'
        elif candidates[0]['days'] * 5 < sum(p['days'] for p in candidates) * 3:
            reason = '多人使用，需核实'
        else:
            owner = candidates[0]
            reason = ''
        result[key] = dict(people=people, serials=serials, owner=owner, reason=reason,
                           last=max(p['last'] for p in people))
    return result


def status(summary, matched):
    if not summary:
        return '未上报'
    if not summary['owner']:
        return '待核实'
    if not matched:
        return '命名异常'
    return '一致' if summary['owner']['account'] == matched.lower() else '使用人不一致'
