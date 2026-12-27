"""Field allowlists for the administrator change history. Never persist request bodies."""
PROFILE = dict(name='姓名/描述', department='部门', email='邮箱', manager='直属领导')
ADMIN = dict(role='管理员角色', permissions='操作权限', is_active='账号启用')
SYSTEM = dict(company_name='公司名称', admin_title='后台标题', admin_session_minutes='管理员会话（分钟）',
              super_admin_session_minutes='超级管理员会话（分钟）', allow_delete_user='允许删除用户',
              security_brand='提醒署名', security_notice='安全提示', password_expire_days='密码有效期（天）',
              password_reminder_days='提前提醒天数', password_reminder_enabled='启用到期提醒',
              password_reminder_batch_size='每批发送数量', password_reminder_auto_time='自动发送时间')
RULE = dict(mode='匹配方式', prefix='计算机前缀', digits='工号位数', letters='允许字母后缀',
            hyphen='允许连字符后缀', ignore_case='忽略大小写')
USAGE = dict(enabled='登录上报', domain='域', days='统计周期（天）', exclude='排除账号', url='上报地址',
             scope='上报范围', computer='测试计算机', username='测试账号')
POLICY = dict(relax_min_password_length_limits='放宽长度限制', complexity_enabled='密码复杂度',
              min_password_length='密码最小长度', min_age_days='密码最短期限（天）',
              max_age_days='密码最长期限（天）', password_history_count='密码历史次数',
              reversible_encryption_enabled='可逆加密', min_password_length_audit='密码长度审核',
              seconds='空闲锁屏（秒）', mode='USB 访问', enabled='软件下发', source='软件源', name='软件名称')
ENTERPRISE = dict(
    EMPLOYEE_PREFIX='工号前缀', EMPLOYEE_DIGITS='工号位数', SEQUENCE_START='起始编号', SEQUENCE_END='结束编号',
    UPN_SUFFIX='域后缀', AD_SERVER='域控主机', AD_PORT='LDAPS 端口', AD_BASE_DN='域 DN', AD_USER_OU='员工目录',
    AD_COMPUTER_OU='计算机目录', AD_BIND_USER='绑定账号', GPO_LDAP_SERVER='策略域控', MAIL_SERVER='邮件服务器',
    MAIL_PORT='邮件端口', MAIL_USERNAME='发件邮箱', BASE_URL='平台地址', PASSWORD_CHANGE_BASE_URL='改密地址',
    DEFAULT_CC_EMAIL='默认抄送', DOMAIN_DEFAULT_CC_EMAIL='域账号抄送', DINGTALK_LOGIN_ENABLED='钉钉登录',
    DINGTALK_LOGIN_REDIRECT_URI='登录回调地址', DINGTALK_LOGIN_TIMEOUT_SECONDS='钉钉超时（秒）',
    DINGTALK_LOGIN_STATE_TTL_SECONDS='授权有效期（秒）', HEALTH_DINGTALK_ENABLED='健康检查钉钉告警',
    GPO_PASSWORD_POLICY_ENABLED='接入密码策略', GPO_PASSWORD_POLICY_WRITE_ENABLED='密码策略写入',
    GPO_PASSWORD_POLICY_GUID='密码策略 GUID', GPO_ENDPOINT_POLICY_ENABLED='接入设备策略',
    GPO_ENDPOINT_POLICY_WRITE_ENABLED='设备策略写入', GPO_ENDPOINT_LOCK_GUID='锁屏策略 GUID',
    GPO_ENDPOINT_USB_GUID='USB 策略 GUID', GPO_ENDPOINT_SOFTWARE_GUID='软件策略 GUID',
    GPO_SOFTWARE_SOURCE_ROOT='软件共享目录', GPO_SMB_USERNAME='SMB 账号', VPN_URL='VPN 地址',
    ASSET_URL='资产地址', SHARE_URL='共享地址', AD_URL='AD 平台地址', WIFI_OFFICE='办公 Wi-Fi 名称',
    WIFI_MOBILE='移动 Wi-Fi 名称')
PROTECTED = dict(AD_BIND_PASSWORD='绑定密码', MAIL_PASSWORD='邮箱授权码', GPO_SMB_PASSWORD='SMB 密码',
                 DINGTALK_LOGIN_CLIENT_SECRET='钉钉应用密钥', DINGTALK_LOGIN_CLIENT_ID='钉钉应用标识',
                 AD_PRECREATE_DEFAULT_PASSWORD='预建默认密码', HEALTH_DINGTALK_WEBHOOK='机器人 Webhook',
                 HEALTH_DINGTALK_SECRET='机器人加签密钥', GPO_LDAP_CA_CERTS_FILE='CA 证书')


def diff(labels, before, after):
    changes = []
    for key, label in labels.items():
        if key not in after or before.get(key) == after[key]:
            continue
        if key.lower().endswith('url') or key.endswith('_URI'):
            urls = [str(before.get(key, '')), str(after[key])]
            if any(any(marker in url.lower() for marker in ('?', '#', '@', ';stok=')) for url in urls):
                changes.append(dict(label=label, hidden=True))
                continue
        changes.append(dict(label=label, before=before.get(key), after=after[key]))
    return changes


def enterprise_diff(before, after):
    changes = diff(ENTERPRISE, before, after)
    for key, label in PROTECTED.items():
        if key in after and before.get(key) != after[key]:
            changes.append(dict(label=label, hidden=True))
    return changes


def account_state(old, disabled):
    if not str(old).isdigit():
        return []
    return diff({'enabled': '账号启用'}, {'enabled': not (int(old) & 2)}, {'enabled': not disabled})
