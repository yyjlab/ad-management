const enterpriseUI = (() => {
    const api = '/api/admin/settings/enterprise';
    const tabs = {company:'企业配置', ad:'AD 连接', mail:'邮件通知', gpo:'组策略', integrations:'第三方集成', computer:'计算机', security:'安全设置'};
    const sections = {
        identity: ['company','工号与域账号', [
            ['EMPLOYEE_PREFIX','工号前缀'], ['EMPLOYEE_DIGITS','数字位数','number'],
            ['SEQUENCE_START','起始编号','number'], ['SEQUENCE_END','结束编号','number'],
            ['UPN_SUFFIX','账号域后缀','text','留空使用 AD 域名'],
            ['AD_PRECREATE_DEFAULT_PASSWORD','旧版预建默认密码','password']
        ]],
        links: ['company','网络与默认快捷入口', [
            ['WIFI_OFFICE','办公 Wi-Fi 名称'], ['WIFI_MOBILE','移动 Wi-Fi 名称'],
            ['VPN_URL','VPN 管理地址','url'], ['ASSET_URL','资产系统','url'],
            ['SHARE_URL','共享站点','url'], ['AD_URL','AD 平台','url']
        ]],
        ad: ['ad','域控制器', [
            ['AD_SERVER','域控主机名','text','dc01.example.com'], ['AD_PORT','LDAPS 端口','number'],
            ['AD_BASE_DN','域 DN','text','DC=example,DC=com'], ['AD_USER_OU','员工目录','text','OU=Staff,DC=example,DC=com'],
            ['AD_COMPUTER_OU','计算机目录','text','留空使用域根'], ['GPO_LDAP_SERVER','策略与改密域控主机名','text','留空使用上方域控'],
            ['AD_BIND_USER','绑定账号','text','账号@域名'], ['AD_BIND_PASSWORD','绑定密码','password'],
            ['GPO_LDAP_CA_CERTS_FILE','CA 证书','file']
        ]],
        mail: ['mail','发件邮箱', [
            ['MAIL_SERVER','SMTP 服务器（SSL）'], ['MAIL_PORT','端口','number'],
            ['MAIL_USERNAME','发件邮箱','email'], ['MAIL_PASSWORD','密码或授权码','password']
        ]],
        notice: ['mail','邮件链接与抄送', [
            ['BASE_URL','平台根地址','url',location.origin], ['PASSWORD_CHANGE_BASE_URL','改密站点根地址','url','留空沿用平台根地址'],
            ['DEFAULT_CC_EMAIL','账号通知默认抄送','text','多个邮箱用英文逗号分隔'], ['DOMAIN_DEFAULT_CC_EMAIL','域账号开通默认抄送','text','多个邮箱用英文逗号分隔']
        ]],
        gpo: ['gpo','域策略连接', [
            ['GPO_PASSWORD_POLICY_ENABLED','接入密码策略','checkbox'], ['GPO_PASSWORD_POLICY_WRITE_ENABLED','允许写入密码策略','checkbox'],
            ['GPO_ENDPOINT_POLICY_ENABLED','接入设备策略','checkbox'], ['GPO_ENDPOINT_POLICY_WRITE_ENABLED','允许写入设备策略','checkbox'],
            ['GPO_PASSWORD_POLICY_GUID','密码策略 GUID'], ['GPO_ENDPOINT_LOCK_GUID','锁屏策略 GUID'],
            ['GPO_ENDPOINT_USB_GUID','USB 策略 GUID'], ['GPO_ENDPOINT_SOFTWARE_GUID','软件策略 GUID'],
            ['GPO_SMB_USERNAME','SMB 账号','text','留空复用 AD 绑定账号'], ['GPO_SMB_PASSWORD','SMB 密码','password'],
            ['GPO_SOFTWARE_SOURCE_ROOT','软件源共享根目录']
        ]],
        dingtalk: ['integrations','钉钉登录', [
            ['DINGTALK_LOGIN_CLIENT_ID','Client ID'], ['DINGTALK_LOGIN_CLIENT_SECRET','Client Secret','password'],
            ['DINGTALK_LOGIN_REDIRECT_URI','回调地址','url',location.origin + '/api/admin/dingtalk/callback'],
            ['DINGTALK_LOGIN_TIMEOUT_SECONDS','连接超时（秒）','number'], ['DINGTALK_LOGIN_STATE_TTL_SECONDS','授权有效期（秒）','number'],
            ['DINGTALK_LOGIN_ENABLED','启用钉钉登录','checkbox']
        ]],
        health: ['integrations','健康检查告警', [
            ['HEALTH_DINGTALK_WEBHOOK','钉钉群机器人 Webhook','password'],
            ['HEALTH_DINGTALK_SECRET','加签密钥（选填）','password'],
            ['HEALTH_DINGTALK_ENABLED','启用钉钉告警','checkbox']
        ]]
    };
    const nav = document.getElementById('settingsTabs');
    const root = document.getElementById('enterpriseForms');
    const error = document.getElementById('settingsError');
    let active = 'company', csrf = '', versions = {}, loadId = 0;
    let target = '';
    function select(key, section = '') {
        active = key;
        target = section;
        for (const b of nav.children) b.setAttribute('aria-pressed', String(b.dataset.tab === key));
        document.querySelectorAll('#page-settings [data-settings]').forEach(el => el.hidden = el.dataset.settings !== key);
    }
    function element(parent, tag, text='', cls='') {
        const el = document.createElement(tag);
        el.textContent = text;
        el.className = cls;
        parent.append(el);
        return el;
    }
    for (const [key,title] of Object.entries(tabs)) {
        const button = element(nav,'button',title);
        button.dataset.tab = key;
        button.onclick = () => select(key);
    }
    select(active);

    function render(section, values, previous) {
        const [tab,title,fields] = sections[section];
        const form = document.createElement('form');
        form.className = 'card';
        form.dataset.settings = tab;
        form.hidden = active !== tab;
        form.autocomplete = 'off';
        element(form,'h2',title);
        const grid = element(form,'div','','form-grid');
        for (const [key,label,type='text',hint=''] of fields) {
            const group = element(grid,'div','','form-group');
            const exists = values.configured.includes(key);
            const caption = element(group,'label',label + (type==='file' && exists ? '（已配置）' : ''));
            const input = element(group,'input');
            input.type = type;
            input.name = key;
            caption.htmlFor = input.id = 'setting-' + key;
            input.placeholder = hint;
            input.spellcheck = false;
            if (type === 'password') {
                input.autocomplete = 'new-password';
                input.placeholder = exists ? '已保存，留空保留' : '未设置';
            } else if (type === 'checkbox') {
                input.checked = values[key];
                caption.className='setting-flag';
                caption.prepend(input);
            } else if (type === 'file') {
                input.accept = '.pem,.cer,.crt,.der';
            } else {
                input.value = values[key] ?? '';
                if (!values[key] && (key === 'BASE_URL' || key === 'DINGTALK_LOGIN_REDIRECT_URI')) input.value = hint;
                input.required = type === 'number';
                if (key === 'AD_SERVER') input.onchange = () => {
                    const parts = input.value.trim().split('.');
                    if (parts.length > 2 && !/^\d+$/.test(parts[0]) && !form.elements.AD_BASE_DN.value)
                        form.elements.AD_BASE_DN.value = parts.slice(1).map(v => 'DC=' + v).join(',');
                };
            }
        }
        const actions = element(form,'div','','action-row');
        if (['ad','mail','dingtalk','gpo','health'].includes(section)) {
            const test = element(actions,'button',section === 'health' ? '发送测试消息' : '测试连接','btn btn-light');
            test.type='button';
            test.onclick = () => { if (form.reportValidity()) submit(true); };
        }
        element(actions,'button','保存' + title,'btn btn-primary').type='submit';
        const status = element(actions,'span','','hint');
        status.setAttribute('role','status');
        form.onsubmit = event => { event.preventDefault(); submit(false); };
        form.oninput = () => { status.textContent=''; };
        async function submit(testing) {
            if (!testing && !(await confirmYes('保存' + title))) return;
            const body = {section, version:versions[section] || 0, action:testing?'test':'save', fields:{}};
            if (!testing) body.confirm_text = 'YES';
            const controls = Array.from(form.elements);
            controls.forEach(el=>el.disabled=true);
            status.className='hint';
            status.textContent=testing?(section === 'health' ? '正在发送…' : '正在测试连接…'):'正在保存…';
            try {
                for (const [key] of fields) {
                    const input = form.elements.namedItem(key);
                    if (input.type === 'file') {
                        const file = input.files[0];
                        if (!file) continue;
                        if (file.size > 98304) throw new Error('CA 证书不能超过 96 KB');
                        const bytes = new Uint8Array(await file.arrayBuffer());
                        body.certificate = btoa(Array.from(bytes,b=>String.fromCharCode(b)).join(''));
                    } else {
                        body.fields[key] = input.type === 'checkbox' ? input.checked :
                            input.type === 'number' ? Number(input.value) : input.value;
                    }
                }
                const result = await apiFetch(api, {method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body)});
                if (!result.success) throw new Error(result.message || '操作失败');
                if (testing) {
                    status.className='hint ok';
                    status.textContent = result.message;
                } else {
                    versions[section] = result.version;
                    if (section==='identity') {
                        enterpriseUI.rule = {prefix:result.values.EMPLOYEE_PREFIX,digits:result.values.EMPLOYEE_DIGITS};
                        document.getElementById('precreatePrefix').value='';
                    }
                    render(section, result.values, form);
                    showToast('success',title + '已保存');
                }
            } catch(e) {
                status.textContent = e.message || '操作失败';
                status.className = 'hint error';
            } finally {
                controls.forEach(el=>el.disabled=false);
            }
        }
        if (previous) previous.replaceWith(form); else root.append(form);
    }
    async function load() {
        const id = ++loadId;
        root.replaceChildren();
        error.textContent='';
        if (currentRole !== 'super_admin') return;
        try {
            const data = await apiFetch(api, {cache:'no-store'});
            if (id !== loadId) return;
            if (!data.success) throw new Error(data.message);
            versions = data.versions;
            csrf = data.csrf_token;
            for (const key of Object.keys(sections)) render(key, data.values);
            if (target) {
                const field = target === 'gitlab' ? 'gitlabUrl' : 'setting-' + sections[target][2][0][0];
                document.getElementById(field)?.focus();
                target = '';
            }
        } catch (e) {
            error.textContent = e.message || '企业配置读取失败';
        }
    }
    return {load, select, rule:{prefix:'emp',digits:6}, validPrefix(value) {
        const {prefix,digits} = this.rule;
        return value.startsWith(prefix) && value.length === prefix.length + digits - 2 && /^[0-9]+$/.test(value.slice(prefix.length));
    }};
})();
