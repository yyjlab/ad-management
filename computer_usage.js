const usageUI = (() => {
    const el = id => document.getElementById(id);
    const form = el('checkinForm');
    let view = 'lookup', filter = '全部', saved = null;
    const post = (url, payload) => apiFetch('/api/admin/' + url, {
        method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)
    });

    function settings() {
        return {
            enabled: el('checkinEnabled').value === 'on',
            scope: el('checkinScope').value,
            computer: el('checkinComputer').value.trim(),
            username: el('checkinUsername').value.trim(),
            domain: el('checkinDomain').value.trim(),
            url: el('checkinUrl').value.trim(),
            days: Number(el('checkinDays').value),
            exclude: el('checkinExclude').value.trim()
        };
    }

    function updateSettings() {
        const value = settings();
        const test = value.scope === 'test';
        form.querySelectorAll('[data-test-target]').forEach(group => {
            group.hidden = !test;
            group.querySelector('input').required = test && value.enabled;
        });
        el('checkinDownload').disabled = !value.enabled || JSON.stringify(value) !== saved;
        el('checkinMessage').textContent = value.enabled
            ? '更改范围、目标、登录域或接口地址后，需重新下载并部署脚本。' : '登录上报已关闭';
    }

    function configure(config) {
        if (!config) return;
        el('checkinEnabled').value = config.enabled ? 'on' : 'off';
        el('checkinScope').value = config.scope;
        el('checkinComputer').value = config.computer;
        el('checkinUsername').value = config.username;
        el('checkinDomain').value = config.domain;
        el('checkinUrl').value = config.url || location.origin + '/api/client/computer_checkin';
        el('checkinDays').value = config.days;
        el('checkinExclude').value = config.exclude;
        saved = JSON.stringify(settings());
        el('checkinSave').disabled = false;
        updateSettings();
    }

    form.addEventListener('input', updateSettings);
    form.addEventListener('submit', async event => {
        event.preventDefault();
        const config = settings();
        const target = config.scope === 'test' ? config.computer + ' / ' + config.username : '域内所有已部署脚本的计算机';
        if (!await confirmYes('保存登录上报设置', config.enabled ? '接收范围：' + target : '停止接收新的登录记录')) return;
        el('checkinSave').disabled = true;
        try {
            const result = await post('settings/checkin', {settings:config, confirm_text:'YES'});
            if (result.success) configure(result.settings);
            showToast(result.success ? 'success' : 'error', result.message);
        } catch { showToast('error', '保存登录上报设置失败'); }
        finally { el('checkinSave').disabled = false; }
    });

    el('checkinDownload').onclick = async () => {
        el('checkinDownload').disabled = true;
        try {
            const response = await fetch('/api/admin/settings/checkin/script', {
                method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({settings:settings()})
            });
            if (!response.ok || !response.headers.get('Content-Disposition')) {
                throw new Error((await response.json()).message || '下载失败');
            }
            const link = document.createElement('a');
            link.href = URL.createObjectURL(await response.blob());
            link.download = 'computer_logon.ps1';
            link.click();
            setTimeout(() => URL.revokeObjectURL(link.href), 15000);
        } catch (error) { showToast('error', error.message); }
        finally { updateSettings(); }
    };
    el('checkinResults').onclick = () => switchPage('computers', {usage:'history'});

    function panorama(user) {
        const p = user.panorama || {};
        const fields = [];
        const add = (label, content, note = '') => fields.push(`<div><dt>${escAttr(label)}</dt><dd>${content}${note ? `<small>${escAttr(note)}</small>` : ''}</dd></div>`);
        const devices = user.computers || [];
        add('命名关联 · ' + devices.length + ' 台', devices.map(c => escAttr(c.name)).join('、') || '未关联');
        if (p.reported) {
            add(`近 ${p.days} 天登录上报 · ${p.reported.length} 台`,
                p.reported.map(c => `${escAttr(c.name)} · ${c.days} 天`).join('<br>') || '暂无记录',
                p.reported.length ? '最近上报 ' + p.reported[0].last : '');
        }
        if (p.gitlab) {
            const g = p.gitlab;
            const accounts = g.rows.map(row => {
                const state = {active:'正常',blocked:'已封禁',deactivated:'已停用',ldap_blocked:'LDAP 已封禁'}[row.state] || row.state;
                const time = row.login ? new Date(row.login).toLocaleString('zh-CN',{hour12:false}) : '无记录';
                return `${escAttr(row.username)} · ${escAttr(state)}<small>最近登录 ${time}</small>`;
            });
            add('GitLab', accounts.join('<br>') || (!g.configured ? '未配置' : g.synced ? '未关联' : '尚未同步'),
                g.stale ? '同步失败，当前为历史数据' : g.synced ? '同步于 ' + g.synced : '');
        }
        if ('vpn_notice' in p) {
            add('OpenVPN 开通通知', p.vpn_notice ? escAttr(p.vpn_notice.account) : '无发送记录',
                p.vpn_notice ? p.vpn_notice.sent + ' 已提交邮件，账号状态待核实' : '');
        }
        if (p.asset_query_available === false) add('资产领用', '未接入领用查询');
        return `<dl class="account-overview">${fields.join('')}</dl>`;
    }

    const tabs = [...document.querySelectorAll('#usageTabs button')];
    tabs.forEach(button => button.onclick = () => {
        select(button.dataset.usage);
        rememberPage('computers', {usage:view});
    });
    function select(mode) {
        view = tabs.some(t => t.dataset.usage === mode) ? mode : 'lookup';
        filter = '全部';
        el('usageSearch').value = '';
        tabs.forEach(t => t.classList.toggle('active', t.dataset.usage === view));
        el('computerLookupPanel').hidden = view !== 'lookup';
        el('usagePanel').hidden = view === 'lookup';
        render();
    }

    function primary(name, r = computerStatsData.usage?.summary[name.toUpperCase()]) {
        return r?.owner ? accountLink(r.owner.account, r.owner.name) : r ? '待核实' : '未上报';
    }

    function unavailable(message = '暂时无法读取上报数据，请刷新') {
        el('usageSummary').replaceChildren();
        el('usageRows').textContent = message;
        el('usageStatus').textContent = '';
    }

    function table(headers, rows) {
        if (!rows.length) return '<div class="empty">暂无匹配记录</div>';
        return `<table class="table"><thead><tr>${headers.map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table>`;
    }

    function render() {
        if (view === 'lookup') return;
        const data = computerStatsData.usage;
        if (!data) return unavailable('等待上报数据…');
        const history = view === 'history';
        const conflict = view === 'conflict';
        const query = el('usageSearch').value.trim().toLowerCase();
        const match = (...fields) => fields.some(f => String(f || '').toLowerCase().includes(query));
        const summary = el('usageSummary');
        const box = el('usageRows');
        el('usageTitle').textContent = history ? '每日上报记录' : conflict ? '命名异常与使用人不一致' : '使用人识别';
        const scope = data.enabled ? data.scope === 'test' ? '仅测试范围' : '域内上报' : '上报已关闭';
        el('usageStatus').textContent = `${scope} · 近 ${data.days} 天 · ` + (history
            ? '每台电脑每个账号每天保留最后一次上报' : '主要使用人至少登录 3 天，占有效账号登录天数的 60% 及以上');
        summary.replaceChildren();
        if (history) {
            box.innerHTML = table(['最后上报时间','计算机名','域账号','关联姓名','序列号'],
                data.history.filter(e=>match(e.computer,e.account,e.name,e.serial)).map(e =>
                    `<tr><td>${escAttr(e.last)}</td><td>${escAttr(e.computer)}</td><td>${escAttr(e.account)}</td><td>${e.name ? accountLink(e.account,e.name) : '未关联'}</td><td>${escAttr(e.serial || '-')}</td></tr>`));
            return;
        }
        const anomaly = row => ['命名异常','使用人不一致'].includes(row.usage_status);
        const rows = computerAllRows().filter(row => !row.is_infra && (!conflict || anomaly(row)));
        const groups = conflict ? ['全部','命名异常','使用人不一致'] : ['全部','已识别','命名异常','使用人不一致','待核实','未上报'];
        const inGroup = (r,key) => key === '全部' || (key === '已识别' ? anomaly(r) || r.usage_status === '一致' : r.usage_status === key);
        for (const label of groups) {
            const button = document.createElement('button');
            button.className = 'stat clickable' + (filter === label ? ' active' : '');
            button.setAttribute('aria-pressed', String(filter === label));
            button.innerHTML = `<div class="label">${label}</div><div class="num">${rows.filter(r => inGroup(r,label)).length}</div>`;
            button.onclick = () => { filter = label; render(); };
            summary.append(button);
        }
        const body = [];
        rows.sort((a,b) => (data.summary[b.name.toUpperCase()]?.last || '').localeCompare(data.summary[a.name.toUpperCase()]?.last || ''));
        for (const [i,r] of rows.entries()) {
            const s = data.summary[r.name.toUpperCase()];
            if (!inGroup(r,filter) || !(match(r.name,r.matched_name,r.matched_employee_id,s?.serials.join(' ')) ||
                s?.people.some(p=>match(p.account,p.name)))) continue;
            const owner = s?.owner;
            const notify = currentRole === 'super_admin' && anomaly(r) && r.status !== '已禁用';
            body.push(`<tr><td>${escAttr(r.name)}</td><td>${computerNameLink(r)}</td>
                <td>${primary(r.name)}${owner ? `<span class="hint">${escAttr(owner.account)} · ${owner.days} 天</span>` : ''}</td>
                <td>${escAttr(s?.last || '-')}</td><td><span class="${anomaly(r) ? 'usage-warning' : ''}">${escAttr(r.usage_status)}</span>${s?.reason ? `<span class="hint">${escAttr(s.reason)}</span>` : ''}</td>
                <td>${s ? `<button class="btn btn-light" data-index="${i}">查看</button>` : '-'}
                ${notify ? `<button class="btn btn-primary" data-index="${i}" data-notice>通知</button>` : ''}</td></tr>`);
        }
        box.innerHTML = table(['计算机名','命名关联','主要使用人','最近上报','核查结果','操作'], body);
        box.querySelectorAll('[data-index]').forEach(button => button.onclick = () => {
            const r = rows[button.dataset.index];
            const s = data.summary[r.name.toUpperCase()];
            if (button.hasAttribute('data-notice')) preview(r.name, s.owner.account);
            else details(r.name, s);
        });
    }
    el('usageSearch').oninput = render;
    const dialog = el('usageDialog');
    function details(name, summary) {
        el('usageDialogTitle').textContent = name + ' · 登录统计';
        el('usageDialogActions').hidden = true;
        el('usageDialogContent').innerHTML = table(['账号','姓名','登录天数','最近上报','判定'], summary.people.map(p =>
            `<tr><td>${escAttr(p.account)}</td><td>${escAttr(p.name || '未关联')}</td><td>${p.days}</td><td>${escAttr(p.last)}</td><td>${p.excluded ? '已排除' : p === summary.owner || p.account === summary.owner?.account ? '主要使用人' : '仅记录'}</td></tr>`))
            + `<p class="hint">序列号：${escAttr(summary.serials.join('、') || '未获取')}</p>`;
        dialog.showModal();
    }

    async function preview(computer, account) {
        const endpoint = 'computers/naming-notice';
        try {
            const data = await post(endpoint, {computer, account, action:'preview'});
            if (!data.success) return showToast('error', data.message);
            const p = data.preview;
            el('usageDialogTitle').textContent = p.subject;
            el('usageDialogContent').textContent = `收件人：${p.account} <${p.email}>\n\n${p.body}`;
            el('usageDialogActions').hidden = false;
            const send = el('usageSend');
            send.disabled = false;
            send.onclick = async () => {
                send.disabled = true;
                try {
                    const result = await post(endpoint, {computer, account, action:'send', ticket:data.ticket, confirm_text:'YES'});
                    showToast(result.success ? 'success' : 'error', result.message);
                } catch { showToast('error','请求中断，请核实邮件记录后再操作'); }
                finally { dialog.close(); }
            };
            dialog.showModal();
        } catch { showToast('error','无法获取通知预览'); }
    }
    return { configure, panorama, select, render, primary, unavailable };
})();
