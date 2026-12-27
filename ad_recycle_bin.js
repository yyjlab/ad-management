const recycleUI = (() => {
    const el = name => document.getElementById('recycle' + name);
    const tabs = [...el('Tabs').querySelectorAll('[data-bin]')];
    const endpoint = '/api/admin/recycle-bin';
    const states = {pending:'已提交，待核实', success:'已恢复', failed:'恢复失败', unknown:'结果待核实'};
    const dialog = el('Dialog'), search = el('Search'), size = 25;
    let tab, rows = [], page = 0, generation = 0, csrf, preview, writing = false;
    let canPurge = false, auto = false;

    function status(message, type = '') {
        el('Status').className = 'hint ' + type;
        el('Status').textContent = message;
    }

    function render() {
        const history = tab === 'history';
        const query = search.value.toLowerCase().trim();
        const list = rows.filter(r => (history || r.kind === tab) &&
            [r.account, r.name, r.description, r.target, r.operator, r.guid].some(v => v?.toLowerCase().includes(query)));
        const eligible = list.filter(row => !row.blocked);
        const purge = el('Purge');
        purge.hidden = history || !canPurge;
        purge.disabled = !eligible.length;
        purge.textContent = (query ? '永久删除筛选结果' : '一键永久删除') + '（' + eligible.length + '）';
        purge.onclick = () => previewPurge(eligible);
        const columns = history ? ['操作时间', '类型', '账号 / 计算机', '恢复位置', '操作人', '结果', '详情']
            : [tab === 'user' ? '登录账号' : '计算机名', '名称 / 描述', '原位置', '删除时间（估算）',
               '剩余天数（估算）', '平台操作人（参考）', '操作'];
        el('Head').innerHTML = '<tr>' + columns.map(c => '<th>' + c + '</th>').join('') + '</tr>';
        const body = el('Body');
        body.replaceChildren();
        for (const row of list.slice(page * size, (page + 1) * size)) {
            const tr = body.insertRow();
            const fields = history
                ? [row.created_at, row.kind === 'user' ? '用户' : '计算机', row.account, row.target,
                   row.operator, states[row.status], row.message]
                : [row.account, [...new Set([row.name, row.description].filter(Boolean))].join(' / '),
                   row.parent, row.deleted_at, row.remaining, row.operator];
            fields.forEach(value => tr.insertCell().textContent = fmt(value));
            tr.cells[history ? 2 : 0].title = row.guid;
            if (history) continue;
            const cell = tr.insertCell();
            if (row.blocked) {
                cell.textContent = row.blocked;
            } else {
                const button = document.createElement('button');
                button.className = 'account-link';
                button.textContent = '恢复';
                button.onclick = () => check(row.guid);
                cell.append(button);
                if (canPurge) {
                    const remove = document.createElement('button');
                    remove.className = 'account-link purge-link';
                    remove.textContent = '永久删除';
                    remove.onclick = () => previewPurge([row]);
                    cell.append(remove);
                }
            }
        }
        if (!list.length) {
            const cell = body.insertRow().insertCell();
            cell.colSpan = columns.length;
            cell.textContent = query ? '未找到匹配项' : history ? '暂无恢复记录' : '没有可见的已删除对象';
        }
        el('Scroll').hidden = false;
        el('Pager').hidden = list.length <= size;
        el('Count').textContent = `共 ${list.length} 条，第 ${page + 1} / ${Math.ceil(list.length / size)} 页`;
        el('Prev').disabled = !page;
        el('Next').disabled = (page + 1) * size >= list.length;
    }

    async function open(next = 'user', notice = '', type = 'success') {
        if (writing || currentRole !== 'super_admin') return;
        const id = ++generation;
        if (!tabs.some(b => b.dataset.bin === next)) next = 'user';
        if (next !== tab) search.value = '';
        tab = next;
        rememberPage('recycleBin', {tab});
        tabs.forEach(b => b.classList.toggle('active', b.dataset.bin === tab));
        el('Info').textContent = '';
        search.disabled = el('Pager').hidden = el('Scroll').hidden = true;
        el('Purge').hidden = el('Auto').hidden = true;
        rows = [];
        page = 0;
        const history = tab === 'history';
        status(notice || (history ? '正在读取恢复记录…' : '正在读取 AD 回收站…'));
        try {
            const data = await apiFetch(endpoint + (history ? '/history' : ''), {cache:'no-store'});
            if (id !== generation) return;
            if (!data.success) return status(notice + data.message, 'error');
            if (history) {
                el('Info').textContent = '最近 500 条平台恢复记录';
            } else {
                csrf = data.csrf;
                canPurge = !!data.purge_allowed;
                auto = !!data.auto_purge;
                el('Auto').hidden = !auto && (!canPurge || !data.enabled);
                el('Auto').setAttribute('aria-pressed', String(auto));
                el('Auto').textContent = '满 30 天自动清理：' + (auto ? (canPurge ? '开' : '暂停') : '关');
                el('Info').textContent = '域控：' + data.dc + (data.days ? ` · AD 保留期：${data.days} 天` : '');
                if (!data.enabled) return status('未检测到已启用的 AD 回收站，请在域控核实功能状态和读取权限。', 'error');
            }
            rows = data.rows;
            search.disabled = false;
            status(notice || (history ? '' : '时间按 AD 最后变更时间估算，操作人仅匹配平台删除日志。'), notice ? type : '');
            render();
        } catch {
            if (id === generation) status(notice + '读取失败，请刷新重试。', 'error');
        }
    }

    function post(action, body) {
        return apiFetch(endpoint + '/' + action, {
            method:'POST', headers:{'Content-Type':'application/json', 'X-CSRF-Token':csrf}, body:JSON.stringify(body)
        });
    }

    function confirmOperation(task, title, warning, button, names = []) {
        preview = task;
        dialog.classList.toggle('purge', task.action === 'purge' || task.enabled === true);
        el('Title').textContent = title;
        el('Warning').textContent = warning;
        el('Details').hidden = task.action !== 'restore';
        el('List').hidden = !names.length;
        el('List').replaceChildren(...names.map(row => {
            const item = document.createElement('div');
            item.textContent = row.account + ' · ' + row.name + ' · ' + row.guid;
            return item;
        }));
        el('Yes').value = '';
        el('Prompt').textContent = '请输入「' + task.confirm + '」确认';
        el('Submit').textContent = button;
        el('Submit').disabled = true;
        dialog.showModal();
        el('Yes').focus();
    }

    el('Auto').onclick = () => {
        ++generation;
        const confirm = auto ? '关闭30天清理' : '开启30天清理';
        confirmOperation({action:'auto-purge', enabled:!auto, confirm}, confirm,
            auto ? '停止后续自动清理，已永久删除的对象无法通过回收站恢复。'
                : '每天 03:00 检查已删除用户和计算机，包括历史对象，不受搜索条件限制。按域控最后变更时间满 30 天清理，跳过受保护对象。清理后回收站无法恢复。',
            auto ? '确认关闭' : '确认开启');
    };

    async function previewPurge(selected) {
        const id = ++generation;
        const targets = selected.map(({guid, revision}) => ({guid, revision}));
        status('正在核对删除名单…');
        const data = await post('purge-preview', {kind:tab, targets}).catch(() => null);
        if (id !== generation || !document.getElementById('page-recycleBin').classList.contains('active')) return;
        if (!data?.success) return status(data?.message || '核对名单失败，未提交删除。', 'error');
        const kind = tab === 'user' ? '用户' : '计算机';
        status('');
        confirmOperation({action:'purge', confirm:data.confirm, tickets:data.tickets},
            '永久删除' + kind + '（' + data.rows.length + '）',
            '仅处理以上名单，永久删除后无法通过 AD 回收站恢复。', '确认永久删除', data.rows);
    }

    async function check(guid) {
        const id = ++generation;
        status('正在核对原位置和账号冲突…');
        try {
            const data = await post('preview', {guid});
            if (id !== generation || !document.getElementById('page-recycleBin').classList.contains('active')) return;
            if (!data.success) return status(data.message, 'error');
            const row = data.row;
            const details = el('Details');
            details.replaceChildren();
            for (const [key, value] of [[row.kind === 'user' ? '登录账号' : '计算机名', row.account],
                ['名称', row.name], ['原状态', row.disabled ? '已禁用' : '已启用'],
                ['恢复位置', row.target], ['对象 GUID', guid]]) {
                const dt = document.createElement('dt'), dd = document.createElement('dd');
                dt.textContent = key;
                dd.textContent = value;
                details.append(dt, dd);
            }
            status('');
            confirmOperation({action:'restore', guid, ticket:data.ticket, confirm:'YES'}, '恢复到原位置',
                '恢复后可能重新获得原有访问权限。请确认该对象仍应使用。', '确认恢复');
        } catch {
            if (id === generation) status('恢复前检查失败，未提交恢复。', 'error');
        }
    }

    async function execute(task) {
        const confirm_text = el('Yes').value;
        if (task.action === 'restore') return post('restore', {guid:task.guid, ticket:task.ticket, confirm_text});
        if (task.action === 'auto-purge') return post('auto-purge', {enabled:task.enabled, confirm_text});
        let count = 0;
        for (const ticket of task.tickets) {
            el('Submit').textContent = '已完成 ' + count + ' 个…';
            const data = await post('purge', {ticket, confirm_text}).catch(() => null);
            count += (data?.results || []).filter(r => r.status === 'success').length;
            if (!data?.success || !data.results?.length || data.results.some(r => r.status !== 'success')) {
                const reason = data?.message || '结果待核实，请检查日志中心，勿重复提交';
                return {success:false, message:`已确认永久删除 ${count} 个，已停止。${reason}`};
            }
        }
        return {success:true, message:`已永久删除 ${count} 个对象，明细见日志中心`};
    }

    el('Yes').oninput = () => { el('Submit').disabled = writing || el('Yes').value !== preview?.confirm; };
    el('Submit').onclick = async () => {
        if (writing || !preview || el('Yes').value !== preview.confirm) return;
        writing = true;
        el('Submit').disabled = el('Yes').disabled = el('Cancel').disabled = true;
        el('Submit').textContent = '正在提交…';
        let result;
        try {
            result = await execute(preview);
        } catch {
            result = {message:'请求中断，结果待核实。请检查 AD 和日志中心，勿重复提交。'};
        } finally {
            writing = false;
            el('Yes').disabled = el('Cancel').disabled = false;
            dialog.close();
        }
        return open(tab, result.message + '。', result.success ? 'success' : 'error');
    };
    dialog.oncancel = event => { if (writing) event.preventDefault(); };
    dialog.onclose = () => { if (!dialog.open) preview = null; };
    el('Cancel').onclick = () => dialog.close();
    tabs.forEach(b => b.onclick = () => open(b.dataset.bin));
    el('Refresh').onclick = () => open(tab);
    search.oninput = () => { generation++; page = 0; status(''); render(); };
    el('Prev').onclick = () => { page--; render(); };
    el('Next').onclick = () => { page++; render(); };
    return {open};
})();
