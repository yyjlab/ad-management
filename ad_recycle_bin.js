const recycleUI = (() => {
    const el = name => document.getElementById('recycle' + name);
    const tabs = [...el('Tabs').querySelectorAll('[data-bin]')];
    const endpoint = '/api/admin/recycle-bin';
    const states = {pending:'已提交，待核实', success:'已恢复', failed:'恢复失败', unknown:'结果待核实'};
    const dialog = el('Dialog'), search = el('Search'), size = 25;
    let tab, rows = [], page = 0, generation = 0, csrf, preview, writing = false;

    function status(message, type = '') {
        el('Status').className = 'hint ' + type;
        el('Status').textContent = message;
    }

    function render() {
        const history = tab === 'history';
        const query = search.value.toLowerCase().trim();
        const list = rows.filter(r => (history || r.kind === tab) &&
            [r.account, r.name, r.description, r.target, r.operator, r.guid].some(v => v?.toLowerCase().includes(query)));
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

    async function open(next = 'user', notice = '') {
        if (writing || currentRole !== 'super_admin') return;
        const id = ++generation;
        if (!tabs.some(b => b.dataset.bin === next)) next = 'user';
        if (next !== tab) search.value = '';
        tab = next;
        rememberPage('recycleBin', {tab});
        tabs.forEach(b => b.classList.toggle('active', b.dataset.bin === tab));
        el('Info').textContent = '';
        search.disabled = el('Pager').hidden = el('Scroll').hidden = true;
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
                el('Info').textContent = '域控：' + data.dc + (data.days ? ` · 保留期：${data.days} 天` : '');
                if (!data.enabled) return status('未检测到已启用的 AD 回收站，请在域控核实功能状态和读取权限。', 'error');
            }
            rows = data.rows;
            search.disabled = false;
            status(notice || (history ? '' : '时间按 AD 最后变更时间估算，操作人仅匹配平台删除日志。'), notice ? 'success' : '');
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

    async function check(guid) {
        const id = ++generation;
        status('正在核对原位置和账号冲突…');
        try {
            const data = await post('preview', {guid});
            if (id !== generation || !document.getElementById('page-recycleBin').classList.contains('active')) return;
            if (!data.success) return status(data.message, 'error');
            const row = data.row;
            preview = {guid, ticket:data.ticket};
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
            el('Yes').value = '';
            el('Submit').disabled = true;
            dialog.showModal();
            el('Yes').focus();
        } catch {
            if (id === generation) status('恢复前检查失败，未提交恢复。', 'error');
        }
    }

    el('Yes').oninput = () => { el('Submit').disabled = writing || el('Yes').value !== 'YES'; };
    el('Submit').onclick = async () => {
        if (writing || !preview || el('Yes').value !== 'YES') return;
        writing = true;
        el('Submit').disabled = el('Yes').disabled = el('Cancel').disabled = true;
        el('Submit').textContent = '正在恢复…';
        let result;
        try {
            result = await post('restore', {...preview, confirm_text:el('Yes').value});
        } catch {
            result = {message:'请求中断，恢复结果待核实。请检查原位置和恢复记录，勿重复提交。'};
        } finally {
            writing = false;
            el('Yes').disabled = el('Cancel').disabled = false;
            el('Submit').textContent = '确认恢复';
            dialog.close();
        }
        if (result.success) return open(tab, result.message + '。');
        el('Scroll').hidden = el('Pager').hidden = search.disabled = true;
        status(result.message, 'error');
    };
    dialog.oncancel = event => { if (writing) event.preventDefault(); };
    dialog.onclose = () => { preview = null; };
    el('Cancel').onclick = () => dialog.close();
    tabs.forEach(b => b.onclick = () => open(b.dataset.bin));
    el('Refresh').onclick = () => open(tab);
    search.oninput = () => { page = 0; render(); };
    el('Prev').onclick = () => { page--; render(); };
    el('Next').onclick = () => { page++; render(); };
    return {open};
})();
