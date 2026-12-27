const profileImportUI = (() => {
    const el = key => document.getElementById('profile' + key);
    const url = '/api/admin/ad-users/profile-import/';
    const dialog = el('Dialog'), submit = el('Submit'), selected = new Set();
    const fields = {name:'姓名', department:'部门', email:'邮箱', manager:'直属领导'};
    const states = {ready:'待补全', skipped:'已跳过', invalid:'数据异常', success:'已补全',
                    failed:'失败', unknown:'待核实', pending:'未提交'};
    let csrf = '', source, rows = [], batch, busy = false;

    function updateSelection() {
        el('Fill').hidden = !selected.size;
        el('Fill').textContent = `批量填写（${selected.size}）`;
    }

    function clearSelection() {
        selected.clear();
        updateSelection();
    }

    function reset(token = '') {
        csrf = token;
        el('Import').hidden = !csrf || currentRole !== 'super_admin';
        clearSelection();
    }

    function checkbox(label) {
        const box = document.createElement('input');
        box.type = 'checkbox';
        box.setAttribute('aria-label', label);
        return box;
    }

    function addSelection(body, visible) {
        if (!csrf || currentRole !== 'super_admin') return;
        const all = checkbox('选择当前页可补全的员工');
        const head = document.createElement('th');
        head.append(all);
        body.closest('table').tHead.rows[0].prepend(head);
        const items = [];
        function sync() {
            const count = items.filter(box => box.checked).length;
            all.checked = !!count && count === items.length;
            all.indeterminate = count > 0 && count < items.length;
            all.disabled = !items.length;
            updateSelection();
        }
        visible.forEach((row, i) => {
            const box = checkbox('选择 ' + row.account);
            box.value = row.account;
            body.rows[i].insertCell(0).append(box);
            if (row.blocked || !row.missing.some(k => k === 'department' || k === 'manager')) {
                box.disabled = true;
                box.title = row.blocked || '部门和直属领导无需补全';
                return;
            }
            box.checked = selected.has(row.account);
            box.onchange = () => {
                if (box.checked) selected.add(row.account);
                else selected.delete(row.account);
                sync();
            };
            items.push(box);
        });
        all.onchange = () => {
            for (const box of items) {
                box.checked = all.checked;
                if (box.checked) selected.add(box.value);
                else selected.delete(box.value);
            }
            sync();
        };
        sync();
    }

    function message(text, error = false) {
        el('Summary').textContent = text;
        el('Summary').classList.toggle('error', error);
    }

    function inputMode(mode) {
        source = mode;
        rows = [];
        el('Logs').hidden = true;
        el('Title').textContent = mode === 'common' ? `批量填写 · 已选 ${selected.size} 人` : '批量补全员工信息';
        el('Input').hidden = submit.hidden = false;
        el('PreviewScroll').hidden = el('PreviewFilter').hidden = el('Back').hidden = true;
        el('Modes').hidden = mode === 'common';
        el('Common').hidden = mode !== 'common';
        el('FileBox').hidden = mode !== 'file';
        el('PasteBox').hidden = mode !== 'paste';
        el('Modes').querySelectorAll('[data-source]').forEach(b => b.classList.toggle('active', b.dataset.source === mode));
        submit.textContent = '预览补全';
        el('Cancel').textContent = '取消';
        message('按工号匹配，只补缺项，不覆盖已有信息。');
    }

    function showRows() {
        const filter = el('PreviewFilter').value;
        const body = el('PreviewBody');
        body.replaceChildren();
        for (const row of rows) {
            if (filter && filter !== row.status && !(filter === 'failed' && ['unknown','pending'].includes(row.status))) continue;
            const tr = body.insertRow();
            const values = Object.entries(row.changes).map(([k,v]) => fields[k] + '：' + v).join('\n');
            for (const value of [row.line, row.account, row.name, values]) tr.insertCell().textContent = value || '-';
            const result = tr.insertCell();
            result.textContent = states[row.status] + (row.reason ? ' · ' + row.reason : '');
            if (['invalid','failed','unknown'].includes(row.status)) result.className = 'error';
            if (row.status === 'success') result.className = 'success';
        }
        if (!body.rows.length) {
            const cell = body.insertRow().insertCell();
            cell.colSpan = 5;
            cell.textContent = '没有匹配的记录';
        }
        el('PreviewScroll').scrollTop = 0;
    }

    function summary() {
        return Object.entries(states).map(([key, label]) => {
            const count = rows.filter(row => row.status === key).length;
            return count ? label + ' ' + count : '';
        }).filter(Boolean).join(' · ');
    }

    async function post(action, payload) {
        const headers = {'X-CSRF-Token':csrf};
        const file = payload instanceof File;
        if (!file) headers['Content-Type'] = 'application/json';
        const data = await apiFetch(url + action, {method:'POST', headers, body:file ? payload : JSON.stringify(payload)});
        if (!data.success) throw new Error(data.message || '请求失败');
        return data;
    }

    async function preview() {
        let input;
        if (source === 'file') {
            input = el('File').files[0];
            if (!input || !/\.xlsx$/i.test(input.name)) return message('请选择 .xlsx 文件', true);
            if (input.size > 1024 * 1024) return message('文件超过 1 MiB，请分批导入', true);
        } else if (source === 'paste') {
            input = {text:el('Paste').value};
        } else {
            input = {accounts:[...selected], department:el('Department').value, manager:el('Manager').value};
        }
        message('正在核对工号和已有资料…');
        const data = await post('preview', input);
        rows = data.rows;
        batch = data.batch;
        const count = rows.filter(row => row.status === 'ready').length;
        el('Title').textContent = '核对补全内容';
        el('Input').hidden = true;
        el('PreviewScroll').hidden = el('PreviewFilter').hidden = el('Back').hidden = false;
        el('PreviewFilter').value = '';
        submit.hidden = !count;
        submit.textContent = `确认补全 ${count} 人`;
        showRows();
        message(summary() + '。仅写入待补全行，包含筛选后隐藏的行。');
    }

    async function apply() {
        const ready = rows.filter(row => row.status === 'ready');
        el('Back').hidden = true;
        let failure = '';
        for (let i = 0; i < ready.length; i += 20) {
            const chunk = ready.slice(i, i + 20);
            message(`正在补全 ${i} / ${ready.length}…`);
            let data;
            try {
                data = await post('apply', {tokens:chunk.map(row => row.token), confirm_text:'确认补全'});
            } catch (error) {
                for (const row of chunk) Object.assign(row, {status:'unknown', reason:'请核对日志中心'});
                failure = '操作中断：' + error.message;
                break;
            }
            data.results.forEach((result, index) => Object.assign(chunk[index], result));
            if (data.results.some(r => r.status === 'unknown') || data.results.length !== chunk.length) {
                failure = '结果待核实，已停止后续提交。';
                break;
            }
        }
        for (const row of ready) {
            if (row.status === 'ready') Object.assign(row, {status:'pending', reason:''});
        }
        el('Title').textContent = '补全结果';
        el('PreviewFilter').value = '';
        submit.hidden = true;
        el('Logs').hidden = !hasPerm('view_logs');
        el('Cancel').textContent = '完成';
        showRows();
        message(`${summary()} · 批次 ${batch} ${failure}`, !!failure);
        await loadProfiles();
    }

    el('Import').onclick = () => { inputMode('file'); dialog.showModal(); };
    el('Fill').onclick = () => { inputMode('common'); dialog.showModal(); };
    el('Modes').querySelectorAll('[data-source]').forEach(b => b.onclick = () => inputMode(b.dataset.source));
    el('Download').onclick = async () => {
        el('Download').disabled = true;
        try {
            const res = await fetch(url + 'template', {cache:'no-store'});
            if (!res.ok || !res.headers.get('Content-Type')?.includes('spreadsheetml')) throw new Error();
            const link = document.createElement('a');
            link.href = URL.createObjectURL(await res.blob());
            link.download = '员工待补全名单.xlsx';
            link.click();
            setTimeout(() => URL.revokeObjectURL(link.href), 30000);
        } catch {
            message('下载失败，请检查登录状态和目录连接', true);
        } finally {
            el('Download').disabled = false;
        }
    };
    el('PreviewFilter').onchange = showRows;
    el('Logs').onclick = () => {
        dialog.close();
        for (const id of ['logOperator','logStart','logEnd']) document.getElementById(id).value = '';
        document.getElementById('logTarget').value = batch;
        document.getElementById('logAction').value = '批量补全员工资料';
        switchPage('logs');
    };
    el('Back').onclick = () => inputMode(source);
    el('Cancel').onclick = () => dialog.close();
    dialog.oncancel = event => { if (busy) event.preventDefault(); };
    dialog.onclose = () => {
        rows = [];
        el('PreviewBody').replaceChildren();
        for (const key of ['File','Paste','Department','Manager']) el(key).value = '';
    };
    submit.onclick = async () => {
        if (busy) return;
        busy = submit.disabled = el('Cancel').disabled = el('Back').disabled = true;
        el('Input').inert = true;
        try {
            if (rows.length) await apply();
            else await preview();
        } catch (error) {
            message(error.message || '操作失败，请稍后重试', true);
        } finally {
            el('Input').inert = false;
            busy = submit.disabled = el('Cancel').disabled = el('Back').disabled = false;
        }
    };
    return {reset, addSelection, clearSelection};
})();
