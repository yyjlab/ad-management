// Run with Node.js, Playwright, and Edge. No live AD or deployment requests.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');

async function run() {
    const browser = await chromium.launch({channel: 'msedge', headless: true});
    try {
        const page = await browser.newPage({viewport: {width: 1366, height: 900}});
        page.setDefaultTimeout(5000);
        const html = fs.readFileSync(path.join(__dirname, 'admin_manage.html'), 'utf8');
        const errors = [], requests = [], searches = [], updates = [], computers = [];
        page.context().on('weberror', error => errors.push(error.error().message));
        let allDeleted = false;
        let role = 'super_admin', enabled = true, scans = 0, starts = 0, steps = 0, many = false;
        let batch = null, preview = [], unknown = true, release, disconnects = 0;
        const gate = new Promise(resolve => {release = resolve;});
        const id = 'ed5563d9-4d37-45eb-9a94-f55045b84c03';
        const ou = 'OU=用户,DC=wfq,DC=com';
        function rows() {
            const count = many ? 100 : 5;
            return Array.from({length: count}, (_, index) => ({employee_id: many ? `wfq2700${String(index).padStart(2,'0')}` : `wfq26080${index}`,
                guid: index === 2 ? id : String(index), name: index === 0 ? '<img src=x onerror=alert(1)>' : index === 4 ? '张三' : '待分配', department: '', uac: 512,
                created: '2026-06-01T01:00:00', last_logon: !many && index === 4 ? '2026-07-02' : null, can_delete: many || ![2,4].includes(index),
                logon_count: index === 2 && !many ? 173 : 0, message: index === 2 && !many ? '有域登录记录' : '未发现使用记录'}));
        }
        function count() {
            batch.counts = {pending: 0, processing: 0, deleted: 0, absent: 0, skipped: 0, failed: 0, unknown: 0};
            batch.items.forEach(row => batch.counts[row.status]++);
        }
        await page.context().route('**/*', async route => {
            const request = route.request(), url = new URL(request.url());
            requests.push({path: url.pathname, method: request.method()});
            if (url.pathname === '/admin/manage') return route.fulfill({contentType: 'text/html', body: html});
            let result = {success: true};
            if (url.pathname === '/api/admin/check') result = {logged_in: true, username: 'test', role, permissions: ['view_user', 'delete_user','edit_user','view_computers']};
            if (url.pathname === '/api/admin/search') {
                const data = request.postDataJSON();
                searches.push(data);
                result.user = {employee_id:data.employee_id, account_name:data.employee_id, full_name:'待分配',
                    department:'未填写', manager:'未填写', email:'未绑定', computers:[]};
            }
            if (url.pathname === '/api/admin/update_user') updates.push(request.postDataJSON());
            if (url.pathname === '/api/admin/computers/search') {
                result.computer = request.postDataJSON();
                computers.push(result.computer.name);
            }
            if (url.pathname.startsWith('/api/admin/ad-bulk-delete/')) {
                assert.equal(role, 'super_admin');
                const endpoint = url.pathname.replace('/api/admin/ad-bulk-delete/', '');
                if (request.method() === 'POST') assert.equal(request.headers()['x-csrf-token'], 'bulk-delete-csrf');
                if (endpoint === 'config') result = {success: true, csrf_token: 'bulk-delete-csrf', enabled, precreated_days: 7, limit: 100, ou,
                    sources: [{id: 'source-1', range: 'wfq260800 至 wfq260803', created_by: 'creator', created_at: '2026-09-01 10:00:00'}]};
                if (endpoint === 'scan') {
                    scans++;
                    assert.deepEqual(request.postDataJSON(), {scope:'precreated',source_id:'source-1'});
                    preview = rows();
                    result = {success: true, total: preview.length, items: preview.slice(0, 10),
                        ...(many ? {cursor: '10'} : {preview_token: 'signed-preview'})};
                    if (allDeleted) result = {success:true, total:0, checked:0, items:[]};
                }
                if (endpoint === 'scan/next') {
                    if (disconnects > 0) { disconnects--; return route.abort('connectionreset'); }
                    const offset = Number(request.postDataJSON().cursor);
                    result = {success: true, total: preview.length, items: preview.slice(offset, offset + 10),
                        ...(offset < 90 ? {cursor: String(offset + 10)} : {preview_token: 'signed-preview'})};
                }
                if (endpoint === 'batches' && request.method() === 'POST') {
                    starts++;
                    const data = request.postDataJSON();
                    assert.equal(data.confirm_text, 'YES');
                    assert.equal(data.confirm_count, 2); assert.deepEqual(data.selected, ['wfq260800', 'wfq260801']);
                    batch = {id, spec: {scope: 'precreated',source_id:'source-1',source_range:'wfq260800 至 wfq260803'}, created_by:'test',total:2, created_at: '2026-10-22 10:00:00',
                        items: preview.filter(row => data.selected.includes(row.employee_id)).map(row => ({...row, status: 'pending'}))};
                    count(); result = {success: true, batch};
                }
                if (endpoint === 'batches' && request.method() === 'GET') result = {success: true, batches: batch ? [batch] : []};
                if (endpoint === `batches/${id}`) result = {success: true, batch};
                if (endpoint.endsWith('/step')) {
                    steps++;
                    if (steps === 1) await gate;
                    const row = batch.items.find(row => row.status === 'pending');
                    if (row.employee_id.endsWith('01') && unknown) {unknown = false; row.status = 'unknown'; row.message = '结果未确认';}
                    else {row.status = steps === 3 ? 'absent' : 'deleted'; row.message = '计算机保留';}
                    count(); result = {success: true, batch, waiting: false};
                }
                if (endpoint.endsWith('/retry')) {
                    assert.equal(request.postDataJSON().confirm_text, 'YES');
                    batch.items.filter(row => row.status === 'unknown').forEach(row => {row.status = 'pending';});
                    count(); result = {success: true, batch};
                }
            }
            return route.fulfill({contentType: 'application/json', body: JSON.stringify(result)});
        });
        async function enter() {
            await page.goto('http://ad-bulk-delete.test/admin/manage');
            await page.locator('[data-page="adUsers"]').click();
            await page.locator('#bulkDeleteEntryButton').click();
            await page.waitForFunction(() => bulkDeleteState.config !== null);
        }
        async function confirm() {
            await page.locator('#yesModal.show').waitFor();
            await page.locator('#yesInput').fill('YES');
            await page.locator('#yesModal .modal-btns .btn-danger').click();
        }

        await enter();
        assert(await page.locator('#bulkDeleteSource').isVisible());
        assert.match(await page.locator('#bulkDeleteRule').innerText(), /7 天/);
        assert(await page.locator('#bulkDeleteScan').isDisabled());
        assert.equal(await page.locator('#bulkDeleteTabs .tab').count(), 2);
        await page.locator('#bulkDeleteSource').selectOption('source-1');
        await page.reload();
        await page.waitForFunction(() => bulkDeleteState.config && !bulkDeleteState.busy);
        assert.equal(await page.locator('#bulkDeleteSource').inputValue(), 'source-1');
        assert.equal(scans, 0);
        await page.locator('#bulkDeleteScan').click();
        await page.waitForFunction(() => !bulkDeleteState.busy);
        assert.equal(starts, 0); assert.equal(steps, 0);
        assert.equal(await page.locator('#bulkDeleteRows input:checked').count(), 3);
        const head = await page.locator('#bulkDeleteAll').boundingBox();
        const first = await page.locator('#bulkDeleteRows input').first().boundingBox();
        assert(Math.abs(head.x - first.x) < 1 && head.width === first.width);
        assert.equal(await page.locator('#bulkDeleteRows img').count(), 0);
        assert(await page.locator('#bulkDeleteRows input[data-account="wfq260802"]').isDisabled());
        await page.locator('#bulkDeleteAll').uncheck();
        assert(await page.locator('#bulkDeleteStart').isDisabled());
        await page.locator('#bulkDeleteAll').check();
        assert.equal(await page.locator('#bulkDeleteRows input:checked').count(), 3);
        await page.locator('#bulkDeleteRows input[data-account="wfq260803"]').uncheck();
        assert(await page.locator('#bulkDeleteStart').isEnabled());
        assert.equal(await page.getByRole('link',{name:'查看资料'}).count(), 1);
        const opened = page.context().waitForEvent('page', {timeout:5000});
        await page.getByRole('link',{name:'补全资料'}).click();
        const profile = await opened;
        profile.setDefaultTimeout(5000);
        await profile.locator('#editFullName:focus').waitFor();
        assert.equal(await profile.locator('#searchId').inputValue(), 'wfq260802');
        assert.equal(await profile.locator('#editManager').inputValue(), '');
        assert.deepEqual(searches, [{query:'wfq260802', employee_id:'wfq260802', object_guid:id}]);
        assert.equal(updates.length, 0);
        await profile.locator('#editFullName').fill('张三');
        await profile.locator('#editManager').fill('李四');
        const refreshed = profile.waitForResponse('**/api/admin/search');
        await profile.getByRole('button',{name:'保存账号信息'}).click();
        await refreshed;
        assert.equal(updates.length, 1);
        assert.equal(updates[0].object_guid, id);
        assert.equal(updates[0].manager, '李四');
        assert.equal(searches[1].object_guid, id);
        await profile.close();
        assert.equal(await page.locator('#bulkDeleteRows input:checked').count(), 2);
        assert.equal(starts, 0);
        await page.evaluate(() => {currentUser = {employee_id: 'wfq260800', computers: [{name: 'PC-KEEP', dn: 'CN=PC-KEEP,DC=wfq,DC=com'}]};});
        await page.locator('#bulkDeleteStart').click();
        await page.locator('#yesModal.show').waitFor();
        const text = await page.locator('#yesText').textContent();
        assert(text.includes('wfq260800') && text.includes('wfq260801') && !text.includes('wfq260803'));
        assert(text.includes('2 个账号从预建时就已启用'));
        assert.equal(starts, 0);
        await confirm();
        await page.waitForFunction(() => bulkDeleteState.running);
        await page.locator('#bulkDeletePause').click(); release();
        await page.waitForFunction(() => !bulkDeleteState.busy);
        assert.equal(steps, 1);
        assert.equal(await page.evaluate(() => deletedUserComputers[0].name), 'PC-KEEP');
        assert(await page.evaluate(() => currentUser === null));
        await page.locator('#bulkDeleteContinue').click(); await confirm();
        await page.waitForFunction(() => document.getElementById('bulkDeleteStatus').textContent.includes('已暂停'));
        assert.equal(steps, 2);
        await page.locator('#bulkDeleteRetry').click(); await confirm();
        await page.waitForFunction(() => document.getElementById('bulkDeleteStatus').textContent.includes('已不存在 1'));
        assert.equal(steps, 3); assert.equal(starts, 1);

        await enter();
        await page.locator('#bulkDeleteTabs [data-scope="history"]').click();
        await page.locator('#bulkDeleteHistoryRows button').click();
        await page.waitForFunction(() => bulkDeleteState.batch !== null);
        assert.equal(await page.locator('#bulkDeleteExport').getAttribute('href'), `/api/admin/ad-bulk-delete/batches/${id}/export`);
        assert.equal(await page.locator('#bulkDeleteRows input').count(), 0);
        assert.match(await page.locator('#bulkDeleteRows').innerText(), /已删除/);
        await page.reload();
        await page.waitForFunction(() => bulkDeleteState.batch !== null);
        assert.equal(steps, 3);
        await page.locator('#bulkDeleteTabs [data-scope="precreated"]').click();
        await page.waitForFunction(() => !bulkDeleteState.busy);
        await page.locator('#bulkDeleteSource').selectOption('source-1');
        assert(await page.evaluate(() => bulkDeleteState.preview === null && bulkDeleteState.batch === null));
        many = true; disconnects = 2;
        await page.locator('#bulkDeleteScan').click();
        await page.waitForFunction(() => !bulkDeleteState.busy);
        assert.match(await page.locator('#bulkDeleteStatus').innerText(), /已检测 10 个.*连接中断.*未执行删除/);
        assert(await page.locator('#bulkDeleteStart').isHidden());
        assert.equal(await page.locator('#bulkDeleteRows input:checked').count(), 0);
        disconnects = 1;
        await page.locator('#bulkDeleteScan').click(); await page.waitForFunction(() => !bulkDeleteState.busy);
        await page.setViewportSize({width: 390, height: 844});
        const panel = await page.locator('#page-adBulkDelete > .card').boundingBox();
        assert(panel.x >= 0 && panel.x + panel.width <= 390);
        assert.equal(await page.locator('#bulkDeleteRows input:checked').count(), 100);
        await page.locator('#bulkDeleteStart').click(); await page.locator('#yesModal.show').waitFor();
        const modal = await page.locator('#yesModal .modal').boundingBox();
        assert(modal.y >= 0 && modal.y + modal.height <= 844);
        await page.locator('#yesModal .modal-btns .btn-light').scrollIntoViewIfNeeded();
        assert((await page.screenshot()).length > 5000);
        await page.locator('#yesModal .modal-btns .btn-light').click();
        assert.equal(starts, 1); assert.equal(steps, 3);
        allDeleted = true;
        await page.locator('#bulkDeleteScan').click();
        await page.waitForFunction(() => !bulkDeleteState.busy);
        assert.match(await page.locator('#bulkDeleteStatus').innerText(), /均已删除/);
        assert(await page.locator('#bulkDeleteStart').isHidden());
        assert.equal(await page.locator('#bulkDeleteRows tr').count(), 0);
        await page.locator('[data-page="adUsers"]').click();
        await page.reload();
        await page.locator('#page-adUsers.active').waitFor();
        await page.setViewportSize({width: 1366, height: 900});
        for (const [form, input, value, log] of [
            ['userLookupForm', 'searchId', '张三', searches],
            ['computerLookupForm', 'computerSearchName', 'WFQ260800', computers]
        ]) {
            if (input === 'computerSearchName') await page.locator('[data-page="computers"]').click();
            const field = page.locator('#' + input), before = log.length;
            await field.press('Enter');
            await field.fill(value);
            await field.dispatchEvent('compositionstart');
            await field.press('Enter');
            await field.dispatchEvent('compositionend');
            assert.equal(log.length, before);
            await field.press('Enter');
            await page.locator('#' + form + ' button:enabled').waitFor();
            assert.equal(log.length, before + 1);
            await page.locator('#' + form + ' button').click();
            await page.locator('#' + form + ' button:enabled').waitFor();
            assert.equal(log.length, before + 2);
        }
        assert.deepEqual(computers, ['WFQ260800','WFQ260800']);
        assert.deepEqual(searches.at(-1), {query:'张三', employee_id:'张三'});
        await page.locator('[data-page="dashboard"]').click();
        assert.equal(new URL(page.url()).hash, '');
        enabled = false; await enter(); assert(await page.locator('#bulkDeleteScan').isDisabled());
        for (const value of ['admin', 'readonly']) {
            role = value;
            await page.goto('http://ad-bulk-delete.test/admin/manage');
            await page.locator('[data-page="adUsers"]').click();
            assert(await page.locator('#bulkDeleteEntryButton').isHidden());
            await page.evaluate(() => switchPage('adBulkDelete'));
            assert(!(await page.locator('#page-adBulkDelete').isVisible()));
        }
        assert(!requests.some(request => request.path === '/api/admin/delete' ||
            (request.path.includes('/computers/') && request.path !== '/api/admin/computers/search' && request.method !== 'GET')));
        assert.equal(scans, 4); assert.equal(errors.length, 0, errors.join('\n'));
        console.log('Passed: lookup forms, profile links, rescan, alignment, refresh, scan failure and recovery, 100 accounts, selection and confirmation, history, permissions, mobile.');
    } finally {await browser.close();}
}
run().catch(error => {console.error(error); process.exitCode = 1;});
