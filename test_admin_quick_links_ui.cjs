// Browser-only test. All requests are intercepted; no real AD or site is contacted.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

async function run() {
    const browser = await chromium.launch({ channel: 'msedge', headless: true });
    try {
        const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
        const page = await context.newPage();
        const adminUrl = 'http://ad-admin.test/admin/manage';
        let username = 'alice';
        const errors = [];
        page.on('pageerror', error => errors.push(error.message));
        await context.route('**/*', route => {
            const url = route.request().url();
            if (url === adminUrl) {
                return route.fulfill({ contentType: 'text/html',
                    body: fs.readFileSync(path.join(__dirname, 'admin_manage.html'), 'utf8') });
            }
            if (url === 'http://asset.wfq.com/' || url === 'https://asset.wfq.com/') {
                assert.equal(route.request().headers().referer, undefined);
                return route.fulfill({ contentType: 'text/html', body: '<title>Mock asset site</title>' });
            }
            if (url === 'http://ad-admin.test/api/admin/check') {
                return route.fulfill({ json: { logged_in: true, username, role: 'super_admin', permissions: [] } });
            }
            if (url.startsWith('http://ad-admin.test/api/')) return route.fulfill({ json: { success: true } });
            return route.abort();
        });
        const pinned = page.locator('#quickLinksPinned a');
        const summary = page.locator('#quickLinksMenu summary');
        const dialog = page.locator('#quickLinksDialog');
        const manage = () => page.getByRole('button', { name: '管理链接' }).click();
        const row = name => dialog.locator('.quick-links-row').filter({ hasText: name });
        const nameField = dialog.getByLabel('名称');
        const urlField = dialog.getByLabel('网址');
        const save = () => dialog.getByRole('button', { name: '保存', exact: true }).click();

        await page.goto(adminUrl);
        await pinned.first().waitFor();
        assert.deepEqual(await pinned.evaluateAll(links => links.map(link => link.href)),
            ['http://asset.wfq.com/', 'http://share.wfq.com/']);
        const [popup] = await Promise.all([page.waitForEvent('popup'), pinned.first().click()]);
        await popup.waitForLoadState();
        assert.equal(await popup.title(), 'Mock asset site');
        assert.equal(new URL(popup.url()).hostname, 'asset.wfq.com');
        assert(await popup.evaluate(() => window.opener === null));
        assert.equal(page.url(), adminUrl);
        await popup.close();

        await summary.click();
        const allLinks = page.locator('#quickLinksList a');
        assert.equal(await allLinks.count(), 3);
        assert.equal(await allLinks.nth(2).getAttribute('href'), 'http://ad.wfq.com/');
        await page.keyboard.press('Escape');
        assert(await allLinks.first().isHidden());
        await summary.click();
        await manage();
        await dialog.getByRole('button', { name: '新增链接' }).click();
        await nameField.fill('测试站点');
        await urlField.fill('ftp://test.example/');
        await save();
        assert.match(await dialog.getByRole('alert').innerText(), /HTTP 或 HTTPS/);
        await urlField.fill('https://test.example:8443/tool?q=1#part');
        await save();
        await row('测试站点').getByRole('button', { name: '置顶', exact: true }).click();
        assert.match(await dialog.getByRole('alert').innerText(), /最多置顶 2 个/);
        await row('共享站点').getByRole('button', { name: '取消置顶' }).click();
        await row('测试站点').getByRole('button', { name: '置顶', exact: true }).click();
        await row('测试站点').getByRole('button', { name: '编辑' }).click();
        await nameField.fill('测试工具');
        await urlField.fill('http://test.example:8080/tool?q=1#part');
        await save();
        await dialog.getByRole('button', { name: '关闭' }).click();
        await page.reload();
        await pinned.nth(1).waitFor();
        assert.equal(await pinned.nth(1).getAttribute('href'), 'http://test.example:8080/tool?q=1#part');

        await page.setViewportSize({ width: 320, height: 690 });
        assert(await pinned.first().isHidden());
        await summary.click();
        assert.equal(await allLinks.filter({ hasText: '测试工具' }).count(), 1);
        const panel = await page.locator('.quick-links-panel').boundingBox();
        assert(panel.x >= 0 && panel.x + panel.width <= 320);
        await manage();
        const box = await dialog.boundingBox();
        assert(box.x >= 0 && box.x + box.width <= 320);
        assert(await dialog.evaluate(el => el.scrollWidth <= el.clientWidth));

        username = 'bob';
        await page.reload();
        await summary.waitFor();
        await summary.click();
        assert.equal(await allLinks.count(), 3);
        assert.equal(await allLinks.filter({ hasText: '测试工具' }).count(), 0);
        username = 'alice';
        await page.reload();
        await summary.waitFor();
        await summary.click();
        await manage();
        await row('测试工具').getByRole('button', { name: '删除' }).click();
        assert.equal(await row('测试工具').count(), 0);
        await page.reload();
        await summary.waitFor();
        await summary.click();
        assert.equal(await allLinks.filter({ hasText: '测试工具' }).count(), 0);
        assert.deepEqual(errors, []);
        console.log('PASS admin quick links: defaults, new tab, editing, pinning, persistence, account isolation and mobile');
    } finally {
        await browser.close();
    }
}

run().catch(error => { console.error(error); process.exitCode = 1; });
