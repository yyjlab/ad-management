// No live server, mail or directory traffic.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require('playwright');

async function run() {
    const browser = await chromium.launch({channel: 'msedge', headless: true});
    try {
        const html = fs.readFileSync(path.join(__dirname, 'change_password.html'), 'utf8');
        const page = await browser.newPage();
        const errors = [], posts = [];
        page.on('pageerror', e => errors.push(e.message));
        page.setDefaultTimeout(4000);
        const origin = 'http://ad.example.test';
        const url = origin + '/change-password#employee_id=WFQ101755';
        await page.route('**/*', async route => {
            const req = route.request();
            if (req.isNavigationRequest()) return route.fulfill({contentType:'text/html', body:html});
            if (new URL(req.url()).pathname !== '/api/change-password') return route.abort();
            if (req.method() === 'GET') return route.fulfill({json:{success:true, origin}});
            assert.equal(req.method(), 'POST');
            assert.equal(req.url(), origin + '/api/change-password');
            assert.equal(req.headers().origin, origin);
            posts.push(req.postDataJSON());
            if (posts.length === 1) return route.fulfill({status:400, json:{success:false, message:'请核对原密码'}});
            return route.fulfill({json:{success:true, message:'密码修改成功，下次登录请使用新密码。'}});
        });
        await page.goto(url.replace('ad.example.test', 'wrong.example.test'));
        await page.getByText('请使用最新到期提醒邮件中的改密地址。').waitFor();
        assert(await page.locator('#changeForm').isHidden());
        await page.goto(url);
        await page.locator('#changeForm').waitFor();
        for (const width of [1366, 375]) {
            await page.setViewportSize({width, height:812});
            assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
            assert.equal(await page.locator('#employeeId').inputValue(), 'wfq101755');
            assert.equal(await page.locator('a').getAttribute('href'), '/reset');
            assert((await page.screenshot()).length > 5000);
        }
        assert.equal(await page.evaluate(() => document.activeElement.id), 'oldPassword');
        const old = page.locator('#oldPassword'), next = page.locator('#newPassword');
        const confirm = page.locator('#confirmPassword');
        await old.fill('current');
        await page.getByRole('button',{name:'显示原密码'}).click();
        assert.equal(await old.getAttribute('type'), 'text');
        await page.getByRole('button',{name:'隐藏原密码'}).click();
        assert.equal(await old.getAttribute('type'), 'password');
        await next.fill('weak');
        await confirm.fill('other');
        await confirm.press('Enter');
        assert.match(await page.locator('#message').textContent(), /要求/);
        await next.fill('NewValue123');
        assert.equal(await page.locator('#rules .met').count(), 2);
        await page.locator('#submit').click();
        assert.match(await page.locator('#message').textContent(), /不一致/);
        assert.equal(posts.length, 0);
        await confirm.fill('NewValue123');
        await confirm.press('Enter');
        await page.getByText('请核对原密码').waitFor();
        assert.equal(posts.length, 1);
        assert.equal(posts[0].employee_id, 'wfq101755');
        await old.fill('corrected');
        await page.locator('#submit').click();
        await page.locator('#success').waitFor();
        assert.equal(posts.length, 2);
        assert.equal(posts[1].old_password, 'corrected');
        assert.equal(posts[1].new_password, posts[1].confirm_password);
        assert(await page.locator('#changeForm').isHidden());
        for (const field of [old, next, confirm]) assert.equal(await field.inputValue(), '');
        assert.deepEqual(errors, []);
        console.log('Passed: intranet origin, desktop/mobile, account prefill, reveal, validation, retry, success and clearing.');
    } finally { await browser.close(); }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
