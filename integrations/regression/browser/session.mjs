import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import path from 'node:path';

const {chromium} = createRequire(import.meta.url)('playwright-core');
const {origin, admin, ordinary, portal, pin} = JSON.parse(fs.readFileSync(0, 'utf8'));
assert.match(origin, /^https:\/\/127\.0\.0\.1:\d+$/);
const root = fs.realpathSync(portal);
const flags = JSON.parse(fs.readFileSync(path.join(root, 'cp/features.json'), 'utf8'));
assert.equal(flags.administration, false);

let stage = 'launch';
let browser;
try {
    browser = await chromium.launch({
        executablePath: process.env.CHROMIUM_PATH,
        args: ['--ignore-certificate-errors-spki-list=' + pin],
    });
    const page = await browser.newPage({serviceWorkers: 'block'});
    page.setDefaultTimeout(15000);
    const errors = [];
    page.on('pageerror', error => errors.push(error.name));
    // Only Portal assets come from disk. Cookie sessions and API calls go to Core.
    await page.route('**/*', route => {
        const url = new URL(route.request().url());
        if (url.origin !== origin) return route.abort();
        const p = url.pathname;
        if (p.startsWith('/api/') || p.startsWith('/c/')) return route.continue();
        if (p === '/cp/features.json') return route.fulfill({json: {...flags, administration: true}});
        const file = path.join(root, /^\/(?:harbor|account|$)/.test(p) ? 'index.html' : p);
        if (!fs.existsSync(file) || !fs.realpathSync(file).startsWith(root + '/') || !fs.statSync(file).isFile()) {
            return route.fulfill({status: 404});
        }
        return route.fulfill({path: file});
    });

    const features = '/api/cp/v1/features';
    const current = () => page.evaluate(async p => (await fetch(p)).status, features);
    const trigger = page.locator('.cp-trigger');
    const dialog = page.getByRole('dialog', {name: 'Registry tools', exact: true});
    const button = name => dialog.getByRole('button', {name, exact: true});
    const branding = dialog.getByRole('switch', {name: 'Portal branding', exact: true});
    async function login([user, password]) {
        await page.locator('#login_username').fill(user);
        await page.locator('#login_password').fill(password);
        await page.locator('#log_in').click();
        await trigger.waitFor();
    }
    async function logout() {
        await button('Close').click();
        await page.locator('clr-header .header-actions button.nav-text').click();
        await page.getByText('Log Out', {exact: true}).click();
        await page.locator('#login_username').waitFor();
        assert.equal(await trigger.count(), 0);
        assert.ok([401, 403].includes(await current()));
    }

    stage = 'anonymous access';
    await page.goto(origin + '/account/sign-in');
    await page.locator('#login_username').waitFor();
    assert.ok([401, 403].includes(await current()));
    stage = 'ordinary login';
    await login(ordinary);
    assert.equal(await current(), 403);
    await trigger.click();
    await dialog.getByLabel('Name', {exact: true}).waitFor();
    assert.equal(await button('Features').count(), 0);
    await logout();
    console.log('PASS: ordinary account cannot access feature administration');

    stage = 'administrator login';
    await login(admin);
    assert.equal(await current(), 200);
    await trigger.click();
    await button('Features').click();
    stage = 'save';
    await branding.waitFor();
    assert.equal(await branding.getAttribute('aria-checked'), 'false');
    await branding.click();
    const [saved] = await Promise.all([
        page.waitForResponse(r => r.url() === origin + features && r.request().method() === 'POST'),
        button('Confirm').click(),
    ]);
    assert.equal(saved.status(), 200);
    assert.equal((await saved.request().allHeaders()).origin, origin);
    await dialog.getByText('Request accepted.', {exact: false}).waitFor();
    stage = 'reload';
    await page.reload();
    await trigger.click();
    await button('Features').click();
    await branding.waitFor();
    assert.equal(await branding.getAttribute('aria-checked'), 'true');
    stage = 'administrator logout';
    await logout();
    assert.deepEqual(errors, []);
    console.log('PASS: admin preference survived reload and logout revoked access');
} catch (error) {
    // Playwright call logs can contain form values. Report the stage only.
    console.error('Portal browser check failed at ' + stage + ' (' + error.name + ')');
    process.exitCode = 1;
} finally {
    await browser?.close();
}
