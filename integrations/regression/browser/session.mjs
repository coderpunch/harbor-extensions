import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import path from 'node:path';

const {chromium} = createRequire(import.meta.url)('playwright-core');
const {origin, admin, ordinary, portal, pin, groupID, cacheID, registryID} = JSON.parse(fs.readFileSync(0, 'utf8'));
assert.match(origin, /^https:\/\/127\.0\.0\.1:\d+$/);
const root = fs.realpathSync(portal);
const flags = JSON.parse(fs.readFileSync(path.join(root, 'cp/features.json'), 'utf8'));
for (const key of ['administration', 'organizations', 'reports']) assert.equal(flags[key], false);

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
        if (p === '/cp/features.json') return route.fulfill({json: {...flags, administration: true, organizations: true, reports: true}});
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
    const inherit = dialog.getByLabel('Inherited project policy');
    const controls = ['Scan images on push', 'Generate SBOMs on push', 'Require Cosign signatures'];
    const severity = dialog.getByLabel('Block pulls at or above');
    const demo = dialog.getByRole('group', {name: 'project demo', exact: true});
    const cache = dialog.getByRole('group', {name: 'project cache', exact: true});
    const robots = demo.getByLabel('Allow project robots');
    const quota = demo.getByLabel('Quota (GiB)');
    const registry = dialog.getByLabel('Proxy registry ID');
    async function checkCache() {
        await cache.getByText('Proxy registry ID ' + registryID, {exact: true}).waitFor();
        assert.equal(await registry.count(), 0);
        assert.equal(await cache.getByLabel('Quota (GiB)').inputValue(), '1');
    }
    const groupRole = dialog.getByLabel('Group role');
    async function checkPolicy(active) {
        for (const label of controls) assert.equal(await dialog.getByLabel(label).isChecked(), active);
        assert.equal(await severity.inputValue(), active ? 'high' : '');
    }
    async function saveOrg() {
        await button('Review changes').click();
        const [saved] = await Promise.all([
            page.waitForResponse(r => r.url() === origin + '/api/cp/v1/organizations' && r.request().method() === 'POST'),
            button('Confirm').click(),
        ]);
        assert.equal(saved.status(), 200);
        await dialog.getByText('north saved.', {exact: true}).waitFor();
    }
    stage = 'administrator sets inherited controls';
    await page.setViewportSize({width: 1300, height: 1100});
    await login(admin);
    await trigger.click();
    await button('Organizations').click();
    await button('Open north').click();
    assert.equal(await dialog.getByLabel('Require Cosign signatures').isChecked(), true);
    for (const label of controls) await dialog.getByLabel(label).check();
    await severity.selectOption('high');
    stage = 'administrator grants OIDC group access and enables project robots';
    assert.equal(await robots.isChecked(), false);
    await robots.check();
    await button('Add group').click();
    await dialog.getByLabel('Group name').fill('north-reviewers');
    await button('Find group').click();
    await dialog.getByText('Found OIDC group · ID ' + groupID, {exact: true}).waitFor();
    assert.equal(await dialog.getByLabel('Group ID').inputValue(), String(groupID));
    assert.equal(await dialog.getByLabel('Group provider').inputValue(), '3');
    await groupRole.selectOption('guest');
    stage = 'administrator enrolls a private proxy cache';
    await button('Add project').click();
    await dialog.getByLabel('Project name').fill('cache');
    await dialog.getByLabel('Project ID').fill(String(cacheID));
    await registry.fill(String(registryID));
    await dialog.getByLabel('Quota (GiB)').last().fill('1');
    await saveOrg();
    await button('Open north').click();
    await checkCache();
    await checkPolicy(true);
    assert.equal(await groupRole.inputValue(), 'guest');
    assert.equal(await robots.isChecked(), true);
    console.log('PASS: organization administrator set four inherited controls');
    await logout();
    stage = 'ordinary login';
    await login(ordinary);
    assert.equal(await current(), 403);
    await trigger.click();
    await dialog.getByLabel('Name', {exact: true}).waitFor();
    assert.equal(await button('Features').count(), 0);
    assert.equal(await button('Reports').count(), 0);
    stage = 'organization delegate';
    await button('Organizations').click();
    await button('Open north').waitFor();
    assert.equal(await button('New organization').count(), 0);
    await button('Open north').click();
    assert.equal(await dialog.getByRole('checkbox', {name:'Require Cosign signatures'}).count(), 0);
    await inherit.getByText(/Scan images on push.*Require Cosign signatures.*High/).waitFor();
    assert.equal(await inherit.getByRole('checkbox').count(), 0);
    assert.equal(await severity.count(), 0);
    await dialog.getByText('Project robots allowed', {exact: true}).waitFor();
    await dialog.getByText('north-reviewers', {exact: true}).waitFor();
    assert.equal(await dialog.getByLabel('Allow project robots').count(), 0);
    assert.equal(await groupRole.count(), 0);
    assert.equal(await button('Add group').count(), 0);
    await checkCache();
    await quota.fill('2');
    await button('Review changes').click();
    await button('Confirm').click();
    await dialog.getByText('north saved.', {exact: true}).waitFor();
    await logout();
    console.log('PASS: delegate changed an assigned quota without system administration controls');

    stage = 'administrator login';
    await login(admin);
    assert.equal(await current(), 200);
    await trigger.click();
    stage = 'system administrator organization directory';
    await button('Organizations').click();
    await button('New organization').waitFor();
    await button('Open north').click();
    assert.equal(await quota.inputValue(), '2');
    await checkCache();
    console.log('PASS: private proxy enrollment stayed bound to its upstream across delegated quota changes');
    assert.equal(await dialog.getByRole('checkbox', {name:'Require Cosign signatures'}).isChecked(), true);
    stage = 'confirm delegate preserved policy';
    await checkPolicy(true);
    assert.equal(await groupRole.inputValue(), 'guest');
    assert.equal(await robots.isChecked(), true);
    stage = 'administrator changes and revokes group access and blocks project robots';
    await groupRole.selectOption('developer');
    await saveOrg();
    await button('Open north').click();
    assert.equal(await groupRole.inputValue(), 'developer');
    await button('Remove project cache').click();
    await button('Remove group north-reviewers').click();
    await robots.uncheck();
    for (const label of controls) await dialog.getByLabel(label).uncheck();
    await severity.selectOption('');
    await saveOrg();
    await button('Open north').click();
    assert.equal(await cache.count(), 0);
    await checkPolicy(false);
    assert.equal(await groupRole.count(), 0);
    assert.equal(await robots.isChecked(), false);
    console.log('PASS: administrator managed group access and robot creation while delegate preserved both');
    console.log('PASS: delegate preserved policy and system administrator released all controls');
    stage = 'scan coverage';
    await button('Reports').click();
    await button('Coverage CSV').waitFor();
    const [download] = await Promise.all([page.waitForEvent('download'), button('Coverage CSV').click()]);
    assert.equal(download.suggestedFilename(), 'harbor-coverage.csv');
    const csv = fs.readFileSync(await download.path(), 'utf8');
    assert.match(csv, /demo/);
    assert.match(csv, /missing/);
    await download.delete();
    console.log('PASS: administrator downloaded real scan coverage for the unscanned image');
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
    stage = 'branding and change history';
    await button('Branding').click();
    await dialog.getByLabel('Product name').fill('North registry');
    await button('Save branding').click();
    await button('Confirm').click();
    await button('History').click();
    await dialog.getByText('admin · theme', {exact: true}).waitFor();
    stage = 'reload';
    await page.reload();
    await trigger.click();
    await button('Features').click();
    await branding.waitFor();
    assert.equal(await branding.getAttribute('aria-checked'), 'true');
    await page.waitForFunction(() => document.title === 'North registry');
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
