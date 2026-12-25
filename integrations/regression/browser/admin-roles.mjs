// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import path from 'node:path';

const {chromium} = createRequire(import.meta.url)('playwright-core');
const {origin, issuer, password, portal, role, pin, revision} = JSON.parse(fs.readFileSync(0, 'utf8'));
assert.match(origin, /^https:\/\/127\.0\.0\.1:\d+$/);
assert.match(issuer, /^https:\/\/localhost:\d+\/realms\/harbor$/);
assert.ok(['native', 'external', 'ordinary'].includes(role));
const root = fs.realpathSync(portal);
const flags = JSON.parse(fs.readFileSync(path.join(root, 'cp/features.json'), 'utf8'));
const admin = role !== 'ordinary';
let stage = 'launch', browser;
try {
    browser = await chromium.launch({
        executablePath: process.env.CHROMIUM_PATH,
        args: ['--ignore-certificate-errors-spki-list=' + pin],
    });
    const page = await browser.newPage({serviceWorkers:'block'});
    page.setDefaultTimeout(15000);
    // Only static files and public flags are substituted. Both identity
    // sources, the current-user flags and all feature requests go to Core.
    await page.route('**/*', route => {
        const url = new URL(route.request().url());
        if (url.origin === new URL(issuer).origin) return route.continue();
        if (url.origin !== origin) return route.abort();
        const p = url.pathname;
        if (p.startsWith('/api/') || p.startsWith('/c/') || p === '/harbor/projects') return route.continue();
        if (p === '/cp/features.json') return route.fulfill({json:{...flags, administration:true, reports:true}});
        const file = path.join(root, /^\/(?:harbor|account|$)/.test(p) ? 'index.html' : p);
        if (!fs.existsSync(file) || !fs.realpathSync(file).startsWith(root + '/') || !fs.statSync(file).isFile()) {
            return route.fulfill({status:404});
        }
        return route.fulfill({path:file});
    });
    stage = 'sign-in';
    if (role === 'native') {
        await page.goto(origin + '/account/sign-in');
        await page.locator('#login_username').fill('admin');
        await page.locator('#login_password').fill(password);
        await page.locator('#log_in').click();
    } else {
        await page.goto(origin + '/c/oidc/login?redirect_url=/harbor/projects');
        const form = page.locator('#kc-form-login');
        await form.waitFor();
        assert.ok(page.url().startsWith(issuer + '/protocol/openid-connect/auth?'));
        assert.ok((await form.getAttribute('action')).startsWith(issuer + '/login-actions/'));
        await page.locator('#username').fill('trialreader');
        await page.locator('#password').fill(password);
        await page.locator('#kc-login').click();
    }
    stage = 'current role';
    await page.locator('.cp-trigger').click();
    const dialog = page.getByRole('dialog', {name:'Registry tools', exact:true});
    const button = name => dialog.getByRole('button', {name, exact:true});
    await button('Bookmarks').waitFor();
    const actual = await page.evaluate(async () => {
        const user = await (await fetch('/api/v2.0/users/current')).json();
        return [user.username, user.sysadmin_flag === true, user.admin_role_in_auth === true];
    });
    assert.deepEqual(actual, [role === 'native' ? 'admin' : 'trialreader', role === 'native', role === 'external']);
    for (const [tab, endpoint] of [
        ['Reports', 'reports'], ['Workload identity', 'identity'], ['Features', 'features'],
    ]) {
        stage = tab + ' visibility';
        assert.equal(await button(tab).count(), admin ? 1 : 0);
        stage = tab + ' read';
        const status = await page.evaluate(async key => (await fetch('/api/cp/v1/' + key)).status, endpoint);
        stage += ' status ' + status;
        assert.equal(status, admin ? 200 : 403);
        if (!admin) continue;
        stage = tab + ' panel';
        await button(tab).click();
        if (tab === 'Reports') await button('Coverage CSV').waitFor();
        if (tab === 'Workload identity') await dialog.getByText('Federated accounts', {exact:true}).waitFor();
        if (tab === 'Features') await dialog.getByRole('switch', {name:'Portal branding', exact:true}).waitFor();
    }
    stage = 'server-side permissions';
    // Use valid request bodies in every session. The native administrator
    // enables a preference and the external administrator turns it back off.
    // A fresh ordinary session must fail even on direct API calls.
    const statuses = await page.evaluate(async ({revision, enabled}) => {
        const send = async (endpoint, body) => {
            const headers = {'Content-Type':'application/json'};
            const token = localStorage.getItem('__csrf');
            if (token) headers['X-Harbor-CSRF-Token'] = token;
            return (await fetch('/api/cp/v1/' + endpoint, {
                method:'POST', mode:'same-origin', redirect:'error', headers, body:JSON.stringify(body),
            })).status;
        };
        const validate = await send('identity', {config:{secretless_prefix:'trial-', bindings:[]}});
        const save = await send('features', {revision, action:'toggle', key:'branding', enabled});
        return [validate, save];
    }, {revision, enabled:role !== 'external'});
    stage = 'validator and feature write statuses ' + statuses.join('/');
    assert.deepEqual(statuses, admin ? [200, 200] : [403, 403]);
    console.log('PASS Portal tabs and Core permissions for ' + role + ' role');
} catch {
    // Browser exceptions may include the OIDC callback or form fields.
    console.error('Portal role trial stopped during ' + stage);
    process.exitCode = 1;
} finally {
    if (browser) await browser.close();
}
