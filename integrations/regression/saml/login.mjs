// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createRequire} from 'node:module';
import path from 'node:path';

const {chromium} = createRequire(import.meta.url)('playwright-core');
const {origin, issuer, password, portal, pin} = JSON.parse(fs.readFileSync(0, 'utf8'));
assert.match(origin, /^https:\/\/127\.0\.0\.1:\d+$/);
assert.match(issuer, /^https:\/\/localhost:\d+\/realms\/harbor$/);
const root = fs.realpathSync(portal);
const flags = JSON.parse(fs.readFileSync(path.join(root, 'cp/features.json'), 'utf8'));
assert.equal(flags.saml, false);

let stage = 'launch', browser;
try {
    browser = await chromium.launch({
        executablePath: process.env.CHROMIUM_PATH,
        args: ['--ignore-certificate-errors-spki-list=' + pin],
    });
    const page = await browser.newPage({serviceWorkers: 'block'});
    page.setDefaultTimeout(20000);
    // Supply only the packaged static assets and the opt-in flag. Keep real
    // cookies, redirects and cross-site POST between the two local services.
    await page.route('**/*', route => {
        const url = new URL(route.request().url());
        if (url.origin === new URL(issuer).origin) return route.continue();
        if (url.origin !== origin) return route.abort();
        const p = url.pathname;
        if (p.startsWith('/api/') || p.startsWith('/c/') || p === '/harbor/projects') return route.continue();
        if (p === '/cp/features.json') return route.fulfill({json: {...flags, saml: true}});
        const file = path.join(root, /^\/(?:harbor|account|$)/.test(p) ? 'index.html' : p);
        if (!fs.existsSync(file) || !fs.realpathSync(file).startsWith(root + '/') || !fs.statSync(file).isFile()) {
            return route.fulfill({status: 404});
        }
        return route.fulfill({path: file});
    });

    stage = 'Portal sign-in link';
    await page.goto(origin + '/account/sign-in');
    await page.locator('.cp-saml a').click();
    stage = 'Keycloak SAML sign-in';
    await page.locator('#kc-form-login').waitFor();
    assert.ok(page.url().startsWith(issuer + '/protocol/saml?'));
    assert.ok((await page.locator('#kc-form-login').getAttribute('action')).startsWith(issuer + '/login-actions/'));
    await page.locator('#username').fill('trialreader');
    await page.locator('#password').fill(password);
    stage = 'cross-site assertion POST and redirect';
    const [acs, landing] = await Promise.all([
        page.waitForResponse(r => r.url() === origin + '/c/saml/acs' && r.request().method() === 'POST'),
        page.waitForResponse(r => r.url() === origin + '/harbor/projects' &&
            r.request().isNavigationRequest() && r.request().method() === 'GET' &&
            r.request().redirectedFrom()?.url() === origin + '/c/saml/acs'),
        page.locator('#kc-login').click(),
    ]);
    stage = 'cross-site assertion POST status ' + acs.status();
    assert.equal(acs.status(), 303);
    assert.equal(acs.headers().location, '/harbor/projects');
    stage = 'post-login redirect status ' + landing.status();
    assert.equal(landing.request().redirectedFrom(), acs.request());
    assert.equal(landing.status(), 200);
    // Playwright can omit browser-supplied Sec-Fetch-* headers. Check the
    // independent hosts and the actual POST binding delivered to Core.
    assert.notEqual(new URL(issuer).hostname, new URL(acs.url()).hostname);
    const form = new URLSearchParams(acs.request().postData());
    assert.ok(form.get('SAMLResponse') && form.get('RelayState'));
    // Check the session in the page loaded by the actual redirect. The SPA
    // can update the URL immediately after loading the projects view.
    stage = 'Portal session';
    const menu = page.locator('clr-header .header-actions button.nav-text');
    await menu.waitFor();
    const account = await page.evaluate(async () => (await fetch('/api/v2.0/users/current')).json());
    assert.equal(account.username, 'localreader');
    assert.ok(!account.sysadmin_flag);
    assert.equal(await page.evaluate(async () => (await fetch('/api/v2.0/projects/private')).status), 200);
    stage = 'Portal logout';
    await menu.click();
    await page.getByText('Log Out', {exact: true}).click();
    await page.locator('.cp-saml a').waitFor();
    assert.equal(await page.evaluate(async () => (await fetch('/api/v2.0/users/current')).status), 401);
    console.log('PASS Chromium Portal sign-in, cross-site Keycloak POST, private project access and logout');
} catch {
    // Keep the assertion, login URL and credentials out of CI.
    console.error('SAML browser trial stopped during ' + stage);
    process.exitCode = 1;
} finally {
    if (browser) await browser.close();
}
