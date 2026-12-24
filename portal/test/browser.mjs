// SPDX-License-Identifier: Apache-2.0
// Run manually against an extracted Portal image with a simulated same-origin Core.
// No service credentials are used. The launched browser has no live API routes.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(import.meta.url)('playwright-core');
const html = path.resolve(process.argv[2]);
const examples = fileURLToPath(new URL('../examples/', import.meta.url));
const host = 'https://registry.test';
const entry = fs.readFileSync(path.join(html, 'index.html'), 'utf8');
assert.match(entry, /src="\/cp\/panel\.js"/);
let enabled = true;
let admin = true;
let loggedIn = true;
const calls = [];
const errors = [];

async function intercept(route) {
    const req = route.request();
    const url = new URL(req.url());
    if (url.origin !== host) return route.abort();
    const p = url.pathname;
    if (p.startsWith('/api/') || p.startsWith('/c/')) {
        calls.push(p);
        const send = (json, status = 200) => route.fulfill({status, headers: {'X-Total-Count':'1'}, json});
        const project = {
            name: 'demo', project_id: 1, owner_name: 'operator', repo_count: 1, metadata: {public:'false'},
            creation_time: '2026-01-01T00:00:00Z', current_user_role_id: 1,
        };
        if (p.endsWith('/systeminfo')) return send({
            auth_mode:'db_auth', registry_url:host, external_url:host, self_registration:true,
            harbor_version:'v2.16.0', read_only:false, project_creation_restriction:'everyone',
        });
        if (p.endsWith('/users/current')) return loggedIn
            ? send({username:'operator', user_id:7, realname:'Operator', sysadmin_flag:admin})
            : send({}, 401);
        if (p.endsWith('/projects')) return send([project]);
        if (p.endsWith('/projects/1')) return send(project);
        if (p.endsWith('/robots')) {
            if (url.searchParams.get('q') !== 'Level=project,ProjectID=1') return send({}, 400);
            return send([{id:22, level:'project', name:'robot$demo+builder', expires_at:-1}]);
        }
        if (p === '/api/cp/v1/identity') {
            if (!admin) return send({}, 403);
            if (req.method() === 'POST') {
                if (req.headers().origin !== host) return send({}, 403);
                const body = req.postDataJSON();
                return body.username ? send({valid:true, usable_keys:2}) : send({valid:true});
            }
            return send({enabled:true, config:{secretless_prefix:'federated-', bindings:[
                {username:'wi-demo', robot_name:'robot$demo+reader', robot_id:13},
            ]}});
        }
        if (p.endsWith('/statistics')) return send({});
        if (p.endsWith('/artifacts/stable')) return send({digest:'sha256:' + 'a'.repeat(64)});
        return send([]);
    }
    if ((enabled && p === '/cp/features.json') || p === '/setting.json' || p.startsWith('/images/forge')) {
        return route.fulfill({path:path.join(examples, path.basename(p))});
    }
    if (p.startsWith('/harbor') || p.startsWith('/account') || p === '/') {
        return route.fulfill({contentType:'text/html', body:entry});
    }
    const file = path.join(html, p);
    return fs.existsSync(file) && fs.statSync(file).isFile()
        ? route.fulfill({path:file}) : route.fulfill({status:404});
}

const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH, headless:true});
try {
    const page = await browser.newPage({serviceWorkers:'block'});
    await page.route('**/*', intercept);
    page.on('pageerror', err => errors.push(err.message));
    page.setDefaultTimeout(10000);
    const dlg = page.locator('.cp-dialog');
    const button = name => dlg.getByRole('button',{name, exact:true});
    const trigger = page.locator('.cp-trigger');
    const visit = async (path = '/harbor/projects') => {
        await page.goto(host + path);
        await page.locator('clr-header').waitFor();
    };
    await visit();
    await trigger.click();
    assert.equal(await page.title(), 'Forge Registry');
    await dlg.getByLabel('Name', {exact:true}).fill('Readers');
    await dlg.getByPlaceholder('name=~demo').fill('name=~demo');
    await button('Save current view').click();
    await button('Readers · name=~demo').click();
    await dlg.getByRole('link', {name:'demo'}).waitFor();
    await button('Workload identity').click();
    await button('Test keys').click();
    await dlg.getByText('Verified 2 issuer keys', {exact:false}).waitFor();
    await dlg.getByPlaceholder('e.g. 27').fill('1');
    await button('Find robots').click();
    await button('Add binding').click();
    const draft = JSON.parse(await dlg.locator('textarea').inputValue());
    assert.equal(draft.bindings.at(-1).robot_id, 22);
    assert.equal(draft.bindings.at(-1).federated_only, true);
    await button('Validate').click();
    await dlg.getByText('Core accepted', {exact:false}).waitFor();
    const download = page.waitForEvent('download');
    await button('Validate and download').click();
    const saved = await download;
    assert.equal(saved.suggestedFilename(), 'bindings.json');
    assert.deepEqual(JSON.parse(fs.readFileSync(await saved.path(), 'utf8')), draft);
    await button('Close').click();
    await trigger.click();
    await button('Readers · name=~demo').waitFor();
    await button('Remove').click();
    await button('Close').click();

    admin = false;
    calls.length = 0;
    await visit();
    await trigger.click();
    await dlg.getByLabel('Name', {exact:true}).waitFor();
    assert.equal(await button('Workload identity').count(), 0);
    assert.equal(calls.includes('/api/cp/v1/identity'), false);
    await button('Close').click();
    await page.evaluate(() => history.pushState({}, '', '/harbor/projects/1/repositories/toolbox/artifacts-tab'));
    await trigger.click();
    await dlg.getByLabel('Name', {exact:true}).fill('My toolkit');
    await dlg.getByPlaceholder('e.g. stable').fill('stable');
    await button('Save current view').click();
    await button('My toolkit · stable').click();
    await page.waitForURL('**/artifacts/sha256:*');

    enabled = false;
    await visit();
    assert.equal(await trigger.count(), 0);
    enabled = true;
    loggedIn = false;
    await visit('/account/sign-in');
    await page.getByText('Welcome to Forge', {exact:false}).waitFor();
    assert.equal(await trigger.count(), 0);
    assert.deepEqual(errors, []);
    console.log('Portal checks passed with simulated API responses');
} finally {
    await browser.close();
}
