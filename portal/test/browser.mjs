// SPDX-License-Identifier: Apache-2.0
// Run manually against an extracted Portal image with a simulated same-origin Core.
// No service credentials are used. The launched browser has no live API routes.
import {testIdentity} from './identity-browser.mjs';
import {testPackages} from './packages-browser.mjs';
import {testSettings} from './settings-browser.mjs';
import {testSaml} from './saml-browser.mjs';
import {modelPreview} from './transfer-fixture.mjs';
import {testManifest, testRepairs} from './transfer-browser.mjs';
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
const changes = [];
const preferences = {workloadIdentity:true, bookmarks:true, branding:true};
const config = {secretless_prefix:'federated-', bindings:[
    {username:'wi-demo', robot_name:'robot$demo+reader', robot_id:13, api_access:true, federated_only:true},
]};
const features = {
    revision:'r1', writable:true,
    links:{projects:{demo:['approved','base']}},
    features:[
        {key:'exchange', title:'Workload exchange', enabled:true, configured:true, managed:true},
        {key:'links', title:'Linked projects', enabled:true, configured:true, managed:true},
        {key:'bookmarks', title:'Bookmarks', enabled:true, configured:true, managed:true},
        {key:'packages', title:'Package gateway', enabled:false, configured:false, managed:true},
        {key:'audit', title:'Audit export', enabled:true, configured:true, managed:false},
    ],
    profiles:[
        {name:'archive', kind:'sftp', profileFingerprint:'a'.repeat(64),
            preview:{source:'registry.test/team/api:v1', destination:'SFTP archive'}},
        {name:'models', kind:'model-sync', profileFingerprint:'b'.repeat(64), preview:modelPreview},
        {name:'unapproved', kind:'model-sync', profileFingerprint:'c'.repeat(64),
            preview:{...modelPreview, manifest:undefined}},
        {name:'changed', kind:'model-sync', profileFingerprint:'e'.repeat(64),
            preview:{...modelPreview, source:'other/repository'}},
        {name:'obsolete', kind:'retired', status:'Stopped', job_id:'done'},
        {name:'legacy', kind:'sftp'},
    ],
};
const management = '/api/cp/v1/features';
const publiclyVisible = '/api/cp/v1/portal';

function change(body, send) {
    if (!features.writable) return send({error:'Read only'}, 403);
    if (features.revision !== body.revision) return send({error:'Changed settings'}, 409);
    const profile = features.profiles.find(item => item.name === body.profile);
    if (['run','schedule'].includes(body.action) && body.profileFingerprint !== profile.profileFingerprint) {
        return send({error:'Changed profile'}, 409);
    }
    switch (body.action) {
        case 'bindings':
            config.bindings = body.bindings.bindings;
            break;
        case 'toggle':
            features.features.find(item => item.key === body.key).enabled = body.enabled;
            preferences[body.key] = body.enabled;
            break;
        case 'links':
            features.links = body.links;
            break;
        case 'run':
            profile.job_id = 'manual-1';
            profile.status = 'Running';
            break;
        case 'cancel':
            profile.status = 'Stopped';
            break;
        case 'schedule':
            if (profile.schedule_id) return send({error:'Existing schedule'}, 409);
            profile.schedule = body.schedule;
            profile.schedule_status = 'Scheduled';
            profile.schedule_id = '0'.repeat(24);
            break;
        case 'repair':
        case 'stop':
            if (body.action === 'repair' && (body.scheduleID !== profile.schedule_id ||
                !['Missing','Stopped','Untracked'].includes(profile.schedule_status))) {
                return send({error:'Changed policy'}, 409);
            }
            profile.schedule = '';
            profile.schedule_id = '';
            profile.schedule_status = '';
            delete profile.schedule_profile_changed;
            break;
        default:
            return send({error:'Unexpected action'}, 400);
    }
    changes.push(body);
    features.revision = 'r' + (changes.length + 1);
    return send(features);
}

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
        if (p === publiclyVisible) return send(preferences);
        if (p === management) {
            if (!admin) return send({}, 403);
            if (req.method() === 'GET') return send(features);
            if (req.method() !== 'POST' || req.headers().origin !== host) return send({}, 403);
            return change(req.postDataJSON(), send);
        }
        if (p === '/api/cp/v1/identity') {
            if (!admin) return send({}, 403);
            if (req.method() === 'POST') {
                if (req.headers().origin !== host) return send({}, 403);
                const body = req.postDataJSON();
                if (body.override?.bindings[0]?.issuer === 'untrusted') return send({error:'Issuer is outside trusted configuration'}, 400);
                return body.username ? send({valid:true, usable_keys:2}) : send({valid:true});
            }
            return send({enabled:true, mounted:true, config});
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
    const dlg = page.getByRole('dialog', {name:'Registry tools', exact:true});
    const confirm = async () => {
        await button('Confirm').click();
        await dlg.getByText('Request accepted.', {exact:false}).waitFor();
    };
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
    const editor = dlg.locator('textarea');
    await dlg.getByLabel('Pause in draft').check();
    assert.equal(JSON.parse(await editor.inputValue()).bindings[0].disabled, true);
    await dlg.getByLabel('Pause in draft').uncheck();
    const account = structuredClone(config);
    account.bindings[0].issuer = 'untrusted';
    await editor.fill(JSON.stringify(account));
    await dlg.getByText(/REST API enabled/).waitFor();
    await button('Save live bindings').click();
    await dlg.getByText('Issuer is outside trusted configuration').waitFor();
    delete account.bindings[0].issuer;
    account.bindings[0].username = 'wi-edited';
    await editor.fill(JSON.stringify(account));
    features.revision = 'changed';
    await button('Save live bindings').click();
    await dlg.getByText(/This policy grants Harbor REST API access/).waitFor();
    await button('Confirm').click();
    await dlg.getByText('The draft was discarded', {exact:false}).waitFor();
    assert.deepEqual(JSON.parse(await editor.inputValue()), config);
    assert.equal(changes.length, 0);
    await editor.fill(JSON.stringify(account));
    await button('Save live bindings').click();
    await dlg.getByText(/This policy grants Harbor REST API access/).waitFor();
    await button('Confirm').click();
    await dlg.getByText('Live bindings saved', {exact:false}).waitFor();
    assert.deepEqual(changes[0], {revision:'changed', action:'bindings', bindings:account});
    await button('Features').click();
    const bookmarks = dlg.getByRole('switch', {name:'Bookmarks'});
    await bookmarks.waitFor();
    assert.equal(await dlg.getByRole('switch').count(), 3);
    await bookmarks.click();
    await button('Back').click();
    assert.equal(changes.length, 1);
    await bookmarks.click();
    await confirm();
    assert.equal(await bookmarks.getAttribute('aria-checked'), 'false');
    assert.equal(preferences.bookmarks, false);
    await button('Project links').click();
    await page.setViewportSize({width:375,height:812});
    assert.equal(await dlg.evaluate(node => node.querySelector('section').scrollWidth <= node.querySelector('section').clientWidth), true);
    await button('Move Destination 2 up').click();
    await button('Add destination').click();
    const third = dlg.getByLabel('Destination 3', {exact:true});
    await third.fill('approved');
    await button('Save links').click();
    await dlg.getByText('Each destination must be unique', {exact:false}).waitFor();
    await third.fill('shared');
    await button('Save links').click();
    await confirm();
    assert.deepEqual(features.links.projects, {demo:['base', 'approved', 'shared']});
    await page.setViewportSize({width:1280,height:820});
    await button('Transfers').click();
    const transfer = name => dlg.locator('.cp-card').filter({has:page.getByText(name, {exact:true})});
    assert.equal(await transfer('obsolete').getByText('Run now').count(), 0);
    assert.equal(await transfer('legacy').getByText('Run now').count(), 0);
    assert.equal(await transfer('legacy').getByText('Save schedule').count(), 0);
    await testManifest(dlg, button, transfer);
    await transfer('archive').getByText('Run now').click();
    await dlg.locator('.cp-confirm').getByText('registry.test/team/api:v1 → SFTP archive', {exact:false}).waitFor();
    features.profiles[0].profileFingerprint = 'd'.repeat(64);
    features.profiles[0].preview.source = 'registry.test/team/api:v2';
    await button('Confirm').click();
    await dlg.getByText('Refresh and review the transfer again.', {exact:false}).waitFor();
    assert.equal(features.profiles[0].job_id, undefined);
    await button('Refresh').click();
    await transfer('archive').getByText('Source · registry.test/team/api:v2').waitFor();
    await transfer('archive').getByText('Run now').click();
    await confirm();
    assert.equal(changes.at(-1).profileFingerprint, 'd'.repeat(64));
    await dlg.getByText('Last manual job · Running · manual-1').waitFor();
    await button('Cancel job').click();
    await confirm();
    assert.equal(changes.at(-1).profileFingerprint, undefined);
    assert.equal(features.profiles[0].status, 'Stopped');
    const schedule = transfer('models').getByLabel('Recurring schedule in UTC');
    await schedule.fill('0 30 2 * * *');
    await transfer('models').getByText('Save schedule').click();
    await dlg.locator('.cp-confirm').getByText(modelPreview.source + ' → ' + modelPreview.destination, {exact:false}).waitFor();
    await dlg.locator('.cp-confirm').getByText(modelPreview.manifest.digest, {exact:false}).waitFor();
    await confirm();
    assert.equal(changes.at(-1).profileFingerprint, 'b'.repeat(64));
    assert.equal(features.profiles[1].schedule, '0 30 2 * * *');
    assert.equal(await transfer('models').getByText('Save schedule').count(), 0);
    features.profiles[1].schedule_profile_changed = true;
    await button('Refresh').click();
    await transfer('models').getByText('This schedule uses a previous profile.', {exact:false}).waitFor();
    await button('Stop schedule').click();
    await confirm();
    assert.equal(changes.at(-1).profileFingerprint, undefined);
    assert.equal(features.profiles[1].schedule, '');
    await testRepairs(dlg, button, transfer('models'), features, changes, confirm);
    await button('Close').click();
    features.writable = false;
    await visit();
    await trigger.click();
    await button('Features').click();
    await dlg.getByText('Read only.', {exact:false}).waitFor();
    assert.equal(await button('Bookmarks').count(), 0);
    assert.equal(await dlg.getByRole('switch').count(), 0);
    assert.equal(await button('Save live bindings').count(), 0);
    await button('Transfers').click();
    assert.equal(await button('Run now').count(), 0);
    await transfer('models').getByText('Schedule · Missing · ' + 'f'.repeat(24)).waitFor();
    assert.equal(await button('Repair schedule').count(), 0);
    await button('Close').click();
    features.writable = true;
    preferences.bookmarks = true;
    await visit();
    await trigger.click();
    await button('Readers · name=~demo').waitFor();
    await button('Remove').click();
    await button('Close').click();

    await testSettings(page, host);
    await testIdentity(page, host);
    await testPackages(page, host);
    admin = false;
    calls.length = 0;
    await visit();
    await trigger.click();
    await dlg.getByLabel('Name', {exact:true}).waitFor();
    assert.equal(await button('Workload identity').count(), 0);
    assert.equal(await button('Reports').count(), 0);
    assert.equal(await button('Organizations').count(), 1);
    assert.equal(calls.includes('/api/cp/v1/identity'), false);
    assert.equal(await button('Features').count(), 0);
    assert.equal(calls.includes(management), false);
    await button('Close').click();
    await page.evaluate(() => history.pushState({}, '', '/harbor/projects/1/repositories/toolbox/artifacts-tab'));
    await trigger.click();
    await dlg.getByLabel('Name', {exact:true}).fill('My toolkit');
    await dlg.getByPlaceholder('e.g. stable').fill('stable');
    await button('Save current view').click();
    await button('My toolkit · stable').click();
    await page.waitForURL('**/artifacts/sha256:*');

    enabled = false;
    calls.length = 0;
    await visit();
    assert.equal(await trigger.count(), 0);
    assert.equal(calls.includes(publiclyVisible), false);
    enabled = true;
    loggedIn = false;
    await visit('/account/sign-in');
    await page.getByText('Welcome to Forge', {exact:false}).waitFor();
    assert.equal(await trigger.count(), 0);
    await testSaml(page, host);
    assert.deepEqual(errors, []);
    console.log('Portal checks passed with simulated API responses');
} finally {
    await browser.close();
}
