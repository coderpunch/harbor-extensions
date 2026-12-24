// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import test from 'node:test';
import { organizationDraft } from '../assets/organizations.js';

const original = {
    name:'north', revision:'9007199254740993', budget_gib:100,
    projects:[{project_id:7, name:'images', quota_gib:50}],
    members:[{user_id:5, username:'alice', role:'admin'}, {user_id:9, username:'bob', role:'none'}],
};

test('new organizations start at revision zero with numeric IDs and whole GiB values', () => {
    const draft = structuredClone(original);
    draft.budget_gib = '100';
    draft.projects[0].project_id = '7';
    draft.projects[0].quota_gib = '50';
    draft.members[0].user_id = '5';
    assert.deepEqual(organizationDraft(draft, null, true), {...original, revision:'0'});
    assert.deepEqual(organizationDraft({...draft, name:'east'}, original, true), original);
    for (const name of ['Bad', '01', 'a'.repeat(64), 'a//b']) {
        assert.throws(() => organizationDraft({...draft, name}, null, true), /organization name/);
    }
});

test('draft rejects invalid allocations, ambiguous identities and duplicate assignments', () => {
    const check = overrides => organizationDraft({...original, ...overrides}, original, true);
    for (const budget_gib of ['1e2', '100.1', '0', '-9', '104857601']) {
        assert.throws(() => check({budget_gib}), /whole number/);
    }
    const project = original.projects[0];
    const extra = {project_id:8, name:'artifacts', quota_gib:50};
    const add = overrides => check({projects:[project, {...extra, ...overrides}]});
    assert.equal(add({}).projects.length, 2);
    assert.throws(() => add({quota_gib:51}), /exceed/);
    assert.throws(() => add({project_id:2147483648}), /Project ID/);
    assert.throws(() => add({quota_gib:0}), /Quota/);
    assert.throws(() => check({budget_gib:104857600, projects:[{...project, quota_gib:1048577}]}), /Quota/);
    assert.throws(() => add({name:project.name}), /only once/);
    assert.throws(() => add({project_id:project.project_id}), /only once/);
    assert.throws(() => check({members:[...original.members, original.members[0]]}), /only once/);
    assert.throws(() => check({members:[{...original.members[0], role:'owner'}]}), /allowed role/);
    assert.throws(() => check({projects:Array(101).fill(project)}), /100 projects/);
});

test('delegates retain the server revision, identities, roster, budget and administrator roles', () => {
    const draft = structuredClone(original);
    draft.budget_gib = 200;
    draft.projects[0] = {project_id:17, name:'other', quota_gib:'95'};
    draft.members[1] = {user_id:24, username:'mallory', role:'developer'};
    const result = organizationDraft(draft, original, false);
    assert.deepEqual(result, {
        ...original, projects:[{...original.projects[0], quota_gib:95}],
        members:[original.members[0], {...original.members[1], role:'developer'}],
    });
    assert.throws(() => organizationDraft(draft, null, false), /system administrators/);
    assert.throws(() => organizationDraft({...draft, members:[]}, original, false), /system administrators/);
    draft.members[1].role = 'admin';
    assert.throws(() => organizationDraft(draft, original, false), /allowed role/);
    draft.members[1].role = 'guest';
    draft.members[0].role = 'developer';
    assert.throws(() => organizationDraft(draft, original, false), /allowed role/);
});

test('inherited project controls have explicit release and sparse save semantics', () => {
    const policy = {auto_scan:true, auto_sbom_generation:true, require_cosign:true, block_severity:'high'};
    const existing = {...original, policy};
    assert.deepEqual(organizationDraft(existing, null, true).policy, policy);
    assert.deepEqual(organizationDraft(original, existing, true).policy, policy);
    assert.deepEqual(organizationDraft({...existing, policy:{}}, existing, true).policy, {});
    const disabled = {auto_scan:false, auto_sbom_generation:false, require_cosign:false, block_severity:''};
    assert.deepEqual(organizationDraft({...existing, policy:disabled}, existing, true).policy, {});
    for (const block_severity of ['critical','high','medium','low']) {
        const edited = {...original, policy:{...disabled, block_severity}};
        assert.deepEqual(organizationDraft(edited, existing, true).policy, {block_severity});
    }
    // A delegate may save quota changes without losing an admin-owned policy.
    assert.deepEqual(organizationDraft({...existing, policy:{}}, existing, false), existing);
    assert.deepEqual(organizationDraft(existing, original, false), original);
    for (const invalid of [null, [], true, {auto_scan:'true'}, {auto_sbom_generation:0},
        {require_cosign:null}, {new_control:true}, {block_severity:'all'}, {block_severity:false}]) {
        assert.throws(() => organizationDraft({...original, policy:invalid}, original, true), /Unsupported project policy/);
    }
});

// Optional browser exercise with isolated Core responses and no registry traffic.
test('organization forms in Chromium', {skip:!process.env.CHROMIUM_PATH}, async t => {
    const { chromium } = createRequire(import.meta.url)('playwright-core');
    const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH, headless:true});
    t.after(() => browser.close());
    const page = await browser.newPage({viewport:{width:360, height:720}});
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.route('**/*', route => {
        const pathname = new URL(route.request().url()).pathname;
        if (pathname === '/') return route.fulfill({contentType:'text/html', body:
            '<link rel="stylesheet" href="/panel.css"><link rel="stylesheet" href="/organizations.css">' +
            '<dialog class="cp-dialog"><section><div id="tab"></div></section></dialog>'});
        if (!['/panel.css', '/organizations.css', '/ui.js', '/organizations.js'].includes(pathname)) return route.abort();
        return route.fulfill({contentType:pathname.endsWith('js') ? 'text/javascript' : 'text/css',
            body:readFileSync(new URL('../assets' + pathname, import.meta.url))});
    });
    await page.goto('https://registry.test/');
    await page.evaluate(async org => {
        const {mountOrganizations} = await import('/organizations.js');
        const root = document.getElementById('tab');
        document.querySelector('dialog').showModal();
        window.changes = [];
        window.mount = (admin, writable, existing, status, localAdmin = admin, policy) => {
            window.dispose?.();
            const data = policy === undefined ? org : {...org, policy};
            window.dispose = mountOrganizations(root, {
                isAdmin:localAdmin,
                request:async (path, options) => {
                    if (path !== '/api/cp/v1/organizations') throw Error('Incorrect path');
                    if (options.body) window.changes.push(options);
                    if (status >= 400 && (options.body || status !== 409)) throw Object.assign(Error('Changed'), {status});
                    return {system_admin:admin, writable, policy_supported:policy !== undefined,
                        organizations:existing ? [data] : []};
                },
            });
        };
        window.mount(true, true, false, 200, false);
    }, original);
    const click = name => page.getByRole('button', {name, exact:true}).click();
    const count = async () => page.evaluate(() => window.changes.length);
    const fits = () => page.locator('section').evaluate(node => node.scrollWidth <= node.clientWidth);
    await click('New organization');
    assert.equal(await page.getByText('Inherited project policy').count(), 0);
    await page.getByLabel('Organization name').fill('north');
    await page.getByLabel('Storage budget').fill('25');
    await click('Add project');
    await page.getByLabel('Project name').fill('images');
    await page.getByLabel('Project ID').fill('7');
    await page.getByLabel('Quota (GiB)').fill('30');
    await page.getByText(/5 GiB over budget/).waitFor();
    await click('Review changes');
    await page.getByText(/exceed the organization budget/).waitFor();
    assert.equal(await count(), 0);
    await page.getByLabel('Quota (GiB)').fill('20');
    assert.equal(await page.getByRole('alert').count(), 0);
    await click('Add member');
    await page.getByLabel('Username').fill('alice');
    await page.getByLabel('User ID').fill('5');
    await page.getByRole('combobox').selectOption('admin');
    assert.equal(await fits(), true);
    await click('Review changes');
    await click('Back');
    assert.equal(await count(), 0);
    await click('Review changes');
    await click('Confirm');
    assert.deepEqual(await page.evaluate(() => window.changes[0]), {method:'POST', body:{
        action:'save', organization:{name:'north', revision:'0', budget_gib:25,
            projects:[{...original.projects[0], quota_gib:20}], members:[original.members[0]]},
    }});

    await page.evaluate(() => window.mount(false, true, true, 409, true));
    await click('Open north');
    assert.equal(await page.getByRole('button', {name:/New|Add|Delete|Remove/}).count(), 0);
    assert.equal(await page.locator('select option[value=admin]').count(), 0);
    await page.getByRole('combobox').selectOption('guest');
    assert.ok(await page.getByRole('button', {name:'Review changes'}).isEnabled());
    await page.getByLabel('Quota (GiB)').fill('75');
    await click('Review changes');
    await click('Confirm');
    await page.getByText(/Reload to discard/).waitFor();
    assert.equal(await page.getByLabel('Quota (GiB)').inputValue(), '75');
    await click('Reload organizations');
    await click('Open north');
    assert.equal(await page.getByLabel('Quota (GiB)').inputValue(), '50');

    await page.evaluate(() => window.mount(true, false, true));
    await click('Open north');
    assert.equal(await page.locator('form :is(input,select,button)').count(), 0);
    await page.evaluate(() => window.mount(true, true, true));
    await click('Open north');
    await click('Remove project images');
    await click('Remove member bob');
    await click('Review changes');
    await page.getByText(/releases 1 project and removes 1 member/).waitFor();
    await click('Back');
    await click('All organizations');
    await click('Confirm');
    await click('Open north');
    await page.getByText('bob').waitFor();
    await click('Delete organization');
    await click('Confirm');
    assert.deepEqual(await page.evaluate(() => window.changes.at(-1).body),
        {action:'delete', organization:{name:'north', revision:original.revision}});
    await page.evaluate(() => window.mount(false, true, true, 403));
    await page.getByText(/unavailable for this account/).waitFor();
    assert.equal(await page.locator('#tab button').count(), 0);
    assert.equal(await count(), 3);

    const policy = {auto_scan:true, auto_sbom_generation:true, require_cosign:true, block_severity:'high'};
    const openWithPolicy = async (admin, writable, value) => {
        await page.evaluate(([admin, writable, value]) =>
            window.mount(admin, writable, true, 200, admin, value), [admin, writable, value]);
        await click('Open north');
    };
    const scan = page.getByLabel('Scan images on push');
    const sbom = page.getByLabel('Generate SBOMs on push');
    const cosign = page.getByLabel('Require Cosign signatures');
    const threshold = page.getByLabel('Block pulls at or above');
    await openWithPolicy(true, true, {});
    assert.equal(await threshold.inputValue(), '');
    await scan.check();
    await sbom.check();
    await cosign.check();
    await threshold.selectOption('high');
    await page.getByText(/compatible scanner.*unscanned images.*Unsigned images/).waitFor();
    assert.equal(await fits(), true);
    await click('Review changes');
    await page.getByText(/Inherited rules after saving.*Block pulls at High/).waitFor();
    await click('Confirm');
    assert.deepEqual(await page.evaluate(() => window.changes.at(-1).body.organization.policy), policy);

    await openWithPolicy(false, true, policy);
    await page.getByText(/Scan images on push.*Require Cosign signatures.*High/).waitFor();
    assert.equal(await threshold.count(), 0);
    assert.equal(await page.getByRole('checkbox').count(), 0);
    await page.getByLabel('Quota (GiB)').fill('76');
    await click('Review changes');
    await click('Confirm');
    assert.deepEqual(await page.evaluate(() => window.changes.at(-1).body.organization.policy), policy);
    await openWithPolicy(true, false, policy);
    await page.getByText(/Scan images on push.*Require Cosign signatures.*High/).waitFor();
    assert.equal(await page.locator('form :is(input,select,button)').count(), 0);

    await openWithPolicy(true, true, policy);
    assert.equal(await threshold.inputValue(), 'high');
    await threshold.selectOption('critical');
    await click('Review changes');
    await page.getByText(/Block pulls at Critical.*previous threshold was High/).waitFor();
    await click('Back');
    assert.equal(await count(), 5);
    await scan.uncheck();
    await sbom.uncheck();
    await cosign.uncheck();
    await threshold.selectOption('');
    await click('Review changes');
    await page.getByText(/restores the affected project settings/).waitFor();
    await click('Confirm');
    assert.deepEqual(await page.evaluate(() => window.changes.at(-1).body.organization.policy), {});
    await openWithPolicy(true, true, {unsupported:true});
    await page.getByText(/Check the Portal and Core versions/).waitFor();
    assert.equal(await page.getByRole('form').count(), 0);
    assert.equal(await count(), 6);
    assert.deepEqual(errors, []);
});
