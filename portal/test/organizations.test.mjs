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
const team = {group_id:22, group_name:'qa-readers', group_type:3, role:'guest'};
const managed = {...original, groups:[team], projects:[{...original.projects[0], allow_project_robots:true}]};
const cache = {project_id:8, name:'upstream', quota_gib:10, proxy_registry_id:25};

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

test('registered groups require exact names, unique IDs, known providers and non-admin roles', () => {
    const check = groups => organizationDraft({...original, groups}, original, true);
    for (const [group_type, role] of [[1,'limited_guest'], [2,'guest'], [3,'developer'], [3,'none']]) {
        const group = {...team, group_type, role};
        assert.deepEqual(check([{...group, group_id:'22'}]).groups, [group]);
    }
    for (const group_id of ['0', -1, '1.5', '2147483648']) {
        assert.throws(() => check([{...team, group_id}]), /Group ID/);
    }
    for (const group_name of ['', '    ', 'qa\0']) {
        assert.throws(() => check([{...team, group_name}]), /registered Harbor group/);
    }
    for (const group_type of ['3', 0, 4, null]) {
        assert.throws(() => check([{...team, group_type}]), /provider/);
    }
    for (const role of ['owner', 'admin', '']) {
        assert.throws(() => check([{...team, role}]), /non-administrator role/);
    }
    assert.throws(() => check([{...team, manager:true}]), /Unsupported group/);
    assert.throws(() => check([team, {...team, group_name:'other'}]), /only once/);
    assert.throws(() => check([team, {...team, group_type:1, group_id:23}]), /only once/);
    assert.throws(() => check(Array(101).fill(team)), /100 groups/);
});

test('omitted controls retain group grants and project-specific robot settings', () => {
    assert.deepEqual(organizationDraft(original, managed, true), managed);
    const released = {...original, groups:[], projects:[{...original.projects[0], allow_project_robots:false}]};
    assert.deepEqual(organizationDraft(released, managed, true), released);
    assert.deepEqual(organizationDraft(released, managed, false), managed);
    assert.deepEqual(organizationDraft(managed, original, false), original);
    const newProject = {project_id:99, name:'new', quota_gib:1};
    const change = {...original, projects:[newProject, ...original.projects]};
    assert.deepEqual(organizationDraft(change, managed, true), {...managed, projects:[newProject, ...managed.projects]});
    for (const allow_project_robots of ['false', 1, null, {}]) {
        assert.throws(() => organizationDraft({...original, projects:[{...newProject, allow_project_robots}]},
            original, true), /Unsupported project robot/);
    }
});

test('proxy enrollment requires the native registry ID and keeps existing bindings immutable', () => {
    const attached = {...original, projects:[...original.projects, cache]};
    const draft = proxy_registry_id => ({...original, projects:[...original.projects, {...cache, proxy_registry_id}]});
    assert.deepEqual(organizationDraft(draft('25'), original, true), attached);
    assert.deepEqual(organizationDraft(draft(2147483647), original, true), draft(2147483647));
    assert.equal(Object.hasOwn(organizationDraft(draft(''), original, true).projects[1], 'proxy_registry_id'), false);
    for (const id of [0, -1, 2147483648, null, true, [25], ' 25', '1e2', '2.5', '025']) {
        assert.throws(() => organizationDraft(draft(id), original, true), /registry ID/);
    }
    for (const admin of [true, false]) {
        const changed = draft(42);
        changed.projects[0] = {...original.projects[0], proxy_registry_id:55};
        assert.deepEqual(organizationDraft(changed, attached, admin), attached);
        assert.deepEqual(organizationDraft(draft(undefined), attached, admin), attached);
    }
    for (const id of [0, '25', -1, 2147483648, false, null, [25]]) {
        assert.throws(() => organizationDraft(attached, draft(id), true), /Unsupported proxy registry/);
    }
});

// Optional browser exercise with isolated Core responses and no registry traffic.
async function harness(t) {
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
        window.mount = (admin, writable, existing, status, localAdmin = admin, policy, principals, proxies) => {
            window.dispose?.();
            const data = {...org, ...principals, policy};
            window.dispose = mountOrganizations(root, {
                isAdmin:localAdmin,
                request:async (path, options) => {
                    if (path.startsWith('/api/v2.0/usergroups?')) {
                        const uri = new URL(path, location.href);
                        if (!admin || !writable || options?.body) throw Error('Invalid group lookup');
                        const name = uri.searchParams.get('group_name');
                        if (name === 'unavailable') throw Error('Unavailable');
                        if (name === 'pending') await new Promise(resolve => { window.finishLookup = resolve; });
                        const item = {group_name:'qa-readers', id:22, group_type:3};
                        return [item, {...item, id:99, group_name:'qa-readers-us'}];
                    }
                    if (path !== '/api/cp/v1/organizations') throw Error('Incorrect path');
                    if (options.body) window.changes.push(options);
                    if (status >= 400 && (options.body || status !== 409)) throw Object.assign(Error('Changed'), {status});
                    return {system_admin:admin, writable, policy_supported:policy !== undefined,
                        principals_supported:principals !== undefined,
                        proxy_supported:proxies,
                        organizations:existing ? [data] : []};
                },
            });
        };
        window.mount(true, true, false, 200, false);
    }, original);
    const click = name => page.getByRole('button', {name, exact:true}).click();
    const count = async () => page.evaluate(() => window.changes.length);
    const fits = () => page.locator('section').evaluate(node => node.scrollWidth <= node.clientWidth);
    return {page, click, count, fits, errors};
}

test('organization forms in Chromium', {skip:!process.env.CHROMIUM_PATH}, async t => {
    const {page, click, count, fits, errors} = await harness(t);
    await click('New organization');
    assert.equal(await page.getByText('Inherited project policy').count(), 0);
    assert.equal(await page.getByRole('button', {name:'Add group'}).count(), 0);
    await page.getByLabel('Organization name').fill('north');
    await page.getByLabel('Storage budget').fill('25');
    await click('Add project');
    assert.equal(await page.getByLabel('Allow project robots').count(), 0);
    assert.equal(await page.getByLabel('Proxy registry ID').count(), 0);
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

test('the proxy registry ID can only be entered when attaching a project in Chromium',
    {skip:!process.env.CHROMIUM_PATH}, async t => {
    const {page, click, fits, errors, count} = await harness(t);
    const open = async (admin, writable, data, supported = true) => {
        await page.evaluate(args => window.mount(...args),
            [admin, writable, true, 200, admin, {require_cosign:true}, data, supported]);
        await click('Open north');
    };
    const registry = page.getByLabel('Proxy registry ID');
    const project = page.getByLabel('Project ID');
    const saved = () => page.evaluate(() => window.changes.at(-1).body.organization);
    const attached = {...original, projects:[cache]};
    await open(true, true, original);
    await click('Add project');
    assert.equal(await registry.isDisabled(), true);
    await page.getByLabel('Project name').fill('upstream');
    await project.fill('8');
    await registry.fill('25');
    await project.fill('9');
    assert.equal(await registry.inputValue(), '');
    await project.fill('8');
    await page.getByLabel('Quota (GiB)').last().fill('10');
    await registry.fill('2147483648');
    await click('Review changes');
    await page.getByRole('alert').filter({hasText:/Proxy registry ID/}).waitFor();
    assert.equal(await count(), 0);
    await registry.fill('25');
    await click('Add project');
    await click('Remove project 3');
    assert.equal(await registry.inputValue(), '25');
    assert.equal(await fits(), true);
    await click('Review changes');
    await page.getByText(/upstream \(registry 25\).*filters stay locked.*Only cached images/).waitFor();
    await click('Confirm');
    assert.deepEqual((await saved()).projects, [...original.projects, cache]);

    await open(true, true, attached);
    await page.getByText('Proxy registry ID 25', {exact:true}).waitFor();
    assert.equal(await registry.count(), 0);
    await click('Remove project upstream');
    await click('Add project');
    await project.fill('8');
    assert.equal(await registry.inputValue(), '25');
    assert.equal(await registry.isDisabled(), true);
    await project.fill('9');
    assert.equal(await registry.isDisabled(), false);
    assert.equal(await registry.inputValue(), '');

    await open(false, true, attached);
    await page.getByText('Proxy registry ID 25', {exact:true}).waitFor();
    assert.equal(await registry.count(), 0);
    await page.getByLabel('Quota (GiB)').fill('11');
    await click('Review changes');
    await click('Confirm');
    assert.deepEqual((await saved()).projects, [{...cache, quota_gib:11}]);
    await open(true, false, attached);
    await page.getByText('Proxy registry ID 25', {exact:true}).waitFor();
    assert.equal(await page.locator('form :is(input,select,button)').count(), 0);
    await open(true, true, original, 'true');
    await click('Add project');
    assert.equal(await registry.count(), 0);
    await open(true, true, {...original, projects:[{...cache, proxy_registry_id:0}]});
    await page.getByText(/Unsupported proxy registry ID/).waitFor();
    assert.equal(await page.getByRole('form').count(), 0);
    assert.equal(await count(), 2);
    assert.deepEqual(errors, []);
});

test('system admins review group grants and opt into project robots in Chromium',
    {skip:!process.env.CHROMIUM_PATH}, async t => {
    const {page, click, fits, errors, count} = await harness(t);
    const open = async (admin, writable, data) => {
        await page.evaluate(args => window.mount(...args), [admin, writable, true, 200, admin, undefined, data]);
        await click('Open north');
    };
    const saved = () => page.evaluate(() => window.changes.at(-1).body.organization);
    const robots = page.getByLabel('Allow project robots');
    const groupRole = page.getByLabel('Group role');
    const addGroup = page.getByRole('button', {name:'Add group'});
    const confirm = page.getByRole('dialog', {name:'Save north?'});
    await open(true, true, original);
    assert.equal(await robots.isChecked(), false);
    await robots.check();
    await addGroup.click();
    const name = page.getByLabel('Group name');
    const id = page.getByLabel('Group ID');
    const provider = page.getByLabel('Group provider');
    await name.fill('qa-read');
    await click('Find group');
    await page.getByText(/No exact match/).waitFor();
    assert.equal(await id.inputValue(), '');
    await name.fill('unavailable');
    await click('Find group');
    await page.getByText(/Lookup unavailable/).waitFor();
    await name.fill('pending');
    await click('Find group');
    await id.fill('15');
    await page.evaluate(() => window.finishLookup());
    assert.equal(await id.inputValue(), '15');
    assert.equal(await page.getByText(/No exact match/).count(), 0);
    await name.fill('qa-readers');
    await click('Find group');
    await page.getByText('Found OIDC group · ID 22', {exact:true}).waitFor();
    assert.equal(await id.inputValue(), '22');
    assert.equal(await provider.inputValue(), '3');
    await name.fill('qa');
    assert.equal(await id.inputValue(), '');
    assert.equal(await provider.inputValue(), '');
    await name.fill('qa-readers');
    await id.fill('22');
    await provider.selectOption('3');
    assert.equal(await groupRole.locator('option[value=admin]').count(), 0);
    assert.equal(await groupRole.inputValue(), 'none');
    await groupRole.selectOption('guest');
    assert.equal(await fits(), true);
    await click('Review changes');
    await confirm.getByText(/qa-readers \(Guest\)/).waitFor();
    await confirm.getByText(/administrators can create and manage robot accounts in images/).waitFor();
    await click('Back');
    assert.equal(await count(), 0);
    await click('Review changes');
    await click('Confirm');
    assert.deepEqual(await saved(), managed);

    await open(true, true, managed);
    await page.getByText('OIDC · ID 22', {exact:true}).waitFor();
    assert.equal(await robots.isChecked(), true);
    await groupRole.selectOption('developer');
    await click('Review changes');
    await confirm.getByText(/qa-readers \(Developer\)/).waitFor();
    await click('Back');
    await click('Remove group qa-readers');
    await robots.uncheck();
    await click('Review changes');
    await confirm.getByText(/Revoke managed grants for qa-readers/).waitFor();
    await confirm.getByText(/Remove existing project robots/).waitFor();
    await click('Confirm');
    assert.deepEqual(await saved(), {...original, groups:[], projects:[{...original.projects[0], allow_project_robots:false}]});

    await open(true, true, managed);
    await click('Remove project images');
    await click('Add project');
    await page.getByLabel('Project ID').fill('7');
    assert.equal(await robots.isChecked(), true);
    await page.getByLabel('Project ID').fill('8');
    assert.equal(await robots.isChecked(), false);
    await robots.check();
    await page.getByLabel('Project ID').fill('9');
    assert.equal(await robots.isChecked(), false);

    await open(false, true, managed);
    await page.getByText('Project robots allowed').waitFor();
    await page.getByText('OIDC · ID 22', {exact:true}).waitFor();
    await page.getByRole('group', {name:'group qa-readers'}).getByText('Guest').waitFor();
    assert.equal(await groupRole.count(), 0);
    assert.equal(await robots.count(), 0);
    assert.equal(await addGroup.count(), 0);
    assert.equal(await page.getByRole('button', {name:'Find group'}).count(), 0);
    assert.equal(await page.getByRole('button', {name:/Remove group/}).count(), 0);
    await page.getByLabel('Quota (GiB)').fill('91');
    await click('Review changes');
    await click('Confirm');
    assert.deepEqual(await saved(), {...managed, projects:[{...managed.projects[0], quota_gib:91}]});

    await open(true, false, managed);
    assert.equal(await page.locator('form :is(input,select,button)').count(), 0);
    assert.equal(await fits(), true);
    await page.getByText('Project robots allowed').waitFor();
    await open(true, true, {...managed, groups:[{...team, new_control:true}]});
    await page.getByText(/Unsupported group settings/).waitFor();
    assert.equal(await page.getByRole('form').count(), 0);
    await open(true, true, {...managed, projects:[{...original.projects[0], allow_project_robots:'false'}]});
    await page.getByText(/Unsupported project robot setting/).waitFor();
    assert.equal(await page.getByRole('form').count(), 0);
    assert.equal(await count(), 3);
    assert.deepEqual(errors, []);
});
