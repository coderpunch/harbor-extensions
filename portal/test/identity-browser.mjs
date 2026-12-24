// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';

// Simulated same-origin API, loaded against the extracted Portal. The
// independent registry trial checks permissions against Core itself.
export async function testIdentity(page, base) {
    const path = '/api/cp/v1/project-identity';
    const routes = [path + '**', '/api/v2.0/users/current', '/api/cp/v1/identity',
        '/api/cp/v1/features'].map(endpoint => base + endpoint);
    const dialog = page.getByRole('dialog', {name:'Registry tools', exact:true});
    const button = name => dialog.getByRole('button', {name, exact:true});
    const input = name => dialog.getByLabel(name, {exact:true});
    const status = text => dialog.getByRole('status').filter({hasText:text}).waitFor();
    const viewport = page.viewportSize();
    const row = {
        username:'wi-7', robot_id:7, robot_name:'robot$demo+build', api_access:true, subject:'build',
        issuer:'https://issuer.example.org', audience:'workload', claim_paths:true,
        issuer_claims:{'/team/name':'<engineering>'}, claims:{groups:'build'}, disabled:false,
    };
    const config = {bindings:[{...row, jwks_url:row.issuer + '/keys', federated_only:true}]};
    const state = {project_id:1, revision:'1', writable:true, bindings:[row]};
    let admin = false, forbidden = false;
    const posts = [], adminPosts = [], projects = [];
    async function serve(route) {
        const req = route.request();
        const url = new URL(req.url());
        const send = (json, status = 200) => route.fulfill({status, json});
        if (url.pathname.endsWith('/current')) {
            return send({username:'operator', user_id:7, realname:'Operator', sysadmin_flag:admin});
        }
        if (url.pathname === path) {
            projects.push(url.search);
            assert.equal(url.search, '?project_id=1');
            if (forbidden) return send({error:'Project access denied.'}, 403);
            if (req.method() === 'GET') return send(state);
            assert.equal(req.method(), 'POST');
            assert.equal(req.headers().origin, base);
            const change = req.postDataJSON();
            posts.push(change);
            if (change.revision !== state.revision) return send({error:'Conflict'}, 409);
            assert.equal(state.writable, true);
            Object.assign(row, {subject:change.subject, disabled:change.disabled, claims:change.claims});
            state.revision = String(Number(state.revision) + 1);
            return send({revision:state.revision});
        }
        assert.equal(admin, true);
        if (url.pathname.endsWith('/features')) return send({writable:false});
        if (req.method() === 'GET') return send({enabled:true, mounted:true, config});
        adminPosts.push(req.postDataJSON());
        return send({valid:true});
    }

    for (const url of routes) await page.route(url, serve);
    try {
        const open = async () => {
            await page.goto(base + '/harbor/projects');
            await page.locator('.cp-trigger').click();
        };
        await open();
        await button('Project robots').click();
        assert.equal(await button('Workload identity').count(), 0);
        const field = input('Project ID');
        await field.fill('1&project_id=2');
        await button('Load project robots').click();
        await status('positive numeric project ID');
        assert.deepEqual(projects, []);
        await field.fill('1');
        await button('Load project robots').click();
        await button('Edit binding').click();
        await dialog.getByText('<engineering>', {exact:true}).waitFor();
        assert.equal(await dialog.locator('engineering').count(), 0);
        assert.equal(await dialog.getByRole('combobox', {name:'Key source', exact:true}).count(), 0);
        assert.equal(await input('Issuer URL').count(), 0);
        assert.equal(await dialog.locator('textarea').count(), 0);
        await page.setViewportSize({width:375, height:812});
        await input('Exact subject').fill('ci/build');
        await button('Remove rule').click();
        await button('Add robot claim').click();
        await input('Robot claim name').fill('/env/name');
        await input('Required value').fill('main');
        assert.ok(await dialog.locator('section').evaluate(el => el.scrollWidth <= el.clientWidth));
        await button('Review changes').click();
        await dialog.getByText(/The subject changes from “build” to “ci\/build”/).waitFor();
        await dialog.getByText(/Check for broader access after removing or changing “groups”/).waitFor();
        await button('Back').click();
        assert.equal(posts.length, 0);
        await button('Review changes').click();
        await button('Confirm').click();
        await status('Binding saved');
        assert.deepEqual(posts, [{revision:'1', username:'wi-7', subject:'ci/build', claims:{'/env/name':'main'}, disabled:false}]);
        await button('Edit binding').click();
        await input('Pause this binding').check();
        state.revision = '3';
        await button('Review changes').click();
        await button('Confirm').click();
        await status('The policy changed');
        assert.equal(row.disabled, false);
        await button('Edit binding').click();
        assert.equal(await input('Pause this binding').isChecked(), false);
        await input('Pause this binding').check();
        await button('Review changes').click();
        await button('Confirm').click();
        await status('Binding saved');
        assert.equal(row.disabled, true);
        state.writable = false;
        await button('Load project robots').click();
        await button('View binding').click();
        assert.equal(await button('Review changes').count(), 0);
        assert.equal(await input('Exact subject').count(), 0);
        forbidden = true;
        await button('Load project robots').click();
        await status('Project access denied');
        assert.equal(await dialog.getByText(/wi-7/).count(), 0);
        await button('Close').click();

        admin = true;
        await open();
        await button('Workload identity').click();
        await button('Issuer and claims').click();
        await button('Edit trust').click();
        const source = dialog.getByRole('combobox', {name:'Key source', exact:true});
        await source.selectOption('discovery_url');
        assert.equal(await input('Discovery URL').inputValue(), row.issuer + '/.well-known/openid-configuration');
        await source.selectOption('jwks_keys');
        const keys = {keys:[{kid:'one', kty:'RSA', e:'AQAB', n:'fixture'}]};
        await input('Public JWKS').fill(JSON.stringify({keys:[{kty:'oct', k:'private'}]}));
        await button('Apply to draft').click();
        await status('Use only a public JWKS');
        await input('Public JWKS').fill(JSON.stringify(keys));
        await input('Delegated project ID').fill('1');
        await input('Issuer claim name').fill('/team/labels');
        assert.ok(await dialog.locator('section').evaluate(el => el.scrollWidth <= el.clientWidth));
        await button('Apply to draft').click();
        await status('Draft updated');
        const editor = dialog.locator('textarea');
        const draft = JSON.parse(await editor.inputValue());
        assert.deepEqual(draft.bindings[0].jwks_keys, keys);
        assert.equal(draft.bindings[0].jwks_url, undefined);
        assert.equal(draft.bindings[0].delegate_project_id, 1);
        assert.deepEqual(draft.bindings[0].issuer_claims, {'/team/labels':'<engineering>'});
        assert.deepEqual(adminPosts, []);
        await editor.fill(JSON.stringify({bindings:[{jwks_keys:{keys:[{kty:'EC', d:'private'}]}}]}));
        await button('Validate').click();
        await status('Use only a public JWKS');
        assert.deepEqual(adminPosts, []);
        await editor.fill(JSON.stringify(draft));
        await button('Validate').click();
        await status('Core accepted');
        assert.deepEqual(adminPosts, [{config:draft}]);
        await button('Close').click();
    } finally {
        for (const url of routes) await page.unroute(url, serve);
        await page.setViewportSize(viewport);
    }
}
