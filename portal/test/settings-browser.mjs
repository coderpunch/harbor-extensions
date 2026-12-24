// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';

// Exercise the actual Angular sign-in page and header, with only Core stubbed.
// The parent browser harness serves an extracted Portal and the sample theme.
export async function testSettings(page, base) {
    const route = {key:'a'.repeat(64), project:'demo', format:'npm', enabled:true,
        refreshSeconds:300, defaultRefreshSeconds:300};
    const state = {
        writable:true, revision:'14', routes:[route], theme:{}, history:[],
        features:[{key:'branding', title:'Portal branding', enabled:true, configured:true, managed:true}],
    };
    const config = {allow_system_robots:true, secretless_system_prefix:'sso-', bindings:[]};
    const theme = {
        name:'Forge <CI>', loginTitle:'Welcome to <CI>', introduction:'Builds and releases',
        headerLight:'#012345', headerDark:'#061120', logoLight:'/images/forge-cover.svg',
        logoDark:'/images/forge.svg', faviconLight:'/images/forge-cover.svg', faviconDark:'/images/forge.svg',
        loginImage:'/images/forge.svg', loginBackground:'#050a15',
    };
    let signedOut = false;
    const urls = ['/api/cp/v1/features', '/api/cp/v1/identity', '/api/cp/v1/portal',
        '/api/v2.0/robots**', '/api/v2.0/users/current'].map(path => base + path);
    async function serve(request) {
        const req = request.request(), url = new URL(req.url());
        const send = json => request.fulfill({json});
        if (url.pathname.endsWith('/current')) {
            return signedOut ? request.fulfill({status:401,json:{}}) : request.fallback();
        }
        if (url.pathname.endsWith('/robots')) {
            assert.equal(url.searchParams.get('q'), 'Level=system');
            return send([
                {level:'project', name:'robot$demo+reader', id:2},
                {level:'system', name:'robot$retired', id:3, disable:true},
                {level:'system', name:'robot$sso-publisher', id:4, editable:true},
            ]);
        }
        if (url.pathname.endsWith('/identity')) return send({enabled:true, mounted:true, config});
        if (url.pathname.endsWith('/portal')) return send({branding:true, theme:state.theme, bookmarks:true, workloadIdentity:true});
        if (req.method() === 'GET') return send(state);
        assert.equal(req.method(), 'POST');
        const body = req.postDataJSON();
        assert.equal(body.revision, state.revision);
        assert.equal(state.writable, true);
        if (body.action === 'theme') state.theme = body.theme;
        else if (body.action === 'resetRoutes') state.routeOverrides = 0;
        else {
            assert.equal(body.key, route.key);
            if (body.action === 'refresh') route.refreshSeconds = body.refreshSeconds || route.defaultRefreshSeconds;
            else {
                assert.equal(body.action, 'route');
                route.enabled = body.enabled;
            }
        }
        state.revision = String(Number(state.revision) + 1);
        state.history.unshift({actor:'operator', at:'2026-01-04T16:32:00.123Z',
            revision:state.revision, action:body.action, target:'Portal'});
        return send(state);
    }

    const dialog = page.getByRole('dialog', {name:'Registry tools', exact:true});
    const button = name => dialog.getByRole('button', {name, exact:true});
    async function confirm() {
        await button('Confirm').click();
        await dialog.getByText('Request accepted.', {exact:false}).waitFor();
    }
    async function open() {
        await page.goto(base + '/harbor/projects');
        await page.locator('.cp-trigger').click();
    }
    const viewport = page.viewportSize();
    for (const url of urls) await page.route(url, serve);
    try {
        await open();
        await button('Workload identity').click();
        await dialog.getByLabel('Find system robots').check();
        assert.equal(await dialog.getByLabel('Project ID for robot lookup').isVisible(), false);
        await button('Find robots').click();
        await button('Add binding').click();
        const draft = JSON.parse(await dialog.locator('textarea').inputValue());
        assert.deepEqual(draft.bindings, [{level:'system', username:'wi-4', issuer:'', jwks_url:'', subject:'',
            audience:base, robot_id:4, robot_name:'robot$sso-publisher', federated_only:true}]);
        assert.equal(draft.secretless_system_prefix, 'sso-');

        await button('Features').click();
        await button('Package routes').click();
        await dialog.getByRole('switch', {name:'demo · npm'}).click();
        await confirm();
        assert.equal(route.enabled, false);
        await dialog.getByLabel('Cache freshness in seconds', {exact:false}).fill('60');
        await button('Save freshness').click();
        await confirm();
        assert.equal(route.refreshSeconds, 60);
        await button('Use deployment default').click();
        await confirm();
        assert.equal(route.refreshSeconds, 300);
        await button('History').click();
        await dialog.getByText('Revision 17', {exact:true}).waitFor();

        await button('Branding').click();
        await page.setViewportSize({width:375,height:812});
        assert.ok(await dialog.locator('section').evaluate(el => el.scrollWidth <= el.clientWidth));
        await dialog.getByLabel('Light logo').fill('/api/unsafe.png');
        await button('Save branding').click();
        await dialog.getByText('must be a local image path', {exact:false}).waitFor();
        assert.deepEqual(state.theme, {});
        for (const [label, key] of [
            ['Product name','name'], ['Sign-in title','loginTitle'], ['About introduction','introduction'],
            ['Light logo','logoLight'], ['Dark logo','logoDark'], ['Light browser icon','faviconLight'],
            ['Dark browser icon','faviconDark'], ['Sign-in background color','loginBackground'],
            ['Light header','headerLight'], ['Dark header','headerDark'], ['Sign-in background image','loginImage'],
        ]) await dialog.getByLabel(label, {exact:true}).fill(theme[key]);
        await button('Preview').click();
        assert.equal(await dialog.locator('.cp-preview-header').count(), 2);
        assert.equal(await dialog.getByAltText('Dark logo').getAttribute('src'), theme.logoDark);
        assert.ok(await dialog.locator('section').evaluate(el => el.scrollWidth <= el.clientWidth));
        assert.deepEqual(state.theme, {});
        await button('Save branding').click();
        await confirm();
        assert.deepEqual(state.theme, theme);
        await button('Close').click();
        await page.setViewportSize(viewport);

        signedOut = true;
        await page.goto(base + '/account/sign-in');
        await page.locator('sign-in .login-body > .title').filter({hasText:theme.loginTitle}).waitFor();
        assert.equal(await page.locator('clr-header .branding .title').textContent(), theme.name);
        assert.ok((await page.locator('#search_input').getAttribute('placeholder')).includes(theme.name));
        assert.equal(await page.title(), theme.name);
        const bg = await page.locator('sign-in .login-wrapper').evaluate(el => el.style.backgroundImage);
        assert.ok(bg.includes(theme.loginImage));
        for (const [mode, logo, color] of [['light',theme.logoLight,'rgb(1, 35, 69)'],['dark',theme.logoDark,'rgb(6, 17, 32)']]) {
            await page.evaluate(mode => document.body.setAttribute('cds-theme', mode), mode);
            await page.waitForFunction(({logo, color}) => {
                const header = document.querySelector('clr-header');
                return header?.querySelector('.branding img')?.getAttribute('src') === logo &&
                    document.querySelector('link[rel=icon]')?.getAttribute('href') === logo &&
                    getComputedStyle(header).backgroundColor === color;
            }, {logo, color});
        }
        await page.locator('#aboutMenu').click();
        await page.getByText(theme.introduction, {exact:true}).waitFor();
        assert.ok(await page.locator('.about-version').isVisible());
        signedOut = false;
        state.writable = false;
        state.history = null;
        delete config.allow_system_robots;
        delete config.secretless_system_prefix;
        await open();
        await button('Workload identity').click();
        assert.equal(await dialog.getByLabel('Find system robots').count(), 0);
        await button('Features').click();
        await button('Branding').waitFor();
        assert.equal(await button('History').count(), 0);
        await button('Branding').click();
        assert.ok(await dialog.getByLabel('Product name').evaluate(node => node.readOnly));
        assert.equal(await button('Save branding').count(), 0);
        await button('Package routes').click();
        assert.equal(await button('Save freshness').count(), 0);
        await button('Close').click();

        // A retired route can still have an override. Ensure the reset works
        // with no deployed routes.
        state.routes = [];
        state.history = [];
        state.routeOverrides = 1;
        state.writable = true;
        await open();
        await button('Features').click();
        await button('Package routes').click();
        await button('Reset route overrides').click();
        await dialog.getByText('Paused routes may resume.', {exact:false}).waitFor();
        await confirm();
        assert.equal(state.routeOverrides, 0);
        await button('Branding').click();
        await button('Restore defaults').click();
        await confirm();
        assert.deepEqual(state.theme, {});
        await button('Close').click();

        state.theme = {name:'Bad theme', logoLight:'//external.invalid/logo.svg'};
        await open();
        assert.equal(await page.title(), 'Forge Registry');
        await button('Close').click();
    } finally {
        await page.setViewportSize(viewport);
        for (const url of urls) await page.unroute(url, serve);
    }
}
