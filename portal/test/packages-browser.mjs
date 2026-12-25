// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';

export async function testPackages(page, base) {
    const urls = [base + '/api/cp/v1/packages**', base + '/api/v2.0/users/current'];
    const project = 'demo', version = '1.2.3';
    const routes = [
        {format:'cargo', mode:'hosted', details:true, publish:true},
        {format:'npm', mode:'cache', details:true, publish:false},
        {format:'pypi', mode:'hosted', details:true, publish:false},
        {format:'nix', mode:'cache', details:true, publish:false},
        {format:'go', mode:'external', details:false, publish:false},
    ];
    const hash = '0123456789abcdfghijklmnpqrsvwxyz';
    const nix = {
        store_path:'/nix/store/' + hash + '-fixture-1.0',
        nar_size:'120', nar_hash:'sha256:' + 'a'.repeat(64),
    };
    const details = {
        project, name:'fixture', format:'cargo',
        versions:[{version:'1.2.2', yanked:true}, {version, yanked:false}],
        version, readme:'# Fixture\n<img src="/bad" onerror="throw Error()">\nVersion 1.2.3',
    };
    const requests = [];
    let release;
    const hold = new Promise(resolve => { release = resolve; });
    async function serve(route) {
        const req = route.request(), url = new URL(req.url());
        if (url.pathname.endsWith('/current')) {
            return route.fulfill({json:{user_id:7, username:'operator', realname:'Operator', sysadmin_flag:false}});
        }
        const params = Object.fromEntries(url.searchParams);
        requests.push({method:req.method(), params});
        if (params.project !== project) return route.fulfill({status:403, json:{error:'Forbidden'}});
        if (!params.format) return route.fulfill({json:{project, project_id:1, routes}});
        if (params.name === 'delayed') {
            await hold;
            return route.fulfill({json:{...details,name:'delayed'}});
        }
        if (params.format === 'cargo') {
            return route.fulfill({json:params.version ? {...details, version:params.version, readme:'Old release'} : details});
        }
        if (params.format === 'nix') {
            return route.fulfill({json:{project, format:'nix', name:params.name, versions:[], nix}});
        }
        if (params.format === 'pypi') {
            return route.fulfill({json:{project, format:'pypi', name:'demo-pkg', versions:[
                {version:'5.0', pypi:{source:true, wheel:false, generic_py3:false}},
                {version:'4.0', pypi:{source:false, wheel:true, generic_py3:true}},
                {version:'3.0', pypi:{source:false, wheel:true, generic_py3:false}},
                {version:'2.0', pypi:{source:true, wheel:true, generic_py3:true}},
                {version:'1.0', yanked:true, pypi:{source:false, wheel:false, generic_py3:false}},
                {version:'0.1'},
            ]}});
        }
        if (params.name === '@group/fixture') {
            return route.fulfill({json:{project,format:'npm',name:params.name,versions:[{version}]}});
        }
        return route.fulfill({status:404,json:{error:'Not Found'}});
    }
    const viewport = page.viewportSize();
    const dlg = page.getByRole('dialog', {name:'Registry tools', exact:true});
    const button = name => dlg.getByRole('button', {name, exact:true});
    const panel = dlg.locator('.cp-packages');
    const field = name => panel.getByLabel(name, {exact:true});
    const noOverflow = async () => {
        assert.ok(await dlg.locator('section').evaluate(node => node.scrollWidth <= node.clientWidth));
    };
    for (const url of urls) await page.route(url, serve);
    try {
        await page.goto(base + '/harbor/projects');
        await page.locator('clr-header').waitFor();
        await page.evaluate(() => history.pushState({}, '', '/harbor/projects/1/repositories'));
        await page.locator('.cp-trigger').click();
        await button('Packages').click();
        await button('Cargo').waitFor();
        assert.equal(await field('Project name').inputValue(), 'demo');
        assert.equal(await button('Features').count(), 0);
        await panel.getByText('sparse+' + base + '/api/cp/v1/pkg/cargo/demo/', {exact:false}).waitFor();
        await page.evaluate(() => {
            Object.defineProperty(navigator, 'clipboard', {
                configurable:true, value:{writeText:value => { window.copiedURL = value; }},
            });
        });
        await button('Copy Repository URL').click();
        assert.equal(await page.evaluate(() => window.copiedURL), base + '/api/cp/v1/pkg/cargo/demo/');
        await panel.getByText('Publish', {exact:true}).click();
        await panel.getByText('cargo publish --registry harbor', {exact:true}).waitFor();
        await field('Crate name').fill('fixture');
        await button('Look up').click();
        await panel.getByText('cargo add fixture@=1.2.3 --registry harbor', {exact:true}).waitFor();
        assert.equal(await panel.locator('.cp-pkg-readme').textContent(), details.readme);
        assert.equal(await panel.locator('img').count(), 0);
        assert.equal(await field('Version').inputValue(), version);
        await panel.getByText('More Cargo commands').click();
        await panel.getByText('cargo owner --list fixture --registry harbor', {exact:true}).waitFor();
        await panel.getByText('More Cargo commands').click();
        await noOverflow();
        await page.setViewportSize({width:375, height:812});
        await noOverflow();
        await field('Version').selectOption('1.2.2');
        await panel.getByText('Old release', {exact:true}).waitFor();
        await panel.getByText('Yanked. Choose another version', {exact:false}).waitFor();
        assert.equal(await button('Copy Add dependency').count(), 0);
        assert.equal(requests.at(-1).params.version, '1.2.2');
        await noOverflow();

        // Late responses from the previous format must not change the current view.
        const started = page.waitForRequest(req => req.url().endsWith('name=delayed'));
        const finished = page.waitForResponse(res => res.url().endsWith('name=delayed'));
        await field('Crate name').fill('delayed');
        await button('Look up').click();
        await started;
        await button('npm').click();
        release();
        await finished;
        assert.equal(await panel.locator('details').count(), 0);
        await field('Package name').fill('@group/fixture');
        await button('Look up').click();
        await panel.getByText('npm install @group/fixture@1.2.3', {exact:true}).waitFor();
        assert.equal(requests.at(-1).params.name, '@group/fixture');
        await noOverflow();
        await field('Package name').fill('missing');
        await button('Look up').click();
        await panel.getByText('No matching local', {exact:false}).waitFor();
        assert.equal(await panel.getByText('npm install', {exact:false}).count(), 0);
        await button('Nix').click();
        await field('Store hash').fill(hash + '.narinfo');
        await button('Look up').click();
        await panel.getByText('Enter the 32-character store hash', {exact:false}).waitFor();
        assert.equal(requests.at(-1).params.format, 'npm');
        await field('Store hash').fill(hash);
        await button('Look up').click();
        await panel.getByText('120 bytes', {exact:true}).waitFor();
        await panel.getByText(nix.nar_hash, {exact:true}).waitFor();
        assert.equal(await field('Version').count(), 0);
        await button('Copy Store path').click();
        assert.equal(await page.evaluate(() => window.copiedURL), nix.store_path);
        await noOverflow();
        await field('Store hash').fill('0'.repeat(32));
        await button('Look up').click();
        await panel.getByText('Invalid Nix metadata.', {exact:true}).waitFor();
        assert.equal(await panel.getByText(nix.nar_hash, {exact:true}).count(), 0);
        await button('PyPI').click();
        await field('Package name').fill('Demo_Pkg');
        await button('Look up').click();
        await panel.getByText('Source distribution only.', {exact:false}).waitFor();
        assert.equal(await button('Copy Download wheel').count(), 0);
        await field('Version').selectOption('4.0');
        await panel.getByText('Wheel only.', {exact:false}).waitFor();
        await button('Copy Download wheel').click();
        assert.equal(await page.evaluate(() => window.copiedURL), 'python3 -m pip download --only-binary=:all: --no-deps demo-pkg==4.0');
        await field('Version').selectOption('3.0');
        await panel.getByText('Check the required Python version', {exact:false}).waitFor();
        assert.equal(await button('Copy Download wheel').count(), 0);
        await field('Version').selectOption('2.0');
        await panel.getByText('Wheel and source distribution.', {exact:false}).waitFor();
        await panel.getByText('demo-pkg==2.0', {exact:false}).waitFor();
        await noOverflow();
        await field('Version').selectOption('1.0');
        await panel.getByText('Yanked. Choose another version', {exact:false}).waitFor();
        assert.equal(await button('Copy Download wheel').count(), 0);
        await field('Version').selectOption('0.1');
        await panel.getByText('File types unavailable.', {exact:false}).waitFor();
        assert.equal(await button('Copy Download wheel').count(), 0);
        await button('Go').click();
        await panel.getByText('Client access', {exact:true}).waitFor();
        assert.equal(await button('Look up').count(), 0);
        await field('Project name').fill('other');
        await button('Find repositories').click();
        await panel.getByText('Your account cannot read this project.', {exact:true}).waitFor();
        assert.equal(await panel.locator('pre').count(), 0);
        assert.ok(requests.every(entry => entry.method === 'GET'));
        await button('Close').click();
    } finally {
        release();
        await page.evaluate(() => { delete navigator.clipboard; delete window.copiedURL; });
        for (const url of urls) await page.unroute(url, serve);
        await page.setViewportSize(viewport);
    }
}
