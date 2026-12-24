// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';

// Run against the extracted Angular Portal with the SAML endpoints simulated.
// Real SAML responses and provider credentials never enter this browser test.
export async function testSaml(page, host) {
    const flags = host + '/cp/features.json';
    const status = host + '/c/saml/status';
    const start = host + '/c/login/saml';
    const login = host + '/account/sign-in?redirect_url=https%3A%2F%2Fother.invalid';
    const link = page.getByRole('link', {name:'Sign in with SAML', exact:true});
    let local, core, probes = 0;
    const navigations = [];
    const routes = [flags, status, start + '**', host + '/c/login'];
    const handle = route => {
        const req = route.request();
        if (req.url() === flags) return route.fulfill({json:{saml:local}});
        if (req.url() === status) {
            probes++;
            if (core === null) return route.fulfill({status:404, json:{}});
            return route.fulfill({json:{enabled:core, url:'https://other.invalid'}});
        }
        navigations.push([req.url(), req.method(), req.isNavigationRequest(), req.headers().referer, req.postData()]);
        return route.fulfill({contentType:'text/plain', body:'SAML request received'});
    };
    for (const path of routes) await page.route(path, handle);
    try {
        for (const [flag, available] of [[false,true], ['true',true], [true,false], [true,'true'], [true,null]]) {
            local = flag;
            core = available;
            probes = 0;
            await page.goto(login, {waitUntil:'networkidle'});
            await page.locator('#login_username').waitFor();
            assert.equal(probes, flag === true ? 1 : 0);
            assert.equal(await link.count(), 0);
        }
        local = core = true;
        probes = 0;
        await page.goto(login);
        await link.waitFor();
        assert.equal(await link.getAttribute('href'), start);
        // Existing local sign-in controls remain usable. Typing, resizing and
        // Angular re-rendering must not trigger a second probe or duplicate link.
        await page.locator('#login_username').fill('local-user');
        await page.locator('#login_password').fill('fixture-only');
        await page.locator('#log_in:enabled').waitFor();
        for (const width of [320,375,1280]) {
            await page.setViewportSize({width, height:820});
            await link.scrollIntoViewIfNeeded();
            const box = await link.boundingBox();
            assert.ok(box && box.height >= 40 && box.x >= 0 && box.x + box.width <= width);
            const about = await page.locator('sign-in #aboutMenu').boundingBox();
            assert.ok(about && about.x + about.width <= width);
        }
        assert.equal(await link.count(), 1);
        assert.equal(probes, 1);
        assert.deepEqual(navigations, []);
        await link.focus();
        await page.keyboard.press('Enter');
        await page.getByText('SAML request received').waitFor();
        assert.deepEqual(navigations, [[start, 'GET', true, undefined, null]]);
    } finally {
        for (const path of routes) await page.unroute(path, handle);
    }
}
