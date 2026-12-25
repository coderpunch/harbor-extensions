// SPDX-License-Identifier: Apache-2.0
// Exercise the shipped API explorer, including its own specification loader.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {join} from 'node:path';

const {chromium} = createRequire(import.meta.url)('playwright-core');
const root = process.argv[2];
const spec = JSON.parse(readFileSync(join(root, 'swagger.json'), 'utf8'));
assert.equal(spec.basePath, '/api/v2.0');
assert.equal(spec.paths['/ping']?.get?.operationId, 'getPing');
assert.equal(spec.paths['/projects']?.get?.operationId, 'listProjects');
const expected = Object.entries(spec.paths).flatMap(([path, item]) =>
    Object.keys(item).filter(method => /^(get|put|post|delete|options|head|patch)$/.test(method))
        .map(method => method.toUpperCase() + ' ' + path));

const origin = 'https://registry.test';
const files = new Map([
    ['/devcenter-api-2.0', 'swagger-ui-index.html'],
    ['/swagger-ui.bundle.js', 'swagger-ui.bundle.js'],
    ['/swagger.json', 'swagger.json'],
    // Full Chrome also loads the icon declared in the packaged HTML.
    ['/favicon.ico?v=2', 'favicon.ico'],
]);
const errors = [];
let pings = 0;
const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH, headless:true});
try {
    const context = await browser.newContext({offline:true, serviceWorkers:'block'});
    await context.route('**/*', route => {
        const request = route.request();
        const url = new URL(request.url());
        if (request.method() === 'GET' && url.origin === origin) {
            const target = url.pathname + url.search;
            if (files.has(target)) return route.fulfill({path:join(root, files.get(target))});
            if (target === '/api/v2.0/ping') {
                pings++;
                return route.fulfill({contentType:'text/plain', body:'fixture-pong'});
            }
        }
        errors.push('Unexpected API explorer request ' + request.method() + ' ' +
            (url.origin === origin ? url.pathname : 'off site') + ' (' + request.resourceType() + ')');
        return route.abort();
    });
    const page = await context.newPage();
    page.on('pageerror', error => errors.push(error.message));
    page.setDefaultTimeout(15000);
    await page.goto(origin + '/devcenter-api-2.0');
    const operations = page.locator('#swagger-ui-container .opblock');
    await operations.nth(expected.length - 1).waitFor({state:'attached'});
    const rendered = await operations.evaluateAll(rows => rows.map(row =>
        row.querySelector('.opblock-summary-method').textContent + ' ' +
        row.querySelector('.opblock-summary-control [data-path]').getAttribute('data-path')));
    assert.deepEqual(rendered.sort(), expected.sort());
    const ping = page.locator('#operations-ping-getPing');
    await ping.locator('.opblock-summary-control').click();
    await ping.getByRole('button', {name:'Try it out', exact:true}).click();
    await ping.getByRole('button', {name:'Execute', exact:true}).click();
    await ping.locator('.live-responses-table').getByText('fixture-pong', {exact:true}).waitFor();
    assert.equal(pings, 1);
    assert.deepEqual(errors, []);
    console.log('Swagger rendered ' + rendered.length + ' API operations and completed the simulated ping');
} finally {
    await browser.close();
}
