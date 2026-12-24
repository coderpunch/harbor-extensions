// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import test from 'node:test';
import {checkReport, findingLink, mountReports, reportURL} from '../assets/reports.js';

const digest = 'sha256:' + '4'.repeat(64);
const date = '2026-12-24T15:00:00Z';
const counters = {
    artifacts:5, scanned:2, stale:1, missing:1, pending:1, failed:1, passing:1,
    critical:0, high:1, medium:0, low:0, unknown:0, none:0, fixable:1,
};
const project = {...counters, id:5, name:'prod', auto_scan:true, prevent_vulnerable:false, private:true};
const finding = {
    project_id:5, project:'prod', repository:'prod/build/tools', digest, cve:'CVE-2026-12345',
    package:'example', version:'1.0', fixed_version:'1.1', severity:'high', scanned_at:'2026-12-22T15:00:00Z',
};
const report = {
    generated_at:date, max_age_hours:24, organizations_enabled:true, offset:0, limit:25, total:1,
    summary:{...counters, projects:1, auto_scan:1, prevent_vulnerable:0, private:1},
    projects:[project], findings:[finding],
};

test('reports require explicit administrator status before any network or DOM access', () => {
    for (const isAdmin of [false, undefined, 'true', 1]) {
        mountReports(null, {isAdmin, request:assert.fail});
    }
});

test('export scope distinguishes matching findings from coverage of all selected images', () => {
    const scope = {organization:'qa-2', project:'5', severity:'high', offset:100};
    const path = '/api/cp/v1/reports';
    assert.equal(reportURL({}), path + '?offset=0&limit=25');
    assert.equal(reportURL(scope), path + '?organization=qa-2&project=5&severity=high&offset=100&limit=25');
    assert.equal(reportURL(scope, 'findings'), path + '/export?organization=qa-2&project=5&severity=high');
    assert.equal(reportURL(scope, 'coverage'), path + '/export?organization=qa-2&project=5&kind=coverage');
    assert.equal(reportURL({}, 'findings'), path + '/export');
    assert.equal(reportURL({}, 'coverage'), path + '/export?kind=coverage');
});

test('invalid scopes cannot introduce query terms or exceed server bounds', () => {
    for (const scope of [
        {project:'1&limit=200'}, {project:'0'}, {project:'2147483648'}, {organization:'two words'},
        {organization:'x'.repeat(64)}, {severity:'none&project=1'}, {severity:'constructor'},
        {offset:-1}, {offset:100001}, {offset:0.5},
    ]) assert.throws(() => reportURL(scope));
    assert.throws(() => reportURL({}, '/admin'));
});

test('artifact links are confined to a matching project, validated repository and digest', () => {
    assert.equal(findingLink(finding), '/harbor/projects/5/repositories/build%2Ftools/artifacts-tab/artifacts/' + digest);
    for (const value of [
        {project_id:'5/../6'}, {project_id:0}, {project:'other'}, {repository:'prod/../tools'},
        {repository:'prod/a?b'}, {repository:'prod/%2fadmin'}, {repository:'//invalid.example'},
        {digest:'latest'}, {digest:digest + '?redirect=1'},
    ]) assert.equal(findingLink({...finding, ...value}), null);
});

test('reports retain stale coverage and legitimate zero counters', () => {
    assert.equal(checkReport(report), report);
    const empty = {...report, summary:Object.fromEntries(Object.keys(report.summary).map(k => [k, 0])),
        projects:[], findings:[], total:0};
    assert.equal(checkReport(empty), empty);
});

test('severity and paging apply to individual findings and leave image coverage intact', () => {
    const page = {...report, summary:{...report.summary, low:3}, projects:[{...project, low:3}]};
    assert.equal(checkReport(page, {severity:'high', project:'5'}).summary.low, 3);
    assert.throws(() => checkReport(page, {severity:'low'}), /incomplete/);
    assert.throws(() => checkReport(page, {severity:'high', project:'3'}), /incomplete/);
    const later = {...page, total:4, offset:3, findings:[{...finding, severity:'low'}]};
    assert.equal(checkReport(later, {offset:3}).findings.length, 1);
    assert.throws(() => checkReport(later, {offset:0}), /incomplete/);
});

test('incomplete or implausible reports fail closed instead of suggesting a clean registry', () => {
    for (const invalid of [
        {generated_at:'bad date'}, {limit:0}, {total:-1}, {projects:null}, {projects:[]}, {findings:null},
        {findings:[]}, {projects:[{...project, auto_scan:'false'}]}, {findings:[{...finding, severity:'unexpected'}]},
        ...[{critical:undefined}, {scanned:6}, {stale:3}, {passing:2}, {high:'0'}, {low:-1}, {fixable:2}, {private:3}]
            .map(values => ({summary:{...report.summary, ...values}})),
    ]) assert.throws(() => checkReport({...report, ...invalid}), /incomplete/);
});

// Exercise the same controls in both themes without contacting a registry.
test('administrator report filters, drill-down and downloads in Chromium', {skip:!process.env.CHROMIUM_PATH}, async t => {
    const {chromium} = createRequire(import.meta.url)('playwright-core');
    const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH, headless:true});
    t.after(() => browser.close());
    const page = await browser.newPage({viewport:{width:360, height:720}});
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.route('**/*', route => {
        const path = new URL(route.request().url()).pathname;
        if (path === '/') return route.fulfill({contentType:'text/html', body:
            '<link rel="stylesheet" href="/panel.css">' +
            '<dialog class="cp-dialog" data-view="Reports" data-theme="dark"><section></section></dialog>'});
        if (!['/panel.css', '/reports.css', '/reports.js', '/model.js', '/ui.js'].includes(path)) return route.abort();
        return route.fulfill({contentType:path.endsWith('.css') ? 'text/css' : 'text/javascript',
            body:readFileSync(new URL('../assets' + path, import.meta.url))});
    });
    await page.goto('https://registry.test/');
    await page.evaluate(async data => {
        const {mountReports} = await import('/reports.js');
        document.querySelector('dialog').showModal();
        data.findings[0].package = '<a href="https://other.invalid">untrusted</a>';
        window.paths = [];
        window.large = true;
        window.dispose = mountReports(document.querySelector('section'), {
            isAdmin:true,
            async request(path, opts) {
                window.paths.push(path);
                const query = new URL(path, location.origin).searchParams;
                if (opts?.csv) return new Blob(['"project"\r\n"prod"'], {type:'text/csv'});
                if (window.large && !query.has('project')) throw Object.assign(Error('Too large'), {status:422});
                if (window.large) return {...data, organizations_enabled:false};
                if (query.get('organization') === 'slow') await new Promise(resolve => { window.release = resolve; });
                if (query.get('organization') === 'fail') throw Error('Unavailable');
                if (query.get('severity') === 'critical') return {...data, total:0, findings:[]};
                return data;
            },
        });
    }, report);
    const click = name => page.getByRole('button', {name, exact:true}).click();
    const fits = () => page.locator('section').evaluate(node => node.scrollWidth <= node.clientWidth);
    await page.getByText(/Too large/).waitFor();
    await page.getByLabel('Project ID').fill('5');
    await click('Apply');
    assert.equal(await page.getByLabel('Organization').isVisible(), false);
    await page.evaluate(() => { window.large = false; });
    await click('Reset');
    await page.locator('.cp-report-controls summary').click();
    await page.locator('.cp-report-finding summary').click();
    assert.equal(await page.locator('summary a').count(), 0);
    assert.match(await page.locator('.cp-report-finding dl').textContent(), /stale/);
    assert.equal(await page.getByRole('link', {name:'Open artifact in Harbor'}).getAttribute('href'), findingLink(finding));
    assert.equal(await fits(), true);
    await page.setViewportSize({width:1024, height:860});
    await page.locator('dialog').evaluate(node => { node.dataset.theme = 'light'; });
    await page.getByLabel('Organization').fill('team');
    await page.getByRole('combobox').selectOption('5');
    await click('Apply');
    await click('High 1');
    assert.equal(await fits(), true);
    for (const name of ['JSON · this page', 'CSV · all matches', 'Coverage CSV']) {
        const [file] = await Promise.all([page.waitForEvent('download'), click(name)]);
        if (name.startsWith('JSON')) {
            const saved = JSON.parse(readFileSync(await file.path(), 'utf8'));
            assert.equal(saved.filters.severity, 'high');
            assert.equal(saved.findings[0].digest, digest);
        } else {
            const kind = name.startsWith('Coverage') ? 'coverage' : 'findings';
            assert.equal(await page.evaluate(() => window.paths.at(-1)),
                reportURL({project:'5', organization:'team', severity:'high'}, kind));
        }
    }
    await click('Critical 0');
    await page.getByText('No findings match this selection.').waitFor();
    assert.ok(await page.getByRole('button', {name:'CSV · all matches'}).isDisabled());
    // A slow request cannot replace the result of a later request.
    for (const name of ['slow', 'fail']) {
        await page.getByLabel('Organization').fill(name);
        await click('Apply');
    }
    await page.evaluate(() => window.release());
    await page.getByText(/Report unavailable/).waitFor();
    assert.equal(await page.locator('.cp-report-finding').count(), 0);
    await page.evaluate(() => window.dispose());
    assert.equal(await page.locator('.cp-reports').count(), 0);
    assert.deepEqual(errors, []);
});
