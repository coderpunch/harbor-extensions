// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import test from 'node:test';
import {checkExport, checkReport, findingLink, mountReports, reportURL} from '../assets/reports.js';

const digest = 'sha256:' + '4'.repeat(64);
const date = '2026-12-24T15:00:00Z';
const counters = {
    artifacts:5, scanned:2, stale:1, missing:1, pending:1, failed:1, passing:1,
    critical:0, high:1, medium:0, low:0, unknown:0, none:0, fixable:1,
};
const project = {...counters, id:5, name:'prod', auto_scan:true, prevent_vulnerable:false, private:true};
const finding = {
    organization:'', observed_at:date, report_uuid:'report1', scanner_uuid:'scanner1', mime_type:'native',
    scan_generated_at:'2026-12-22T14:59:00Z', project_id:5, project:'prod', repository:'prod/build/tools', digest, cve:'CVE-2026-12345',
    package:'example', version:'1.0', fixed_version:'1.1', severity:'high', scanned_at:'2026-12-22T15:00:00Z',
};
const report = {
    generated_at:date, organization:'', max_age_hours:24, organizations_enabled:true, offset:0, limit:25, total:1,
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

function sampleCSV(kind, row = finding) {
    const header = ['project_id', 'project', 'repository', 'digest',
        ...(kind === 'coverage' ? ['status', 'scanned_at', 'passing', 'critical', 'high', 'medium', 'low', 'unknown', 'none', 'fixable'] :
            ['cve', 'package', 'version', 'fixed_version', 'severity', 'scanned_at']),
        'scanner_uuid', 'report_uuid', 'mime_type', 'scan_generated_at', 'observed_at', 'organization'];
    const data = {...counters, status:'stale', passing:'false', ...row};
    const encode = cells => cells.map(cell => '"' + String(cell).replaceAll('"','""') + '"').join(',') + '\r\n';
    return encode(header) + encode(header.map(name => data[name]));
}

test('rejects aggregate drift, stale filters, duplicate projects and cross-project findings', () => {
    const summary = report.summary;
    const scope = {project:'5'};
    for (const invalid of [
        {summary:{...summary, artifacts:6, missing:2}}, {summary:{...summary, private:0}},
        {organization:'other'}, {projects:[project, project], summary:{...summary,projects:2}},
        {findings:[{...finding, project_id:9}]}, {findings:[{...finding, project:'other'}]},
        {findings:[{...finding, repository:'other/app'}]}, {findings:[{...finding, organization:'other'}]},
        {findings:[{...finding, report_uuid:''}]}, {findings:[{...finding, observed_at:'2025-01-03T12:30:00Z'}]},
        {findings:[{...finding, scanned_at:'2027-01-01T00:00:00Z'}]},
        {findings:[{...finding, severity:'critical'}]},
    ]) assert.throws(() => checkReport({...report,...invalid}, scope), /incomplete/);
});

test('CSV checks the selected project and organization before download', () => {
    const scope = {project:'5', organization:'team', severity:'high'};
    const row = {...finding, organization:'team', package:'pkg, "with"\r\nnewline'};
    for (const kind of ['coverage', 'findings']) {
        const csv = sampleCSV(kind, row);
        assert.doesNotThrow(() => checkExport(csv, report, scope, kind));
        for (const invalid of [csv.slice(0,-1), csv.slice(2), csv.replace('"team"', '"other"'),
            csv.replace('"5"', '"99"'), csv.replace('"prod/build/tools"', '"wrong/app"')]) {
            assert.throws(() => checkExport(invalid, report, scope, kind), /incomplete/);
        }
    }
    assert.throws(() => checkExport(sampleCSV('findings', {...row, severity:'low'}), report, scope, 'findings'), /incomplete/);
    for (const invalid of [{status:'missing'}, {passing:true}, {high:'-1'}, {high:0}, {report_uuid:''}]) {
        assert.throws(() => checkExport(sampleCSV('coverage', {...row,...invalid}), report, scope, 'coverage'), /incomplete/);
    }
});

test('complete CSV at the row limit validates every line before download', () => {
    const csv = sampleCSV('findings'), body = csv.slice(csv.indexOf('\r\n') + 2);
    const full = csv + body.repeat(9999);
    assert.doesNotThrow(() => checkExport(full, report, {}, 'findings'));
    assert.throws(() => checkExport(full + body, report, {}, 'findings'), /incomplete/);
    assert.throws(() => checkExport(full.slice(0, -body.length) + body.replace('"prod"', '"other"'), report, {}, 'findings'), /incomplete/);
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
    await page.evaluate(async ({data,files}) => {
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
                if (window.deny) throw Object.assign(Error('Forbidden'), {status:403});
                if (opts?.csv) return new Blob([files[query.get('kind') || 'findings']], {type:'text/csv'});
                if (path.startsWith('/api/cp/v1/reports/assessment?')) {
                    return {...data.findings[0], policy:'deny', evaluated_at:data.generated_at,
                        reason:'The scan has expired.', deny_at:'High', max_scan_age:'24h', fixable_only:false};
                }
                data.organization = query.get('organization') || '';
                data.findings[0].organization = data.organization;
                if (window.large && !query.has('project')) throw Object.assign(Error('Too large'), {status:422});
                if (window.large) return {...data, organizations_enabled:false};
                if (query.get('organization') === 'slow') await new Promise(resolve => { window.release = resolve; });
                if (query.get('organization') === 'fail') throw Error('Unavailable');
                if (query.get('severity') === 'critical') return {...data, total:0, findings:[]};
                return data;
            },
        });
    }, {data:report, files:{
        coverage:sampleCSV('coverage',{...finding, organization:'team'}),
        findings:sampleCSV('findings',{...finding, organization:'team'}),
    }});
    const click = name => page.getByRole('button', {name, exact:true}).click();
    const fits = () => page.locator('section').evaluate(node => node.scrollWidth <= node.clientWidth);
    await page.getByText(/Too large/).waitFor();
    await page.getByLabel('Project ID').fill('5');
    await click('Apply');
    assert.equal(await page.getByLabel('Organization').isVisible(), false);
    await page.evaluate(() => { window.large = false; });
    await click('Reset');
    await page.locator('.cp-report-controls summary').first().click();
    await page.locator('.cp-report-finding summary').click();
    assert.equal(await page.locator('summary a').count(), 0);
    assert.match(await page.locator('.cp-report-finding dl').textContent(), /stale/);
    assert.equal(await page.getByRole('link', {name:'Open artifact in Harbor'}).getAttribute('href'), findingLink(finding));
    assert.equal(await fits(), true);
    await click('Evaluate this manifest');
    await page.getByText('Denied by scan policy').waitFor();
    assert.equal(await fits(), true);
    await page.getByText('Check a manifest against the additional scan policy').click();
    await page.getByLabel('Image manifest').fill(finding.repository + '@' + digest);
    await click('Evaluate scan policy');
    await page.getByText('Denied by scan policy').nth(1).waitFor();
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
    await page.evaluate(() => { window.deny = true; });
    await click('Coverage CSV');
    await page.getByText(/Report access denied/).waitFor();
    assert.equal(await page.getByRole('button', {name:'JSON · this page'}).count(), 0);
    assert.equal(await page.locator('.cp-report-metrics').count(), 0);
    assert.equal(await page.locator('option').count(), 1);
    await page.evaluate(() => { window.deny = false; });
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
