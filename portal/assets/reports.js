// SPDX-License-Identifier: Apache-2.0
import {action, el, input} from './ui.js';
import {artifactLink, repository} from './model.js';

const endpoint = '/api/cp/v1/reports';
const levels = ['critical', 'high', 'medium', 'low', 'unknown', 'none'];
const policies = [['auto_scan', 'Scan on push'], ['prevent_vulnerable', 'Block vulnerable pulls'], ['private', 'Private projects']];
const number = n => n.toLocaleString();
const count = n => Number.isSafeInteger(n) && n >= 0;
const time = value => new Date(value).toLocaleString(undefined, {dateStyle:'medium', timeStyle:'short'});
const label = level => level ? level[0].toUpperCase() + level.slice(1) : 'All';
const totalFor = (row, key) => key ? row[key] : levels.reduce((sum, level) => sum + row[level], 0);

export function reportURL({organization, project, severity, offset = 0}, kind = 'page') {
    if (!['page', 'findings', 'coverage'].includes(kind)) throw Error('Invalid report type.');
    const params = new URLSearchParams();
    if (organization) {
        if (!/^[a-z][a-z0-9-]{0,62}$/.test(organization)) throw Error('Enter a lowercase organization name.');
        params.set('organization', organization);
    }
    if (project) {
        if (!/^[1-9]\d*$/.test(project) || Number(project) > 2147483647) throw Error('Select a valid project.');
        params.set('project', project);
    }
    if (kind === 'coverage') params.set('kind', kind);
    else if (severity) {
        if (!levels.includes(severity)) throw Error('Invalid severity.');
        params.set('severity', severity);
    }
    if (kind === 'page') {
        if (!count(offset) || offset > 100000) throw Error('Narrow the selection to see more results.');
        params.set('offset', offset);
        params.set('limit', 25);
    }
    return endpoint + (kind === 'page' ? '' : '/export') + (params.size ? '?' + params : '');
}

// Only use Harbor's own project/repository route. Unrecognized digests and
// paths remain readable as text in the finding.
export function findingLink({project_id, project, repository:name, digest}) {
    if (!count(project_id) || !project_id || !project || typeof name !== 'string' || !name.startsWith(project + '/')) return null;
    try {
        const repo = repository('/harbor/projects/' + project_id + '/repositories/' +
            encodeURIComponent(name.slice(project.length + 1)));
        return repo && artifactLink(repo, digest);
    } catch { return null; }
}

// Every report is a snapshot. Reconcile project counts, scope and page
// membership before showing the data or offering a download.
const counters = ['artifacts', 'scanned', 'stale', 'failed', 'pending', 'missing', 'passing', 'fixable', ...levels];
const validDate = value => typeof value === 'string' && Number.isFinite(Date.parse(value));
const present = value => typeof value === 'string' && value.length > 0;
const visible = (row, project) => project && row.project === project.name &&
    present(row.repository) && row.repository.startsWith(project.name + '/') && present(row.digest);
const hasEvidence = row => present(row.report_uuid) && present(row.scanner_uuid) && present(row.mime_type) &&
    validDate(row.scanned_at) && Date.parse(row.scanned_at) <= Date.parse(row.observed_at);
const badReport = () => { throw Error('The report is incomplete. Refresh to try again.'); };

export function checkReport(data, scope = {}) {
    const valid = row => counters.every(key => count(row?.[key])) && count(totalFor(row)) &&
        row.fixable <= totalFor(row) && (row.scanned > 0 || totalFor(row) === 0) &&
        row.scanned + row.missing + row.pending + row.failed === row.artifacts &&
        row.stale <= row.scanned && row.passing <= row.scanned - row.stale;
    const s = data?.summary;
    if (!valid(s) || !count(s.projects) || s.projects > 2000 ||
        !count(data.max_age_hours) || !data.max_age_hours || data.max_age_hours > 8760 ||
        typeof data.organizations_enabled !== 'boolean' || (scope.organization && !data.organizations_enabled) ||
        data.organization !== (scope.organization || '') || !validDate(data.generated_at) ||
        !Array.isArray(data.projects) || data.projects.length !== s.projects ||
        !count(data.offset) || data.offset > 100000 || data.offset !== (scope.offset || 0) ||
        !count(data.limit) || !data.limit || data.limit > 200 || data.total !== totalFor(s, scope.severity) ||
        !Array.isArray(data.findings) ||
        data.findings.length !== Math.min(data.limit, Math.max(0, data.total - data.offset))) badReport();

    const projects = new Map(), names = new Set();
    for (const row of data.projects) {
        if (!valid(row) || !present(row.name) || !count(row.id) || !row.id ||
            projects.has(row.id) || names.has(row.name) ||
            (scope.project && String(row.id) !== scope.project) ||
            !policies.every(([key]) => typeof row[key] === 'boolean')) badReport();
        projects.set(row.id, {...row});
        names.add(row.name);
    }
    for (const key of [...counters, ...policies.map(([k]) => k)]) {
        if (s[key] !== data.projects.reduce((sum, p) => sum + Number(p[key]), 0)) badReport();
    }
    for (const row of data.findings) {
        const project = projects.get(row?.project_id);
        if (!visible(row, project) || !levels.includes(row.severity) ||
            row.organization !== data.organization || (scope.severity && row.severity !== scope.severity) ||
            !validDate(row.observed_at) || !hasEvidence(row) ||
            Math.abs(Date.parse(row.observed_at) - Date.parse(data.generated_at)) > 1 ||
            --project[row.severity] < 0) badReport();
    }
    return data;
}

// Core quotes every cell, doubles quotes inside values and terminates rows
// with CRLF. Embedded commas and newlines are data, not record boundaries.
function* records(text) {
    let pos = 0, row = [];
    while (pos < text.length) {
        if (text[pos++] !== '"') badReport();
        let value = '';
        for (;;) {
            const end = text.indexOf('"', pos);
            if (end < 0) badReport();
            value += text.slice(pos, end);
            pos = end + 1;
            if (text[pos] !== '"') break;
            value += '"';
            pos++;
        }
        row.push(value);
        if (text[pos] === ',') pos++;
        else {
            if (text.slice(pos, pos + 2) !== '\r\n') badReport();
            pos += 2;
            yield row;
            row = [];
        }
    }
    if (row.length) badReport();
}

// An export reads a new snapshot. Counts may differ after rescanning, but
// the selected scope, project identities and filter must still hold.
export function checkExport(text, data, scope, kind) {
    const columns = ['project_id', 'project', 'repository', 'digest',
        ...(kind === 'coverage' ? ['status', 'scanned_at', 'passing', ...levels, 'fixable'] :
            ['cve', 'package', 'version', 'fixed_version', 'severity', 'scanned_at']),
        'scanner_uuid', 'report_uuid', 'mime_type', 'scan_generated_at', 'observed_at', 'organization'];
    const rows = records(text), header = rows.next().value;
    if (!header || header.length !== columns.length || !columns.every((col,i) => col === header[i])) badReport();
    const projects = new Map(data.projects.map(p => [String(p.id),p]));
    let seen = 0, observed;
    for (const cells of rows) {
        if (++seen > 10000 || cells.length !== columns.length) badReport();
        const row = Object.fromEntries(columns.map((col,i) => [col, cells[i]]));
        if (!visible(row, projects.get(row.project_id)) || (scope.project && row.project_id !== scope.project) ||
            row.organization !== (scope.organization || '') || !validDate(row.observed_at) ||
            (observed && observed !== row.observed_at)) badReport();
        observed = row.observed_at;
        if (kind === 'findings') {
            if (!hasEvidence(row) || !levels.includes(row.severity) ||
                (scope.severity && row.severity !== scope.severity)) badReport();
            continue;
        }
        for (const key of [...levels, 'fixable']) {
            if (!/^(0|[1-9]\d*)$/.test(row[key])) badReport();
            row[key] = Number(row[key]);
        }
        const complete = row.status === 'fresh' || row.status === 'stale';
        const passing = row.status === 'fresh' && !row.high && !row.critical;
        if (!count(totalFor(row)) || row.fixable > totalFor(row) || row.passing !== String(passing) ||
            (complete && !hasEvidence(row)) || (!complete && (row.scanned_at || totalFor(row) ||
                !['failed', 'pending', 'missing'].includes(row.status)))) badReport();
    }
}

function download(blob, filename) {
    const link = el('a');
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
}

// This operation asks Core to evaluate the same additional rule as a direct
// manifest pull. It deliberately makes a new observation, independent of the page.
function preview(data, request, active, finding) {
    const box = el('div', '', 'cp-report-preview');
    const reference = finding ? null : input(box, 'Image manifest', 'project/repository@sha256:…', 460);
    const message = el('div');
    message.setAttribute('role', 'status');
    const button = action(finding ? 'Evaluate this manifest' : 'Evaluate scan policy', async () => {
        if (!active()) return;
        button.disabled = true;
        if (reference) reference.disabled = true;
        message.textContent = 'Evaluating the additional scan policy…';
        try {
            const [name, digest, extra] = finding ?
                [finding.repository, finding.digest] : reference.value.trim().split('@');
            const project = data.projects.find(p => name.startsWith(p.name + '/'));
            if (!project || extra !== undefined || !/^[a-z0-9]+:[a-f0-9]{32,128}$/.test(digest)) {
                throw Error('Enter a repository in this report and its manifest digest.');
            }
            const params = new URLSearchParams({project:String(project.id), repository:name, digest});
            if (data.organization) params.set('organization', data.organization);
            const result = await request(endpoint + '/assessment?' + params);
            if (!active()) return;
            const verdict = {allow:'Allowed by scan policy', deny:'Denied by scan policy', unconfigured:'No additional scan policy'};
            if (!result || !present(result.policy) || !Object.hasOwn(verdict, result.policy) || result.project_id !== project.id ||
                result.repository !== name || result.digest !== digest || result.organization !== data.organization ||
                !validDate(result.evaluated_at) || !present(result.reason) ||
                (result.policy === 'allow' && (!validDate(result.scanned_at) || !validDate(result.scan_generated_at) ||
                    !present(result.report_uuid) || !present(result.scanner_uuid) || !present(result.mime_type)))) badReport();
            const fields = el('dl');
            for (const [title, value] of [
                ['Observed', result.evaluated_at], ['Threshold', result.deny_at], ['Max age', result.max_scan_age],
                ['Fixable only', result.deny_at && (result.fixable_only ? 'Yes' : 'No')],
                ['Scanner', result.scanner_uuid], ['Report', result.report_uuid], ['Format', result.mime_type],
                ['Generated', result.scan_generated_at], ['Completed', result.scanned_at],
                ['Exception until', result.exception_until],
            ]) {
                if (value) fields.append(el('dt', title), el('dd', value));
            }
            message.replaceChildren(el('strong', verdict[result.policy]), el('p', result.reason), fields,
                el('p', 'This checks the direct manifest rule only. Harbor permissions, native checks, links and deployment policies still apply.'));
            if (finding && result.report_uuid && result.report_uuid !== finding.report_uuid) {
                message.append(el('p', 'The selected report has changed. Refresh the findings.'));
            }
        } catch (err) {
            if (active()) message.textContent = 'Policy assessment unavailable. ' + err.message;
        } finally {
            button.disabled = false;
            if (reference) reference.disabled = false;
        }
    });
    reference?.addEventListener('input', () => message.replaceChildren());
    box.append(button, message);
    return box;
}


function overview(data, exportCSV, assess) {
    const s = data.summary, box = el('div', '', 'cp-report-overview');
    const metrics = el('div', '', 'cp-report-metrics');
    for (const [title, value, note] of [
        ['Image artifacts', s.artifacts, number(s.projects) + (s.projects === 1 ? ' project' : ' projects')],
        ['Fresh scans', s.scanned - s.stale, number(s.stale) + ' stale'],
        ['Fresh, no high or critical', s.passing, 'Fixed coverage metric'],
        ['Fixable findings', s.fixable, 'Across all severities'],
    ]) {
        const card = el('div');
        card.append(el('span', title), el('strong', number(value)), el('small', note));
        metrics.append(card);
    }
    const text = el('p', 'Scans are stale after ' + number(data.max_age_hours) + (data.max_age_hours === 1 ? ' hour. ' : ' hours. ') +
        ['missing', 'pending', 'failed'].map(key => number(s[key]) + ' ' + key).join(' · '));
    const controls = el('details', '', 'cp-report-controls');
    controls.append(el('summary', 'Project controls and scan coverage'));
    const coverage = el('div', '', 'cp-report-coverage');
    for (const [key, title] of policies) {
        const item = el('div'), bar = el('progress');
        bar.max = s.projects || 1;
        bar.value = s[key];
        bar.setAttribute('aria-label', title + ' enabled');
        item.append(el('span', title), el('strong', number(s[key]) + ' / ' + number(s.projects)), bar);
        coverage.append(item);
    }
    controls.append(coverage, el('p', 'These settings describe project policies. Certification requires a separate assessment.'));
    for (const project of data.projects) {
        const line = el('div', '', 'cp-report-policy');
        const url = el('a', project.name);
        url.href = '/harbor/projects/' + project.id + '/summary';
        line.append(url, el('span', number(project.scanned - project.stale) + ' / ' + number(project.artifacts) + ' fresh'));
        line.append(el('span', project.auto_scan ? 'Auto-scan enabled' : 'Auto-scan off'),
            el('span', project.prevent_vulnerable ? 'Pull blocking enabled' : 'Pull blocking off'),
            el('span', project.private ? 'Private' : 'Public'));
        controls.append(line);
    }
    const scan = el('div', '', 'cp-buttons cp-report-scan');
    const csv = action('Coverage CSV', exportCSV('coverage'));
    csv.disabled = !s.artifacts || s.artifacts > 10000;
    scan.append(text, csv);
    box.append(metrics, scan);
    if (s.artifacts > 10000) box.append(el('p', 'Select up to 10,000 artifacts to export scan coverage.'));
    if (s.projects) {
        const assessment = el('details', '', 'cp-report-controls');
        assessment.append(el('summary', 'Check a manifest against the additional scan policy'),
            el('p', 'Coverage counts are independent of pull decisions. Use a platform manifest digest from the coverage CSV.'),
            assess());
        box.append(controls, assessment);
    }
    return box;
}

function finding(row, staleBefore, assess) {
    const detail = el('details', '', 'cp-report-finding'), title = el('summary');
    title.append(el('span', label(row.severity), 'cp-report-' + row.severity),
        el('strong', row.cve || 'No identifier'), el('span', row.package || 'Unknown package'), el('span', row.repository));
    const fields = el('dl');
    const scanned = Date.parse(row.scanned_at);
    const when = Number.isFinite(scanned) ? time(row.scanned_at) + (scanned < staleBefore ? ' · stale' : '') : '';
    for (const [name, value] of [['Installed', row.version], ['Fixed in', row.fixed_version],
        ['Scanned', when], ['Digest', row.digest], ['Scanner', row.scanner_uuid],
        ['Report', row.report_uuid], ['Format', row.mime_type], ['Generated', row.scan_generated_at],
        ['Observed', row.observed_at]]) {
        fields.append(el('dt', name), el('dd', value || 'Not reported'));
    }
    detail.append(title, fields);
    const path = findingLink(row);
    if (path) {
        const link = el('a', 'Open artifact in Harbor');
        link.href = path;
        detail.append(link);
    }
    detail.append(assess(row));
    return detail;
}

function results(data, scope, load, exportCSV, assess) {
    const {summary:s, offset, limit, total, findings} = data;
    const box = el('div'), top = el('div', '', 'cp-buttons');
    const json = action('JSON · this page', () => {
        const snapshot = {filters:scope, ...data};
        download(new Blob([JSON.stringify(snapshot, null, 2) + '\n'], {type:'application/json'}), 'harbor-report.json');
    });
    const csv = action('CSV · all matches', exportCSV('findings'));
    csv.disabled = total === 0 || total > 10000;
    top.append(el('h4', 'Findings'), json, csv);
    box.append(top, el('p', 'Each finding counts one vulnerability per package and artifact. Totals include stale scans. CSV uses the latest data.'));
    if (total > 10000) box.append(el('p', 'Narrow the results to 10,000 findings or fewer for CSV export.'));
    const filters = el('div', '', 'cp-report-levels');
    filters.setAttribute('role', 'group');
    filters.setAttribute('aria-label', 'Filter findings by severity');
    for (const key of ['', ...levels]) {
        const n = totalFor(s, key);
        const button = action('', () => load({...scope, severity:key, offset:0}, key));
        button.dataset.severity = key;
        button.setAttribute('aria-pressed', String(key === scope.severity));
        button.append(el('span', label(key), 'cp-report-' + key), el('strong', number(n)));
        filters.append(button);
    }
    box.append(filters);
    if (!total) {
        box.append(el('p', s.scanned ? 'No findings match this selection.' : 'No completed scans in this selection.'));
        return box;
    }
    const pager = el('div', '', 'cp-buttons cp-report-pager');
    const prev = action('Previous', () => load({...scope, offset:Math.max(0, offset - limit)}, 'prev'));
    const next = action('Next', () => load({...scope, offset:offset + limit}, 'next'));
    prev.disabled = offset === 0;
    next.disabled = offset + limit >= total || offset + limit > 100000;
    const range = findings.length ? number(offset + 1) + '–' + number(offset + findings.length) + ' of ' + number(total) : 'No results on this page';
    pager.append(el('span', range), prev, next);
    box.append(pager);
    if (offset + limit > 100000 && offset + limit < total) box.append(el('p', 'Narrow the selection to see more results.'));
    const staleBefore = Date.parse(data.generated_at) - data.max_age_hours * 3600000;
    for (const item of findings) box.append(finding(item, staleBefore, assess));
    return box;
}

export function mountReports(root, {request, isAdmin}) {
    if (isAdmin !== true) return;
    const box = el('div', '', 'cp-reports'), form = el('form', '', 'cp-report-form');
    const organization = input(form, 'Organization', 'All organizations', 63);
    const field = el('label', 'Project'), menu = el('select');
    let project = menu;
    const all = new Option('All projects', '');
    project.append(all);
    field.append(project);
    const submit = el('button', 'Refresh', 'cp-primary');
    submit.type = 'submit';
    form.append(field, submit, action('Reset', () => {
        organization.value = project.value = '';
        selection = undefined;
        apply();
    }));
    const status = el('p', '', 'cp-report-status'), content = el('div');
    status.setAttribute('role', 'status');
    box.append(form, status, content);
    root.replaceChildren(box);

    let revision = 0, selection;
    function dirty() {
        revision++;
        content.inert = true;
        status.textContent = 'Apply the selection to update the report.';
        submit.textContent = 'Apply';
    }
    function apply() {
        const scope = {organization:organization.value.trim(), project:project.value};
        if (scope.organization === selection?.organization && scope.project === selection?.project) load(selection);
        else load({...scope, severity:'', offset:0});
    }
    async function load(scope, focus) {
        const current = ++revision;
        async function guardedRequest(...args) {
            try { return await request(...args); }
            catch (err) {
                if (current === revision && (err.status === 401 || err.status === 403)) {
                    // An expired session or role change invalidates the entire
                    // view, including any in-flight downloads and previews.
                    revision++;
                    content.replaceChildren();
                    menu.replaceChildren(all);
                    status.textContent = 'Report access denied. Check the signed-in account.';
                }
                throw err;
            }
        }
        const open = content.querySelector('.cp-report-controls')?.open;
        status.textContent = 'Loading report…';
        content.inert = true;
        try {
            const data = checkReport(await guardedRequest(reportURL(scope)), scope);
            if (current !== revision) return;
            selection = scope;
            const hideOrganization = data.organizations_enabled === false;
            organization.parentElement.hidden = hideOrganization;
            form.classList.toggle('cp-report-project-only', hideOrganization);
            if (!scope.project && !scope.organization) {
                if (project !== menu) {
                    project = menu;
                    field.replaceChildren('Project', menu);
                }
                project.replaceChildren(all, ...data.projects.map(p => new Option(p.name, String(p.id))));
            }
            const stamp = 'Generated ' + time(data.generated_at) + ' · ' + number(data.total) +
                (data.total === 1 ? ' matching finding' : ' matching findings');
            const exportCSV = kind => async event => {
                const button = event.currentTarget;
                button.disabled = true;
                status.textContent = 'Preparing CSV…';
                try {
                    const blob = await guardedRequest(reportURL(scope, kind), {csv:true});
                    if (current !== revision) return;
                    if (blob.size > 16 * 1024 * 1024) badReport();
                    checkExport(await blob.text(), data, scope, kind);
                    if (current !== revision) return;
                    download(blob, 'harbor-' + kind + '.csv');
                    status.textContent = stamp;
                } catch (err) {
                    if (current === revision) status.textContent = 'Export failed. ' + err.message;
                } finally {
                    button.disabled = false;
                }
            };
            const assess = row => preview(data, guardedRequest, () => current === revision, row);
            content.replaceChildren(overview(data, exportCSV, assess), results(data, scope, load, exportCSV, assess));
            const controls = content.querySelector('.cp-report-controls');
            if (open && controls) controls.open = true;
            content.inert = false;
            status.textContent = stamp;
            submit.textContent = 'Refresh';
            if (focus !== undefined) {
                const pager = content.querySelectorAll('.cp-report-pager button');
                const button = focus === 'prev' ? pager[0] : focus === 'next' ? pager[1] : null;
                const active = content.querySelector('[aria-pressed=true]');
                (button && !button.disabled ? button : active).focus({preventScroll:true});
            }
        } catch (err) {
            if (current !== revision) return;
            content.replaceChildren();
            // A registry over the server's reporting limit cannot populate
            // the menu. Still allow a smaller project-scoped query.
            if ((err.status === 422 || err.status === 503) && project === menu && menu.length === 1) {
                project = el('input');
                project.inputMode = 'numeric';
                project.maxLength = 10;
                project.placeholder = 'All projects';
                field.replaceChildren('Project ID', project);
            }
            status.textContent = err.status === 404 ? 'Reports are unavailable. Check the feature settings.' :
                'Report unavailable. ' + err.message;
        }
    }
    form.addEventListener('submit', event => { event.preventDefault(); apply(); });
    form.addEventListener('input', dirty);
    apply();
    return () => { revision++; box.remove(); };
}
