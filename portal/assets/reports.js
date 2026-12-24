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

// A missing counter must never look like zero findings or full coverage.
export function checkReport(data, scope = {}) {
    const counters = ['artifacts', 'scanned', 'stale', 'failed', 'pending', 'missing', 'passing', 'fixable', ...levels];
    const valid = row => counters.every(key => count(row?.[key])) && row.fixable <= totalFor(row) &&
        row.scanned + row.missing + row.pending + row.failed === row.artifacts &&
        row.stale <= row.scanned && row.passing <= row.scanned - row.stale;
    const project = p => valid(p) && typeof p.name === 'string' && count(p.id) && p.id > 0 &&
        (!scope.project || String(p.id) === scope.project) && policies.every(([key]) => typeof p[key] === 'boolean');
    const finding = f => count(f?.project_id) && levels.includes(f.severity) &&
        (!scope.severity || f.severity === scope.severity) &&
        typeof f.project === 'string' && typeof f.repository === 'string' && typeof f.digest === 'string';
    const s = data?.summary;
    if (!valid(s) || !count(s.projects) || !count(data.max_age_hours) || !data.max_age_hours ||
        !policies.every(([key]) => count(s[key]) && s[key] <= s.projects) || !Number.isFinite(Date.parse(data.generated_at)) ||
        !Array.isArray(data.projects) || data.projects.length !== s.projects || !data.projects.every(project) ||
        data.offset !== (scope.offset || 0) || !count(data.limit) || !data.limit || data.total !== totalFor(s, scope.severity) ||
        !Array.isArray(data.findings) || !data.findings.every(finding) ||
        data.findings.length !== Math.min(data.limit, Math.max(0, data.total - data.offset))) {
        throw Error('The report is incomplete. Refresh to try again.');
    }
    return data;
}

function download(blob, filename) {
    const link = el('a');
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
}

function overview(data, exportCSV) {
    const s = data.summary, box = el('div', '', 'cp-report-overview');
    const metrics = el('div', '', 'cp-report-metrics');
    for (const [title, value, note] of [
        ['Image artifacts', s.artifacts, number(s.projects) + (s.projects === 1 ? ' project' : ' projects')],
        ['Fresh scans', s.scanned - s.stale, number(s.stale) + ' stale'],
        ['Passing artifacts', s.passing, 'Fresh, no high or critical'],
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
    if (s.projects) box.append(controls);
    return box;
}

function finding(row, staleBefore) {
    const detail = el('details', '', 'cp-report-finding'), title = el('summary');
    title.append(el('span', label(row.severity), 'cp-report-' + row.severity),
        el('strong', row.cve || 'No identifier'), el('span', row.package || 'Unknown package'), el('span', row.repository));
    const fields = el('dl');
    const scanned = Date.parse(row.scanned_at);
    const when = Number.isFinite(scanned) ? time(row.scanned_at) + (scanned < staleBefore ? ' · stale' : '') : '';
    for (const [name, value] of [['Installed', row.version], ['Fixed in', row.fixed_version],
        ['Scanned', when], ['Digest', row.digest]]) {
        fields.append(el('dt', name), el('dd', value || 'Not reported'));
    }
    detail.append(title, fields);
    const path = findingLink(row);
    if (path) {
        const link = el('a', 'Open artifact in Harbor');
        link.href = path;
        detail.append(link);
    }
    return detail;
}

function results(data, scope, load, exportCSV) {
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
    for (const item of findings) box.append(finding(item, staleBefore));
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
        const open = content.querySelector('.cp-report-controls')?.open;
        status.textContent = 'Loading report…';
        content.inert = true;
        try {
            const data = checkReport(await request(reportURL(scope)), scope);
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
                    const blob = await request(reportURL(scope, kind), {csv:true});
                    if (current !== revision) return;
                    download(blob, 'harbor-' + kind + '.csv');
                    status.textContent = stamp;
                } catch (err) {
                    if (current === revision) status.textContent = 'Export failed. ' + err.message;
                } finally {
                    button.disabled = false;
                }
            };
            content.replaceChildren(overview(data, exportCSV), results(data, scope, load, exportCSV));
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
