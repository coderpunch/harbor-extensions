// SPDX-License-Identifier: Apache-2.0
import {action, el, input, review} from './ui.js';

const endpoint = '/api/cp/v1/organizations';
const roles = new Map([
    ['none', 'No access'], ['limited_guest', 'Limited guest'], ['guest', 'Guest'],
    ['developer', 'Developer'], ['admin', 'Administrator'],
]);
const requirements = new Map([
    ['auto_scan', 'Scan images on push'],
    ['auto_sbom_generation', 'Generate SBOMs on push'],
    ['require_cosign', 'Require Cosign signatures'],
]);
const severities = new Map([
    ['', 'Use project settings'], ['critical', 'Critical'], ['high', 'High'],
    ['medium', 'Medium'], ['low', 'Low'],
]);

const maxQuotaGiB = 1048576;
const maxBudgetGiB = maxQuotaGiB * 100;
const maxID = 2147483647;

function inRange(value, limit) {
    return /^[1-9][0-9]*$/.test(value) && Number(value) <= limit;
}

function positive(value, field, limit) {
    if (!inRange(value, limit)) {
        throw Error(field + ' must be a positive whole number up to ' + limit + '.');
    }
    return Number(value);
}

function unique(items, id, name, kind) {
    for (const key of [id, name]) {
        if (new Set(items.map(item => item[key])).size !== items.length) {
            throw Error('Each ' + kind + ' can appear only once.');
        }
    }
}

// A missing policy leaves the saved rules alone. An explicit empty object
// releases every inherited rule. Never drop an unrecognized rule on save.
function policyValues(value) {
    if (value === undefined) return {};
    const invalid = 'Unsupported project policy. Check the Portal and Core versions before editing.';
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw Error(invalid);
    const result = {};
    for (const [key, setting] of Object.entries(value)) {
        const valid = key === 'block_severity' ? severities.has(setting) :
            requirements.has(key) && typeof setting === 'boolean';
        if (!valid) throw Error(invalid);
        if (setting) result[key] = setting;
    }
    return result;
}

function policySummary(policy) {
    const labels = [];
    for (const [key, label] of requirements) {
        if (policy[key]) labels.push(label);
    }
    if (policy.block_severity) labels.push('Block pulls at ' + severities.get(policy.block_severity) + ' or above');
    return labels.join(' · ');
}

// Build a fresh payload. Keep the revision as an opaque string and preserve
// server-owned identities even if the controls for a delegate are modified.
export function organizationDraft(draft, original, systemAdmin) {
    if (!systemAdmin && (!original || draft.projects.length !== original.projects.length ||
        draft.members.length !== original.members.length)) throw Error('Only system administrators can change the lists.');
    if (draft.projects.length > 100 || draft.members.length > 100) throw Error('Use up to 100 projects and 100 members.');
    const name = original?.name ?? draft.name.trim();
    if (!/^[a-z][a-z0-9-]{0,62}$/.test(name)) {
        throw Error('Start the organization name with a lowercase letter. Use up to 63 lowercase letters, digits or hyphens.');
    }
    const budget_gib = positive(systemAdmin ? draft.budget_gib : original.budget_gib, 'Budget', maxBudgetGiB);
    const projects = draft.projects.map((entry, i) => {
        const source = systemAdmin ? entry : original.projects[i];
        if (!source.name.trim()) throw Error('Enter a project name.');
        return {
            project_id: positive(source.project_id, 'Project ID', maxID), name: source.name,
            quota_gib: positive(entry.quota_gib, 'Quota for ' + source.name, maxQuotaGiB),
        };
    });
    unique(projects, 'project_id', 'name', 'project');
    if (projects.reduce((sum, p) => sum + p.quota_gib, 0) > budget_gib) {
        throw Error('The combined project quotas exceed the organization budget.');
    }
    const members = draft.members.map((entry, i) => {
        const source = systemAdmin ? entry : original.members[i];
        if (!source.username.trim()) throw Error('Enter a username.');
        if (!roles.has(entry.role) || (!systemAdmin && (source.role === 'admin') !== (entry.role === 'admin'))) {
            throw Error('Choose an allowed role for ' + source.username + '.');
        }
        return {user_id: positive(source.user_id, 'User ID', maxID), username: source.username, role: entry.role};
    });
    unique(members, 'user_id', 'username', 'user');
    const result = {name, revision: original?.revision ?? '0', budget_gib, projects, members};
    const policy = systemAdmin && draft.policy !== undefined ? draft.policy : original?.policy;
    if (policy !== undefined) result.policy = policyValues(policy);
    return result;
}

function count(list, kind) {
    return list.length + ' ' + kind + (list.length === 1 ? '' : 's');
}

function field(parent, title, item, key, numeric = false) {
    const control = input(parent, title, '', numeric ? 16 : 255);
    control.value = item[key];
    control.required = true;
    if (numeric) control.inputMode = 'numeric';
    control.addEventListener('input', () => { item[key] = control.value; });
    return control;
}

function roleField(parent, member, systemAdmin, editable) {
    if (!editable || (!systemAdmin && member.role === 'admin')) {
        parent.append(el('span', roles.get(member.role), 'cp-pill'));
        return;
    }
    const label = el('label', 'Role'), menu = el('select');
    for (const [role, title] of roles) {
        if (systemAdmin || role !== 'admin') menu.append(new Option(title, role));
    }
    menu.value = member.role;
    menu.addEventListener('change', () => { member.role = menu.value; });
    label.append(menu);
    parent.append(label);
}

function policyFields(form, draft, editable) {
    const card = el('div', '', 'cp-card cp-org-policy');
    card.setAttribute('role', 'group');
    card.setAttribute('aria-label', 'Inherited project policy');
    const policy = policyValues(draft.policy);
    form.append(el('h3', 'Inherited project policy'), card);
    if (!editable) {
        card.append(el('strong', policySummary(policy) || 'Use project settings'),
            el('p', 'System administrators set these requirements across all projects. Stricter project rules still apply.'));
        return;
    }
    card.append(el('p', 'All current and future projects inherit the selected rules. Stricter project rules still apply.'));
    const options = el('div', '', 'cp-org-options');
    for (const [key, title] of requirements) {
        const label = el('label', title, 'cp-check');
        const check = el('input');
        check.type = 'checkbox';
        check.checked = policy[key] === true;
        check.addEventListener('input', () => { policy[key] = check.checked; update(); });
        label.prepend(check);
        options.append(label);
    }
    const label = el('label', 'Block pulls at or above');
    const menu = el('select');
    for (const [value, title] of severities) menu.append(new Option(title, value));
    menu.value = policy.block_severity || '';
    menu.addEventListener('input', () => { policy.block_severity = menu.value; update(); });
    label.append(menu);
    const hint = el('p', '', 'cp-org-policy-hint');
    hint.setAttribute('aria-live', 'polite');
    card.append(options, label, hint);
    function update() {
        draft.policy = policy;
        describe();
    }
    function describe() {
        const notes = [];
        if (policy.auto_scan || policy.auto_sbom_generation || policy.block_severity) {
            notes.push('Configure a compatible scanner. Scan existing images separately.');
        }
        if (policy.block_severity) notes.push('Harbor can reject unscanned images and skip images it cannot scan.');
        if (policy.require_cosign) notes.push('Unsigned images may be blocked. Verify signer identity separately.');
        hint.textContent = notes.join(' ') || 'Each project uses its own settings.';
    }
    describe();
}

function editor(box, original, systemAdmin, writable, supported, back, submit) {
    const setup = writable && systemAdmin;
    const draft = original ? structuredClone(original) : {name:'', budget_gib:'', projects:[], members:[]};
    const added = new WeakSet();
    const form = el('form');
    const title = el('h3', original?.name ?? 'New organization');
    form.setAttribute('aria-label', title.textContent);
    const budget = el('div', '', 'cp-card');
    const meter = el('meter');
    meter.setAttribute('aria-label', 'Allocated project quotas');
    const available = el('p');
    available.setAttribute('aria-live', 'polite');
    const invalid = el('p', '', 'cp-notice');
    invalid.hidden = true;
    invalid.tabIndex = -1;
    invalid.setAttribute('role', 'alert');
    const save = el('button', 'Review changes', 'cp-primary');
    save.type = 'submit';
    save.disabled = true;

    const leave = action('All organizations', () => {
        if (save.disabled) back();
        else review(box, 'Discard changes?', 'Return to the list and discard this draft.', back);
    }, 'cp-link');
    box.append(leave, title, form);
    if (!original) {
        field(form, 'Organization name', draft, 'name').maxLength = 63;
        form.append(el('p', 'Start with a lowercase letter and use only lowercase letters, numbers and hyphens.'));
    }
    if (setup) field(budget, 'Storage budget (GiB)', draft, 'budget_gib', true);
    else budget.append(el('strong', 'Storage budget · ' + draft.budget_gib + ' GiB'));
    budget.append(meter, available);
    form.append(budget);
    if (supported) policyFields(form, draft, setup);

    function allocation() {
        const total = Number(draft.budget_gib);
        const assigned = draft.projects.reduce((sum, project) => sum + Number(project.quota_gib), 0);
        meter.hidden = !inRange(draft.budget_gib, maxBudgetGiB) ||
            draft.projects.some(project => !inRange(project.quota_gib, maxQuotaGiB));
        if (meter.hidden) {
            available.textContent = 'Enter a positive budget and quotas in whole GiB. Each project can use up to 1 PiB.';
            return;
        }
        meter.max = Math.max(total, assigned);
        meter.high = total;
        meter.optimum = 0;
        meter.value = assigned;
        const balance = total - assigned;
        available.textContent = assigned + ' GiB allocated · ' +
            (balance < 0 ? -balance + ' GiB over budget' : balance + ' GiB available');
        meter.setAttribute('aria-valuetext', available.textContent);
    }

    function changed(event) {
        invalid.hidden = true;
        save.disabled = false;
        if (!event || event.target.inputMode === 'numeric') allocation();
    }
    form.addEventListener('input', changed);

    function group(kind, items, help, blank) {
        const project = kind === 'project';
        const name = project ? 'name' : 'username';
        const id = project ? 'project_id' : 'user_id';
        const list = el('div', '', 'cp-org-items');
        const add = action('Add ' + kind, () => {
            const entry = {...blank};
            items.push(entry);
            added.add(entry);
            render();
            list.lastElementChild.querySelector('input').focus();
            changed();
        });
        form.append(el('h3', project ? 'Projects' : 'Members'), el('p', help), list);
        if (setup) form.append(add);

        function render() {
            list.replaceChildren();
            add.disabled = items.length >= 100;
            if (!items.length) list.append(el('p', 'No ' + kind + 's assigned.'));
            for (const [i, entry] of items.entries()) {
                const row = el('div', '', 'cp-org-item');
                row.setAttribute('role', 'group');
                row.setAttribute('aria-label', kind + ' ' + (entry[name] || (i + 1)));
                if (added.has(entry)) {
                    field(row, project ? 'Project name' : 'Username', entry, name);
                    field(row, project ? 'Project ID' : 'User ID', entry, id, true);
                } else {
                    const label = el('div');
                    label.append(el('strong', entry[name]), el('p', 'ID ' + entry[id]));
                    row.append(label);
                }
                if (!project) roleField(row, entry, systemAdmin, writable);
                else if (writable) field(row, 'Quota (GiB)', entry, 'quota_gib', true);
                else row.append(el('span', entry.quota_gib + ' GiB'));
                if (setup) {
                    const remove = action('Remove', () => {
                        items.splice(i, 1);
                        render();
                        (list.children[i]?.querySelector('input,select') || add).focus();
                        changed();
                    });
                    remove.setAttribute('aria-label', 'Remove ' + kind + ' ' + (entry[name] || (i + 1)));
                    row.append(remove);
                }
                list.append(row);
            }
        }
        render();
    }

    group('project', draft.projects, setup ?
        'Use the name and ID of a private project owned by a system administrator. ' +
        'Only projects without other members, robots or a proxy cache qualify.' :
        'The combined quotas must fit within the storage budget.', {name:'', project_id:'', quota_gib:''});
    group('member', draft.members, (setup ? 'Enter the username and ID of an active, non-system account. ' : '') +
        'Administrators can manage quotas and non-admin roles. They receive project admin rights across the organization. ' +
        'Choose “No access” to approve a user without granting a role.',
        {username:'', user_id:'', role:'none'});
    allocation();
    if (!writable) return;

    const controls = el('div', '', 'cp-buttons');
    controls.append(save);
    if (setup && original) {
        controls.append(action('Delete organization', () => {
            const {name, revision} = original;
            review(box, 'Delete ' + name + '?', 'This revokes managed memberships and discards any edits. ' +
                (policySummary(original.policy || {}) ? 'Projects return to their own security settings. ' : '') +
                'Projects, their owners and the last applied quotas remain in Harbor.',
                () => submit({action:'delete', organization:{name, revision}}));
        }));
    }
    form.append(invalid, controls);
    form.addEventListener('submit', event => {
        event.preventDefault();
        if (save.disabled) return;
        let organization;
        try {
            organization = organizationDraft(draft, original, systemAdmin);
        } catch (error) {
            invalid.hidden = false;
            invalid.textContent = error.message;
            invalid.focus();
            return;
        }
        const {name, projects, members, budget_gib} = organization;
        const admins = members.filter(m => m.role === 'admin');
        const released = original?.projects.filter(p => !projects.some(next => p.project_id === next.project_id)) || [];
        const removed = original?.members.filter(m => !members.some(next => m.user_id === next.user_id)) || [];
        let warning = released.length || removed.length ?
            'This releases ' + count(released, 'project') + ' and removes ' + count(removed, 'member') +
            '. Harbor revokes managed access and keeps the last quota on released projects.' :
            'Harbor applies these quotas and roles to live projects immediately.';
        const current = organization.policy || {};
        const previous = original?.policy || {};
        const inherited = policySummary(current);
        if (inherited) warning += ' Inherited rules after saving · ' + inherited + '.';
        if (previous.block_severity && current.block_severity && previous.block_severity !== current.block_severity) {
            warning += ' The previous threshold was ' + severities.get(previous.block_severity) + '.';
        }
        if (Object.keys(previous).some(key => previous[key] && (!current[key] || released.length))) {
            warning += ' Removing rules or releasing projects restores the affected project settings.';
        }
        review(box, 'Save ' + name + '?',
            'Apply a ' + budget_gib + ' GiB budget across ' + count(projects, 'project') +
            ' for ' + count(members, 'member') + ', including ' + count(admins, 'administrator') + '.',
            () => submit({action:'save', organization}), warning);
    });
}

export function mountOrganizations(root, {request}) {
    const panel = el('div', '', 'cp-admin cp-organizations');
    const notice = el('div');
    const body = el('fieldset');
    body.setAttribute('aria-label', 'Organizations');
    panel.append(notice, body);
    root.replaceChildren(panel);
    let active = true;
    let pending = false;

    function report(message, reload = false) {
        const status = el('p', message, 'cp-notice');
        status.setAttribute('role', 'status');
        status.tabIndex = -1;
        notice.replaceChildren(status);
        if (reload) notice.append(action('Reload organizations', () => load()));
        status.focus();
    }

    function overview(view) {
        // Core also resolves external administrators from LDAP/OIDC groups.
        const systemAdmin = view.system_admin === true;
        const writable = view.writable === true;
        function open(original) {
            notice.replaceChildren();
            try { policyValues(original?.policy); }
            catch (error) { report(error.message, true); return; }
            body.replaceChildren();
            editor(body, original, systemAdmin, writable, view.policy_supported === true, () => {
                notice.replaceChildren();
                overview(view);
                body.querySelector('button')?.focus();
            }, load);
            body.querySelector('button').focus();
        }

        body.replaceChildren(el('p', systemAdmin ?
            'Group private Harbor projects under a shared storage budget and manage member access.' :
            'Manage project quotas and member roles in the organizations you administer.'));
        if (!writable) body.append(el('p', 'Harbor is read-only.', 'cp-notice'));
        if (systemAdmin && writable) body.append(action('New organization', () => open(null), 'cp-primary'));
        for (const org of view.organizations) {
            const row = el('div', '', 'cp-row');
            const details = el('div');
            const used = org.projects.reduce((sum, project) => sum + project.quota_gib, 0);
            details.append(el('strong', org.name), el('p', used + ' of ' + org.budget_gib +
                ' GiB allocated · ' + count(org.projects, 'project') + ' · ' + count(org.members, 'member')));
            if (view.policy_supported === true) {
                try { details.append(el('p', policySummary(policyValues(org.policy)) || 'Use project settings')); }
                catch { details.append(el('p', 'Unsupported project policy')); }
            }
            const button = action('Open', () => open(org));
            button.setAttribute('aria-label', 'Open ' + org.name);
            row.append(details, button);
            body.append(row);
        }
        if (!view.organizations.length) body.append(el('p', 'No organizations available.'));
    }

    async function load(change) {
        if (pending || !active) return;
        pending = true;
        body.disabled = true;
        report(change ? 'Applying changes…' : 'Loading organizations…');
        try {
            const view = await request(endpoint, change ? {method:'POST', body:change} : {});
            if (!active) return;
            overview(view);
            if (change) report(change.organization.name + (change.action === 'delete' ? ' deleted.' : ' saved.'));
            else notice.replaceChildren();
        } catch (error) {
            if (!active) return;
            if ([401, 403, 404].includes(error.status)) {
                body.replaceChildren();
                report('Organizations are unavailable for this account.');
            } else {
                report(error.message + (error.status === 409 ? ' Reload to discard the draft and review the latest settings.' : ''),
                    !change || error.status === 409);
            }
        } finally {
            body.disabled = false;
            pending = false;
        }
    }
    load();
    return () => { active = false; };
}
