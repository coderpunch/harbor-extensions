// SPDX-License-Identifier: Apache-2.0
import {action, el, input, review} from './ui.js';

const endpoint = '/api/cp/v1/organizations';
const roles = new Map([
    ['none', 'No access'], ['limited_guest', 'Limited guest'], ['guest', 'Guest'],
    ['developer', 'Developer'], ['admin', 'Administrator'],
]);
const providers = new Map([[1, 'LDAP'], [2, 'HTTP'], [3, 'OIDC']]);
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

function groupValues(entries) {
    if (!Array.isArray(entries) || entries.length > 100) throw Error('Use up to 100 groups.');
    const groups = entries.map(group => {
        if (!group || Object.keys(group).some(key => !['group_id', 'group_name', 'group_type', 'role'].includes(key))) {
            throw Error('Unsupported group settings. Check the Portal and Core versions before editing.');
        }
        const {group_name, group_type, role} = group;
        if (typeof group_name !== 'string' || !group_name.trim() || group_name.includes('\0')) {
            throw Error('Enter the registered Harbor group name.');
        }
        if (!providers.has(group_type)) throw Error('Choose a group provider.');
        if (!roles.has(role) || role === 'admin') throw Error('Choose a non-administrator role for ' + group_name + '.');
        return {group_id:positive(group.group_id, 'Group ID', maxID), group_name, group_type, role};
    });
    unique(groups, 'group_id', 'group_name', 'group');
    return groups;
}

// Removing a row and entering the same ID again preserves its saved setting.
// Only an explicit false disables robots on an existing project.
function robotSetting(project, original) {
    const value = project.allow_project_robots === undefined ?
        original?.projects.find(p => p.project_id === Number(project.project_id))?.allow_project_robots :
        project.allow_project_robots;
    if (value !== undefined && typeof value !== 'boolean') throw Error('Unsupported project robot setting.');
    return value;
}

function savedRegistry(project) {
    const id = project.proxy_registry_id;
    if (id !== undefined && (!Number.isInteger(id) || !inRange(id, maxID))) {
        throw Error('Unsupported proxy registry ID. Check the Portal and Core versions before editing.');
    }
    return id;
}

// The upstream belongs to the native project. Only a new enrollment can
// specify its ID, even when an administrator removes and re-adds a row.
function proxyRegistry(project, original) {
    const saved = original?.projects.find(p => p.project_id === Number(project.project_id));
    if (saved) return savedRegistry(saved);
    const id = project.proxy_registry_id;
    if (id === '' || id === undefined) return undefined;
    if (typeof id !== 'string' && typeof id !== 'number') throw Error('Invalid proxy registry ID.');
    return positive(id, 'Proxy registry ID', maxID);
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
        const result = {
            project_id: positive(source.project_id, 'Project ID', maxID), name: source.name,
            quota_gib: positive(entry.quota_gib, 'Quota for ' + source.name, maxQuotaGiB),
        };
        const robots = robotSetting(source, original);
        if (robots !== undefined) result.allow_project_robots = robots;
        const registry = proxyRegistry(source, original);
        if (registry !== undefined) result.proxy_registry_id = registry;
        return result;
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
    const groups = systemAdmin && draft.groups !== undefined ? draft.groups : original?.groups;
    if (groups !== undefined) result.groups = groupValues(groups);
    return result;
}

function count(list, kind) {
    return list.length + ' ' + kind + (list.length === 1 ? '' : 's');
}

function principalChanges(organization, original) {
    const notes = [];
    const groups = organization.groups || [];
    const old = original?.groups || [];
    const changed = groups.filter(g => !old.some(o => o.group_id === g.group_id &&
        o.group_name === g.group_name && o.group_type === g.group_type && o.role === g.role));
    const removed = old.filter(o => !groups.some(g => g.group_id === o.group_id));
    if (changed.length) {
        notes.push('Group roles for all projects · ' + changed.map(g => g.group_name + ' (' + roles.get(g.role) + ')').join(', ') + '.');
    }
    if (removed.length) notes.push('Revoke managed grants for ' + removed.map(g => g.group_name).join(', ') + '.');
    const previous = original?.projects || [];
    const enabled = organization.projects.filter(p => p.allow_project_robots &&
        !previous.some(o => o.project_id === p.project_id && o.allow_project_robots));
    if (enabled.length) {
        notes.push('Project administrators can create and manage robot accounts in ' +
            enabled.map(p => p.name).join(', ') + ' under Harbor permissions.');
    }
    if (previous.some(o => o.allow_project_robots &&
        !organization.projects.some(p => p.project_id === o.project_id && p.allow_project_robots))) {
        notes.push('Remove existing project robots before blocking them or releasing the project.');
    }
    return notes.length ? ' ' + notes.join(' ') : '';
}

function field(parent, title, item, key, numeric = false) {
    const control = input(parent, title, '', numeric ? 16 : 255);
    control.value = item[key];
    control.required = true;
    if (numeric) control.inputMode = 'numeric';
    control.addEventListener('input', () => { item[key] = control.value; });
    return control;
}

function roleField(parent, member, canAppointAdmin, editable, title = 'Role') {
    if (!editable || (!canAppointAdmin && member.role === 'admin')) {
        parent.append(el('span', roles.get(member.role), 'cp-pill'));
        return;
    }
    const label = el('label', title), menu = el('select');
    for (const [role, name] of roles) {
        if (canAppointAdmin || role !== 'admin') menu.append(new Option(name, role));
    }
    menu.value = member.role;
    menu.addEventListener('change', () => { member.role = menu.value; });
    label.append(menu);
    parent.append(label);
}

function providerField(parent, group) {
    const label = el('label', 'Group provider'), menu = el('select');
    menu.required = true;
    menu.append(new Option('Choose', ''));
    for (const [type, name] of providers) menu.append(new Option(name, type));
    menu.value = group.group_type || '';
    menu.addEventListener('change', () => { group.group_type = Number(menu.value); });
    label.append(menu);
    parent.append(label);
    return menu;
}

function groupFields(row, group, request) {
    row.classList.add('cp-org-group-fields');
    const lookup = el('div', '', 'cp-org-lookup');
    row.append(lookup);
    const name = field(lookup, 'Group name', group, 'group_name');
    const id = field(row, 'Group ID', group, 'group_id', true);
    const provider = providerField(row, group);
    const status = el('p');
    status.setAttribute('role', 'status');
    let modified = false;
    let populated = false;
    name.addEventListener('input', () => {
        if (!populated) return;
        id.value = group.group_id = '';
        provider.value = group.group_type = '';
        populated = false;
    });
    row.addEventListener('input', () => { modified = true; status.textContent = ''; });
    const find = action('Find group', async () => {
        if (!name.value.trim()) { name.focus(); return; }
        const query = new URLSearchParams({group_name:name.value, page_size:'100'});
        modified = false;
        find.disabled = true;
        status.textContent = 'Checking Harbor…';
        try {
            const rows = await request('/api/v2.0/usergroups?' + query);
            if (modified || !row.isConnected) return;
            // The native directory uses fuzzy matching. Only fill a unique exact match.
            const matches = rows.filter(g => g.group_name === name.value);
            const match = matches[0];
            if (matches.length !== 1 || !providers.has(match.group_type) || !inRange(match.id, maxID)) {
                status.textContent = 'No exact match in the first 100 results. Check the name or enter the details manually.';
                return;
            }
            id.value = group.group_id = match.id;
            provider.value = group.group_type = match.group_type;
            populated = true;
            status.textContent = 'Found ' + providers.get(match.group_type) + ' group · ID ' + match.id;
        } catch {
            if (!modified) status.textContent = 'Lookup unavailable. Enter the group ID and provider manually.';
        } finally {
            find.disabled = false;
        }
    });
    lookup.append(find, status);
}

function robotField(parent, project, original, editable, idField) {
    const allowed = robotSetting(project, original) === true;
    if (!editable) {
        parent.append(el('p', allowed ? 'Project robots allowed' : 'Project robots blocked', 'cp-org-robots'));
        return;
    }
    const label = el('label', 'Allow project robots', 'cp-check cp-org-robots');
    const control = el('input');
    control.type = 'checkbox';
    control.checked = allowed;
    control.addEventListener('input', () => { project.allow_project_robots = control.checked; });
    idField?.addEventListener('input', () => {
        // Never carry an opt-in across different project IDs.
        delete project.allow_project_robots;
        control.checked = robotSetting(project, original) === true;
    });
    label.prepend(control);
    parent.append(label);
}

function proxyField(row, project, original, idField) {
    const control = input(row, 'Proxy registry ID', 'Hosted', 16);
    control.inputMode = 'numeric';
    function sync() {
        const saved = original?.projects.find(p => p.project_id === Number(project.project_id));
        control.disabled = !!saved || !inRange(project.project_id, maxID);
        control.value = saved ? savedRegistry(saved) ?? '' : project.proxy_registry_id ?? '';
    }
    control.addEventListener('input', () => { project.proxy_registry_id = control.value; });
    idField.addEventListener('input', () => {
        delete project.proxy_registry_id;
        sync();
    });
    sync();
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

function editor(box, original, view, request, back, submit) {
    const systemAdmin = view.system_admin === true;
    const writable = view.writable === true;
    const principals = view.principals_supported === true;
    const proxies = view.proxy_supported === true;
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
    if (view.policy_supported === true) policyFields(form, draft, setup);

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

    function roster(kind, items, help, blank) {
        const project = kind === 'project';
        const group = kind === 'group';
        const fields = {
            project: ['Projects', 'name', 'Project name', 'project_id', 'Project ID'],
            member: ['Members', 'username', 'Username', 'user_id', 'User ID'],
            group: ['Groups', 'group_name', 'Group name', 'group_id', 'Group ID'],
        };
        const [heading, name, nameLabel, id, idLabel] = fields[kind];
        const list = el('div', '', 'cp-org-items');
        const add = action('Add ' + kind, () => {
            const entry = {...blank};
            items.push(entry);
            if (group) draft.groups = items; // Preserve the empty list if the last group is removed.
            added.add(entry);
            render();
            list.lastElementChild.querySelector('input').focus();
            changed();
        });
        form.append(el('h3', heading), el('p', help), list);
        if (setup) form.append(add);

        function render() {
            list.replaceChildren();
            add.disabled = items.length >= 100;
            if (!items.length) list.append(el('p', 'No ' + kind + 's assigned.'));
            for (const [i, entry] of items.entries()) {
                const row = el('div', '', 'cp-org-item');
                row.setAttribute('role', 'group');
                row.setAttribute('aria-label', kind + ' ' + (entry[name] || (i + 1)));
                let idField;
                if (added.has(entry) && group) groupFields(row, entry, request);
                else if (added.has(entry)) {
                    field(row, nameLabel, entry, name);
                    idField = field(row, idLabel, entry, id, true);
                    if (project && proxies) proxyField(row, entry, original, idField);
                } else {
                    const label = el('div');
                    const provider = group ? providers.get(entry.group_type) + ' · ' : '';
                    label.append(el('strong', entry[name]), el('p', provider + 'ID ' + entry[id]));
                    if (project && entry.proxy_registry_id) {
                        label.append(el('p', 'Proxy registry ID ' + entry.proxy_registry_id));
                    }
                    row.append(label);
                }
                if (group) roleField(row, entry, false, setup, 'Group role');
                else if (!project) roleField(row, entry, systemAdmin, writable);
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
                if (project && principals) robotField(row, entry, original, setup, idField);
                list.append(row);
            }
        }
        render();
    }

    const eligibility = 'Use private projects owned by a system administrator. ' +
        (proxies ? 'For proxy caches, enter the existing upstream registry ID. Leave it blank for hosted projects. ' :
            'Proxy caches are unavailable. ') +
        (principals ? 'Existing grants must match the assigned roles. Remove project robots before blocking them or releasing a project.' :
            'Only projects without other members or robots qualify.');
    roster('project', draft.projects, setup ? eligibility : 'The combined quotas must fit within the storage budget.',
        {name:'', project_id:'', quota_gib:''});
    roster('member', draft.members, (setup ? 'Enter the username and ID of an active, non-system account. ' : '') +
        'Administrators can manage quotas and non-admin roles. They receive project admin rights across the organization. ' +
        'Choose “No access” to approve a user without granting a role.',
        {username:'', user_id:'', role:'none'});
    if (principals) {
        roster('group', draft.groups ?? [], (setup ?
            'Find a group by its exact Harbor name or enter its ID and provider manually. ' : 'System administrators manage group access. ') +
            'Group roles apply to all projects. Other grants can still give a user access.',
            {group_name:'', group_id:'', group_type:'', role:'none'});
    }
    allocation();
    if (!writable) return;

    const controls = el('div', '', 'cp-buttons');
    controls.append(save);
    if (setup && original) {
        controls.append(action('Delete organization', () => {
            const {name, revision} = original;
            review(box, 'Delete ' + name + '?', 'This revokes managed memberships and discards any edits. ' +
                (original.projects.some(p => p.allow_project_robots) ? 'Remove project robots before deleting this organization. ' : '') +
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
        if (setup && principals) warning += principalChanges(organization, original);
        const caches = projects.filter(p => p.proxy_registry_id);
        if (caches.length) {
            if (setup && caches.some(p => !original?.projects.some(o => o.project_id === p.project_id))) {
                warning += ' Proxy caches · ' + caches.map(p => p.name + ' (registry ' + p.proxy_registry_id + ')').join(', ') +
                    '. The upstream URL and repository filters stay locked until each project is released.';
            }
            if (current.require_cosign || current.block_severity) {
                warning += ' Only cached images that pass these requirements can be pulled through a proxy cache.';
            }
        }
        review(box, 'Save ' + name + '?',
            'Apply a ' + budget_gib + ' GiB budget across ' + count(projects, 'project') +
            ' for ' + count(members, 'member') + ' (' + count(admins, 'administrator') + ')' +
            (organization.groups?.length ? ' and ' + count(organization.groups, 'group') : '') + '.',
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
            try {
                policyValues(original?.policy);
                if (original?.groups !== undefined) groupValues(original.groups);
                for (const project of original?.projects || []) {
                    robotSetting(project);
                    savedRegistry(project);
                }
            } catch (error) { report(error.message, true); return; }
            body.replaceChildren();
            editor(body, original, view, request, () => {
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
                ' GiB allocated · ' + count(org.projects, 'project') + ' · ' + count(org.members, 'member') +
                (org.groups?.length ? ' · ' + count(org.groups, 'group') : '')));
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
