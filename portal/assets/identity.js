// SPDX-License-Identifier: Apache-2.0
import {parsePolicy} from './model.js';
import {action, el, input, review} from './ui.js';

const size = text => new TextEncoder().encode(text).length;
const format = value => JSON.stringify(value, null, 2);
const type = (parent, name, value, example, max = 1024) => {
    const node = input(parent, name, example, max);
    if (typeof value === 'string' && /[\r\n]/.test(value)) throw Error('Use the JSON editor to review multiline settings.');
    node.value = value ?? '';
    return node;
};

function required(value, name, limit) {
    if (typeof value !== 'string' || !value || value.trim() !== value || /\p{Cc}/u.test(value) || size(value) > limit) {
        throw Error('Enter a nonblank ' + name + ' without surrounding spaces or control characters, up to ' + limit + ' UTF-8 bytes.');
    }
    return value;
}

export function claimMap(entries, paths) {
    if (entries.length > 32) throw Error('Use at most 32 rules per set.');
    const claims = new Map();
    for (const [key, value] of entries) {
        required(key, 'claim name', 256);
        required(value, 'claim value', 1024);
        if (paths && key.startsWith('/') && /~(?![01])/.test(key)) {
            throw Error('Use ~0 for a tilde and ~1 for a slash inside a JSON Pointer field.');
        }
        if (claims.has(key)) throw Error('Use each claim name once per set.');
        claims.set(key, value);
    }
    return Object.fromEntries(claims);
}

export function projectID(text) {
    if (typeof text !== 'string' || !/^[1-9]\d*$/.test(text) || !Number.isSafeInteger(Number(text))) {
        throw Error('Enter a positive numeric project ID.');
    }
    return Number(text);
}

// Do not echo server-side bindings back to the delegated endpoint. Project
// ID, account identity and issuer restrictions are controlled by Core.
export function projectUpdate(revision, binding, subject, entries, disabled) {
    if (typeof revision !== 'string' || !revision || typeof binding?.username !== 'string' ||
        !binding.username || typeof disabled !== 'boolean') throw Error('Reload the project and select a binding.');
    const change = {revision, username:binding.username, subject:required(subject, 'subject', 1024),
        claims:claimMap(entries, binding.claim_paths === true), disabled};
    if (size(JSON.stringify(change)) > 65536) throw Error('Reduce the size of the claim rules.');
    return change;
}

// Restrict offline material to Core's public JWK fields before a
// validation request can leave the browser. Core checks the actual keys.
const jwkFields = new Set(['kty','n','e','crv','x','y','kid','use','alg','x5c','x5t','x5t#S256','key_ops']);

function publicKeys(set, algorithm) {
    const invalid = () => { throw Error('Use only a public JWKS with RSA or EC verification keys. Keep private and symmetric keys out of the draft.'); };
    if (!Array.isArray(set?.keys) || !set.keys.length || set.keys.length > 32 || Object.keys(set).length !== 1) invalid();
    const ids = new Set();
    for (const key of set.keys) {
        if (!['RSA','EC'].includes(key?.kty) || Object.keys(key).some(field => !jwkFields.has(field))) invalid();
        if (key.key_ops && (!Array.isArray(key.key_ops) || key.key_ops.length !== 1 || key.key_ops[0] !== 'verify')) invalid();
        if ((key.use && key.use !== 'sig') || (key.alg && key.alg !== algorithm) ||
            (key.kty === 'RSA' ? algorithm !== 'RS256' : algorithm !== 'ES256')) {
            throw Error('Each public key must support the selected signing algorithm.');
        }
        if (set.keys.length > 1 && (typeof key.kid !== 'string' || !key.kid.trim() || ids.has(key.kid))) {
            throw Error('Use a distinct nonempty kid for each verification key during rotation.');
        }
        ids.add(key.kid);
    }
    return set;
}

// Apply the same guard when an administrator pastes a complete raw policy.
// Keep parser errors generic so malformed key material never enters the UI log.
export function identityDraft(raw) {
    let config;
    try { config = parsePolicy(raw); }
    catch { throw Error('Check the bindings JSON. Use public keys and certificates only, up to 1 MiB.'); }
    if (size(raw) > 1048576) throw Error('Keep the bindings JSON under 1 MiB.');
    for (const binding of config.bindings) {
        if (binding?.jwks_keys !== undefined) publicKeys(binding.jwks_keys, binding.signing_algorithm || 'RS256');
    }
    return config;
}

function checkbox(parent, label, checked) {
    const row = el('label', label, 'cp-check'), field = el('input');
    field.type = 'checkbox';
    field.checked = checked === true;
    row.prepend(field);
    parent.append(row);
    return field;
}

function select(parent, label, options, initial) {
    const row = el('label', label), field = el('select');
    for (const [value, name] of options) {
        const option = el('option', name);
        option.value = value;
        field.append(option);
    }
    field.value = initial;
    row.append(field);
    parent.append(row);
    return field;
}

function rules(parent, title, values) {
    const list = el('div'), rows = [];
    const add = (key, value) => {
        const row = el('div', '', 'cp-claim');
        const name = type(row, title + ' name', key, 'e.g. repository', 256);
        const expected = type(row, 'Required value', value, 'e.g. acme/build');
        const remove = action('Remove rule', () => {
            const at = rows.indexOf(fields);
            rows.splice(at, 1);
            row.remove();
            (rows[at]?.name ?? button).focus();
        });
        const fields = {name, expected};
        rows.push(fields);
        row.append(remove);
        list.append(row);
        return name;
    };
    const button = action('Add ' + title.toLowerCase(), () => add('', '').focus());
    for (const [key, value] of Object.entries(values ?? {})) add(key, value);
    parent.append(list, button);
    return () => rows.map(row => [row.name.value, row.expected.value]);
}

const pathHelp = 'Use /team/name for a nested claim. A required value can match one string in an array. All rules must match.';

function identityLabel(binding) {
    return binding.username + ' · ' + binding.robot_name + ' (#' + binding.robot_id + ')';
}

function projectEditor(box, binding, revision, writable, submit) {
    const info = el('div', '', 'cp-card');
    const summary = el('dl');
    const field = (name, value) => summary.append(el('dt', name), el('dd', value));
    field('Issuer', binding.issuer);
    field('Audience', binding.audience);
    field('Access', binding.api_access ? 'Registry and REST API' : 'Registry only');
    field('Claim matching', binding.claim_paths ? pathHelp : 'Exact values of top-level string claims.');
    const inherited = Object.entries(binding.issuer_claims ?? {});
    for (const [key, value] of inherited) field('Inherited · ' + key, value);
    info.append(el('strong', identityLabel(binding)), summary);
    box.replaceChildren(info);
    if (!writable) {
        field('Subject', binding.subject);
        field('Status', binding.disabled ? 'Paused' : 'Active');
        for (const [key, value] of Object.entries(binding.claims ?? {})) field('Robot claim · ' + key, value);
        return;
    }
    const subject = type(box, 'Exact subject', binding.subject, 'Token subject');
    box.append(el('h3', 'Robot claims'), el('p', 'These conditions apply in addition to inherited rules. Removing a condition can let more workloads sign in.'));
    const read = rules(box, 'Robot claim', binding.claims);
    const paused = checkbox(box, 'Pause this binding', binding.disabled);
    box.append(action('Review changes', () => submit(() => projectUpdate(revision, binding, subject.value, read(), paused.checked)), 'cp-primary'));
}

// The project tab never fetches the global issuer configuration or the admin
// control plane, even when the caller turns out to lack project permissions.
export function projectIdentity(box, get, run) {
    box.className = 'cp-identity';
    box.append(el('h3', 'Project robots'),
        el('p', 'Manage delegated workload bindings for one project. Core checks your project permissions on each request.'));
    const field = type(box, 'Project ID', /^\/harbor\/projects\/(\d+)(?:\/|$)/.exec(location.pathname)?.[1], 'Project number', 16);
    field.inputMode = 'numeric';
    const content = el('div');
    field.addEventListener('input', () => content.replaceChildren());
    box.append(action('Load project robots', () => run(() => load())), content);

    async function load() {
        content.replaceChildren();
        const id = projectID(field.value);
        const path = '/api/cp/v1/project-identity?project_id=' + id;
        let state;
        try { state = await get(path); }
        catch (err) {
            if (err.status === 404) throw Error('Project delegation is unavailable. Ask an administrator to check feature management and workload identity.');
            throw err;
        }
        if (state.project_id !== id || !Array.isArray(state.bindings) || String(id) !== field.value) {
            throw Error('Unable to verify this project. Reload its bindings.');
        }
        if (!state.bindings.length) return 'There are no delegated workload bindings in this project.';
        if (state.writable !== true) content.append(el('p', 'Read only. Changes are unavailable.'));
        const editor = el('div');
        const list = el('ul');
        for (const binding of state.bindings) {
            const row = el('li');
            const button = action(state.writable === true ? 'Edit binding' : 'View binding', () => run(() => {
                projectEditor(editor, binding, state.revision, state.writable === true, read => run(() => confirm(binding, read)));
                editor.scrollIntoView({block:'nearest'});
            }));
            row.append(el('span', identityLabel(binding) + (binding.disabled ? ' · Paused' : '')), button);
            list.append(row);
        }
        content.append(list, editor);

        function confirm(binding, read) {
            const change = read();
            const relaxed = Object.keys(binding.claims ?? {}).filter(key => change.claims[key] !== binding.claims[key]);
            const count = Object.keys(change.claims).length;
            const reason = change.disabled
                ? 'This blocks new sign-ins through this binding. Previously issued registry tokens can remain valid until expiry.'
                : 'Subject “' + change.subject + '” will have ' + (count === 1 ? 'one robot rule' : count + ' robot rules') +
                  '. Every inherited condition still applies.';
            const warnings = [];
            if (binding.subject !== change.subject) {
                warnings.push('The subject changes from “' + binding.subject + '” to “' + change.subject + '”.');
            }
            if (relaxed.length) warnings.push('Check for broader access after removing or changing ' +
                relaxed.map(key => '“' + key + '”').join(', ') + '.');
            if (binding.disabled && !change.disabled) warnings.push('This resumes sign-in through the binding.');
            if (binding.api_access && !change.disabled) warnings.push('This account can use the Harbor REST API.');
            review(box, change.disabled && !binding.disabled ? 'Pause this binding?' : 'Update workload access?',
                'Project ' + id + ' · ' + identityLabel(binding) + '. ' + reason,
                () => run(() => save(read, change)), warnings.join(' '));
        }

        async function save(read, change) {
            if (String(id) !== field.value || !content.contains(editor) || JSON.stringify(read()) !== JSON.stringify(change)) {
                throw Error('The draft changed. Review the current values again.');
            }
            try {
                await get(path, change);
            } catch (err) {
                if (err.status === 409) {
                    await load();
                    return 'The policy changed. Review the latest bindings and reapply your edits.';
                }
                if ([401,403,404].includes(err.status)) content.replaceChildren();
                throw err;
            }
            try { await load(); }
            catch { return 'Binding saved. Reload the project to verify the new settings.'; }
            return 'Binding saved. Check the workload with a new token.';
        }
    }
}

// Switch key sources atomically. In particular a draft with pasted public
// keys must never silently keep using the previous network address.
export function trustDraft(binding, changes) {
    const next = {...binding};
    const {source, value, algorithm, delegate, subject, issuer, audience, paths, rules, inherited} = changes;
    delete next.jwks_url;
    delete next.discovery_url;
    delete next.jwks_keys;
    delete next.delegate_project_id;
    if (source === 'jwks_keys') {
        let parsed;
        try { parsed = JSON.parse(value); }
        catch { throw Error('Paste the complete public JWKS as a JSON object.'); }
        next.jwks_keys = publicKeys(parsed, algorithm);
        delete next.ca_bundle;
    } else if (source === 'jwks_url' || source === 'discovery_url') {
        next[source] = required(value, 'key source URL', 4096);
        if (source === 'discovery_url' && value !== discoveryURL(issuer)) {
            throw Error('Use the issuer URL followed by /.well-known/openid-configuration.');
        }
    } else throw Error('Select a key source.');
    next.issuer = required(issuer, 'issuer URL', 4096);
    next.audience = required(audience, 'audience', 1024);
    next.subject = required(subject, 'subject', 1024);
    next.signing_algorithm = algorithm;
    next.claim_paths = paths;
    next.claims = claimMap(rules, paths);
    next.issuer_claims = claimMap(inherited, paths);
    if (delegate) {
        if (binding.level === 'system' || binding.federated_only !== true) {
            throw Error('Delegation requires a federated-only project robot.');
        }
        next.delegate_project_id = projectID(delegate);
    }
    return next;
}

function discoveryURL(issuer) {
    return issuer.replace(/\/$/, '') + '/.well-known/openid-configuration';
}

function trustForm(parent, binding, apply, close) {
    const box = el('div', '', 'cp-card');
    box.append(el('h3', identityLabel(binding)),
        el('p', 'New issuer trust and delegation must be deployed through GitOps. Only enter public verification material.'));
    const issuer = type(box, 'Issuer URL', binding.issuer, 'https://issuer.example.org', 4096);
    const audience = type(box, 'Audience', binding.audience, 'Dedicated workload audience');
    const subject = type(box, 'Exact subject', binding.subject, 'Token subject');
    const algorithm = select(box, 'Signing algorithm', [['RS256','RS256'], ['ES256','ES256']], binding.signing_algorithm || 'RS256');
    const source = select(box, 'Key source', [
        ['jwks_url','Public JWKS URL'], ['discovery_url','OIDC discovery URL'], ['jwks_keys','Offline public JWKS'],
    ], binding.jwks_keys ? 'jwks_keys' : binding.discovery_url ? 'discovery_url' : 'jwks_url');
    const origin = el('div');
    box.append(origin);
    let key, previous;
    const values = new Map();
    const update = () => {
        if (previous) values.set(previous, key.value);
        previous = source.value;
        origin.replaceChildren();
        if (source.value === 'jwks_keys') {
            key = input(origin, 'Public JWKS', '{"keys":[…]}', 1048576, 'textarea');
            if (binding.jwks_keys) key.value = format(binding.jwks_keys);
            origin.append(el('p', 'Rotate the public keys manually. Offline mode removes the URL and any custom CA bundle from this binding.'));
        } else {
            const discovery = source.value === 'discovery_url';
            key = type(origin, discovery ? 'Discovery URL' : 'JWKS URL', binding[source.value] ||
                (discovery && issuer.value ? discoveryURL(issuer.value) : ''),
                discovery ? 'https://issuer.example.org/.well-known/openid-configuration' : 'https://issuer.example.org/keys', 4096);
            if (discovery) origin.append(el('p', 'The discovery document and JWKS must use the same HTTPS origin as the issuer.'));
        }
        if (values.has(previous)) key.value = values.get(previous);
    };
    update();
    source.addEventListener('change', update);
    const paths = checkbox(box, 'Match nested claims and string arrays', binding.claim_paths);
    box.append(el('p', pathHelp), el('h3', 'Issuer restrictions'),
        el('p', 'Use the same issuer rules and claim matching for every binding with this issuer and audience. Project delegates cannot edit them.'));
    const inherited = rules(box, 'Issuer claim', binding.issuer_claims);
    box.append(el('h3', 'Robot restrictions'));
    const robot = rules(box, 'Robot claim', binding.claims);
    let project;
    if (binding.level !== 'system' && binding.federated_only === true) {
        box.append(el('h3', 'Delegate changes'),
            el('p', 'Allow authorized project users to replace the subject and robot claims or pause the binding. Leave blank for administrator control.'));
        project = type(box, 'Delegated project ID', binding.delegate_project_id, 'Optional project number', 16);
        project.inputMode = 'numeric';
    }
    const actions = el('div', '', 'cp-buttons');
    actions.append(action('Cancel', close), action('Apply to draft', () => apply(() => trustDraft(binding, {
        issuer:issuer.value, audience:audience.value, subject:subject.value, algorithm:algorithm.value,
        source:source.value, value:key.value, paths:paths.checked, inherited:inherited(), rules:robot(), delegate:project?.value,
    })), 'cp-primary'));
    box.append(actions);
    parent.replaceChildren(box);
    issuer.focus();
}

// Re-read the JSON only on explicit action. Retain unrelated bindings and
// deployment settings, and fail closed if the JSON changed during editing.
export function trustEditor(box, editor, toolbar, run) {
    const detail = el('div', '', 'cp-identity');
    const close = () => detail.replaceChildren();
    const open = () => {
        const source = editor.value, draft = identityDraft(source);
        const save = (index, read) => run(() => {
            if (source !== editor.value) throw Error('The JSON changed. Reopen the binding before editing.');
            draft.bindings[index] = read();
            const text = format(draft);
            identityDraft(text);
            editor.value = text;
            editor.dispatchEvent(new Event('input'));
            close();
            return 'Draft updated. Validate the complete configuration before deployment.';
        });
        close();
        if (!draft.bindings.length) throw Error('Add a binding to the draft first.');
        detail.append(el('h3', 'Choose a draft binding'));
        const choices = el('ul');
        draft.bindings.forEach((binding, index) => {
            const item = el('li');
            item.append(el('span', identityLabel(binding)), action('Edit trust', () => run(() =>
                trustForm(detail, binding, read => save(index, read), close))));
            choices.append(item);
        });
        detail.append(choices, action('Cancel', close));
        detail.scrollIntoView({block:'nearest'});
    };
    toolbar.append(action('Issuer and claims', () => run(open)));
    box.append(detail);
}
