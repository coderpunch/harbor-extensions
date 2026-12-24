// SPDX-License-Identifier: Apache-2.0
import {adminEnabled, artifactLink, artifactURL, parsePolicy, portalFlags, readBookmarks, record, repository, viewPath} from './model.js';
import {action, el, input, review} from './ui.js';

const features = '/api/cp/v1/features';
const identity = '/api/cp/v1/identity';
const currentUser = '/api/v2.0/users/current';
const api = '/api/v2.0/projects';
const page = () => location.pathname + location.search;

async function request(path, signal, body) {
    const headers = new Headers({ Accept: 'application/json' });
    if (body) {
        // Core checks browser origin and Fetch Metadata. Mirror the upstream
        // Angular client when a legacy CSRF token is present in this browser.
        const token = localStorage.getItem('__csrf');
        if (token) headers.set('X-Harbor-CSRF-Token', token);
        headers.set('Content-Type', 'application/json');
    }
    const res = await fetch(path, {
        signal, cache: 'no-store', mode: 'same-origin', credentials: 'same-origin',
        redirect: 'error', headers, method: body ? 'POST' : 'GET',
        body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => null);
    if (!res.ok || !data) {
        const detail = typeof data?.error === 'string' ? data.error : data?.errors?.[0]?.message;
        const err = Error(typeof detail === 'string' ? detail.slice(0, 180) : 'Harbor did not return data (HTTP ' + res.status + ').');
        err.status = res.status;
        throw err;
    }
    return data;
}

function bookmarkView(box, user, get, run) {
    const key = 'coderpunch.bookmarks.v1.' + user.user_id;
    const list = el('ul'), matches = el('div');
    const href = viewPath(page());
    const repo = repository(href);
    const saved = readBookmarks(localStorage.getItem(key));
    box.append(el('h3', 'Bookmarks'), el('p', 'Saved locally for this account. Avoid sensitive data on shared devices.'));
    if (href) {
        const editor = el('div', '', 'cp-card');
        const label = input(editor, 'Name', 'e.g. Production images', 100);
        const tag = repo ? input(editor, 'Follow tag (optional)', 'e.g. stable', 128) : null;
        const filter = input(editor, 'Harbor API filter (optional)', repo ? 'tags=~stable' : 'name=~demo', 512);
        editor.append(action('Save current view', () => run(async () => {
            const item = record(label.value, href, tag?.value.trim(), filter.value.trim());
            if (saved.length >= 100) throw Error('Remove a bookmark before adding another.');
            persist([...saved, item]);
            label.value = filter.value = '';
            if (tag) tag.value = '';
        }), 'cp-primary'));
        box.append(editor);
    } else {
        box.append(el('p', 'Open Projects, a project, a repository or an artifact to save it.'));
    }
    box.append(list, matches);

    function persist(items) {
        localStorage.setItem(key, JSON.stringify(items));
        saved.splice(0, saved.length, ...items);
        render();
    }
    function render() {
        matches.replaceChildren();
        list.replaceChildren();
        for (const [index, item] of saved.entries()) {
            const row = el('li');
            const suffix = item.tag ? ' · ' + item.tag : item.filter ? ' · ' + item.filter : '';
            row.append(action(item.title + suffix, () => run(() => open(item)), 'cp-link'),
                action('Remove', () => run(() => persist(saved.filter((_, i) => i !== index)))));
            list.append(row);
        }
    }

    async function open(item) {
        if (!item.tag && !item.filter) return location.assign(item.href);
        const projectId = /^\/harbor\/projects\/(\d+)/.exec(item.href)?.[1];
        const target = repository(item.href);
        const project = projectId ? await get(api + '/' + projectId) : null;
        if (item.tag) {
            const data = await get(artifactURL(target, project.name, item.tag));
            return location.assign(artifactLink(target, data.digest));
        }
        const path = target ? artifactURL(target, project.name) :
            project ? api + '/' + encodeURIComponent(project.name) + '/repositories' : api;
        const rows = await get(path + '?' + new URLSearchParams({ q: item.filter, page_size: 100 }));
        const results = el('ul');
        matches.replaceChildren(el('h3', item.title), el('p', 'Showing up to 100 results · ' + rows.length + ' found'), results);
        for (const data of rows) {
            const entry = el('li');
            const anchor = el('a', data.digest || data.name);
            if (target) anchor.href = artifactLink(target, data.digest);
            else if (project) anchor.href = '/harbor/projects/' + projectId + '/repositories/' +
                encodeURIComponent(data.name.slice(project.name.length + 1)) + '/artifacts-tab';
            else if (Number.isSafeInteger(data.project_id)) anchor.href = '/harbor/projects/' + data.project_id + '/summary';
            entry.append(anchor);
            results.append(entry);
        }
    }
    render();
}

async function identityView(box, get, run, administration) {
    // Fetch the revision first so any intervening edit causes a conflict,
    // even if it occurred while Core was reading the current bindings.
    const state = administration ? await get(features).catch(() => null) : null;
    const data = await get(identity);
    const live = state?.writable === true && typeof state.revision === 'string' && state.revision &&
        data.mounted === true && state.features?.some(item => item.key === 'exchange' && item.configured === true);
    const cfg = data.config;
    const list = el('ul');
    box.append(el('h3', 'Federated accounts'), el('p', data.enabled ? 'Federation enabled' : 'Federation disabled'), list);
    box.append(el('h3', live ? 'Account bindings' : 'GitOps configuration'),
        el('p', live ? 'Save live changes only for trusted issuers and audiences. Deploy new trust settings through GitOps.' :
            'Validate and download the draft, then apply it through GitOps and restart Core. Editing here leaves live access unchanged.'));
    const editor = input(box, 'Bindings JSON · public CA certificates only', '', 1048576, 'textarea');
    editor.rows = 13;
    const format = value => JSON.stringify(value, null, 2);
    editor.value = format(cfg);
    const byAccount = binding => binding.username + '/' + binding.robot_id;
    const toggles = new Map();
    for (const binding of cfg.bindings || []) {
        const row = el('li'), controls = el('div', '', 'cp-buttons');
        const label = el('label', 'Pause in draft', 'cp-check');
        const pause = el('input');
        pause.type = 'checkbox';
        pause.checked = binding.disabled === true;
        const key = byAccount(binding);
        toggles.set(key, pause);
        pause.addEventListener('change', () => run(() => {
            const draft = parsePolicy(editor.value);
            const item = draft.bindings.find(b => byAccount(b) === key);
            if (!item) throw Error('Review the updated account in the editor.');
            item.disabled = pause.checked;
            editor.value = format(draft);
            return 'Draft updated. Save or deploy the bindings for this change to take effect.';
        }));
        label.prepend(pause);
        controls.append(label, action('Test keys', () => run(async () => {
            const result = await get(identity, {username:binding.username});
            if (!result.valid) throw Error('No usable issuer keys.');
            return 'Verified ' + result.usable_keys + ' issuer keys for ' + binding.username;
        })));
        row.append(el('span', binding.username + ' / ' + binding.robot_name + (binding.disabled ? ' · Paused' : '')), controls);
        list.append(row);
    }
    editor.addEventListener('input', () => {
        let draft;
        try { draft = new Map(parsePolicy(editor.value).bindings.map(item => [byAccount(item), item])); }
        catch { draft = new Map(); }
        for (const [key, pause] of toggles) {
            pause.disabled = !draft.has(key);
            pause.checked = draft.get(key)?.disabled === true;
        }
    });
    const project = input(box, 'Project ID for robot lookup', 'e.g. 27', 18);
    project.value = /^\/harbor\/projects\/(\d+)/.exec(location.pathname)?.[1] || '';
    const toolbar = el('div', '', 'cp-buttons');
    const choices = el('ul');
    box.append(toolbar, choices);

    async function validate(download) {
        const source = editor.value;
        const config = parsePolicy(source);
        const result = await get(identity, { config });
        if (!result.valid || source !== editor.value) throw Error('Validate the current draft again.');
        if (!download) return 'Core accepted the configuration. Issuer connectivity is checked separately.';
        // Only an explicit download persists the validated policy.
        const anchor = el('a');
        anchor.href = URL.createObjectURL(new Blob([format(config) + '\n'], { type: 'application/json' }));
        anchor.download = 'bindings.json';
        anchor.click();
        setTimeout(() => URL.revokeObjectURL(anchor.href), 30000);
        return 'Downloaded bindings.json for review. Roll it out through GitOps.';
    }

    async function reloadBindings(message) {
        box.replaceChildren();
        await identityView(box, get, run, administration);
        return message;
    }

    async function saveBindings() {
        const source = editor.value;
        const bindings = parsePolicy(source);
        const result = await get(identity, {override:bindings});
        if (!result.valid || source !== editor.value) throw Error('Validate the current draft again.');
        review(box, 'Replace live bindings?',
            'These changes affect registry access. Review the robot IDs, subjects, claims and static login restrictions before continuing.',
            () => run(async () => {
                if (source !== editor.value) throw Error('Validate the current draft again.');
                try {
                    await get(features, {revision:state.revision, action:'bindings', bindings});
                } catch (err) {
                    if (err.status !== 409) throw err;
                    return reloadBindings('Settings changed. The draft was discarded. Review current bindings and reapply your edits.');
                }
                return reloadBindings('Live bindings saved. Review the current accounts and test issuer keys.');
            }));
    }

    function add(robot) {
        const current = parsePolicy(editor.value);
        current.bindings.push({
            username: 'wi-' + robot.id, issuer: '', jwks_url: '', subject: '', audience: location.origin,
            robot_id: robot.id, robot_name: robot.name, federated_only: true,
        });
        editor.value = format(current);
        choices.replaceChildren();
        editor.focus();
        editor.scrollTop = editor.scrollHeight;
        return 'Fill in the issuer, key URL, exact subject and claim rules. Review the static login restriction before rollout.';
    }

    async function discover(index = 1) {
        if (!/^[1-9]\d*$/.test(project.value)) throw Error('Enter a project ID or open a project first.');
        const q = 'Level=project,ProjectID=' + project.value;
        const robots = await get('/api/v2.0/robots?' + new URLSearchParams({q, page_size: 20, page: index}));
        choices.replaceChildren();
        for (const robot of robots) {
            if (robot.level !== 'project' || robot.disable || robot.disabled ||
                robot.editable === false || (robot.expires_at > 0 && robot.expires_at * 1000 <= Date.now())) continue;
            const row = el('li');
            row.append(el('span', robot.name + ' · #' + robot.id), action('Add binding', () => run(() => add(robot))));
            choices.append(row);
        }
        if (!choices.children.length) choices.append(el('li', 'No available project robots on this page.'));
        if (index > 1) choices.append(action('Previous', () => run(() => discover(index - 1))));
        if (robots.length === 20) choices.append(action('Next', () => run(() => discover(index + 1))));
    }

    toolbar.append(action('Find robots', () => run(() => discover())),
        action('Validate', () => run(() => validate(false))),
        action('Validate and download', () => run(() => validate(true)), live ? '' : 'cp-primary'));
    if (live) toolbar.append(action('Save live bindings', () => run(saveBindings), 'cp-primary'));
}

function panel(flags, closePanel) {
    // Isolate dialog controls from Clarity's global typography and theme rules.
    const host = el('div');
    const shadow = host.attachShadow({mode: 'open'});
    const style = el('link');
    style.rel = 'stylesheet';
    style.href = '/cp/panel.css';
    const dialog = el('dialog', '', 'cp-dialog');
    dialog.dataset.theme = document.body.getAttribute('cds-theme') || 'light';
    dialog.setAttribute('aria-label', 'Registry tools');
    const header = el('header'), body = el('section'), status = el('p', '', 'cp-status');
    status.setAttribute('role', 'status');
    const controller = new AbortController();
    const get = (path, value) => request(path, controller.signal, value);
    const run = async task => {
        if (body.inert) return;
        try {
            body.inert = true;
            status.textContent = 'Loading…';
            const result = await task();
            status.textContent = typeof result === 'string' ? result : '';
        } catch (err) {
            status.textContent = err.message;
        } finally {
            body.inert = false;
        }
    };
    header.append(el('h2', 'Registry tools'), action('Close', () => dialog.close()));
    dialog.append(header, body, status);
    dialog.addEventListener('close', () => {
        controller.abort();
        host.remove();
        closePanel();
    }, {once: true});
    shadow.append(style, dialog);
    document.body.append(host);
    dialog.showModal();
    run(async () => {
        const user = await get(currentUser);
        if (!Number.isSafeInteger(user.user_id) || user.user_id <= 0) throw Error('Sign in to use registry tools.');
        const views = [];
        const add = (name, load) => views.push({name, load, content:el('div')});
        if (flags.bookmarks === true) {
            add('Bookmarks', box => {
                try { bookmarkView(box, user, get, run); }
                catch { box.append(el('p', 'Browser storage is unavailable. Bookmarks are disabled.')); }
            });
        }
        if (adminEnabled(flags, user, 'workloadIdentity')) {
            add('Workload identity', box => identityView(box, get, run, flags.administration === true));
        }
        if (adminEnabled(flags, user, 'administration')) {
            add('Features', async box => {
                const {administration} = await import('./administration.js');
                await administration(box, get, run);
            });
        }
        if (!views.length) return 'These tools are available to registry administrators.';
        const tabs = el('nav');
        const show = async view => {
            dialog.dataset.view = view.name;
            for (const item of views) {
                item.content.hidden = item !== view;
                item.tab.setAttribute('aria-pressed', String(item === view));
            }
            body.scrollTop = 0;
            if (!view.loaded) {
                view.content.replaceChildren();
                await view.load(view.content);
                view.loaded = true;
            }
        };
        if (views.length > 1) body.append(tabs);
        for (const view of views) {
            view.tab = action(view.name, () => run(() => show(view)));
            tabs.append(view.tab);
            view.content.hidden = true;
            body.append(view.content);
        }
        await show(views[0]);
    });
    return dialog;
}

async function init() {
    const local = await request('/cp/features.json');
    const flags = portalFlags(local, local.administration === true
        ? await request('/api/cp/v1/portal').catch(() => null) : null);
    if (flags.branding === true) {
        const settings = await request('/setting.json').catch(() => null);
        const title = settings?.product?.name;
        if (typeof title === 'string' && title.trim()) document.title = title;
    }
    if (flags.bookmarks !== true && flags.workloadIdentity !== true && flags.administration !== true) return;
    let modal, account, name;
    const trigger = action('Registry tools', () => {
        if (!modal) modal = panel(flags, () => { modal = null; });
    }, 'cp-trigger');
    const sync = () => {
        const current = document.querySelector('clr-header .header-actions button.nav-text');
        if (account !== current || name !== current?.textContent) {
            modal?.close();
            trigger.remove();
            account = current;
            name = current?.textContent;
        }
        if (current && !trigger.isConnected) current.closest('.header-actions').prepend(trigger);
    };
    sync();
    new MutationObserver(sync).observe(document.querySelector('harbor-app') || document.body, {childList:true, characterData:true, subtree:true});
}

// The upstream portal must remain usable if the optional assets are missing.
init().catch(() => console.warn('Registry tools unavailable. Check the Portal extension settings.'));
