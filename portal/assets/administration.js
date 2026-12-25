// SPDX-License-Identifier: Apache-2.0
import {action, el, input, review} from './ui.js';
import {cronExpression, projectLinks, refreshSeconds, themeFields, themeOverrides} from './model.js';
import {verifiedManifest} from './transfers.js';

const endpoint = '/api/cp/v1/features';
const group = () => el('div', '', 'cp-buttons');
const row = () => el('div', '', 'cp-row');
const card = () => el('div', '', 'cp-card');
const pill = (label, active) => el('span', label, active ? 'cp-pill cp-on' : 'cp-pill');

function switchControl(name, enabled, change) {
    const control = action(enabled ? 'On' : 'Off', change, 'cp-switch');
    control.setAttribute('role', 'switch');
    control.setAttribute('aria-checked', String(enabled));
    control.setAttribute('aria-label', name);
    return control;
}

function modules(box, state, confirm) {
    box.append(el('p', 'Changes apply to the registry. Reload Portal pages to pick up new display settings.'));
    for (const item of state.features) {
        const line = row(), text = el('div');
        text.append(el('strong', item.title), el('p', item.description));
        const enabled = item.enabled === true;
        if (state.writable === true && item.managed === true && (enabled || item.configured === true)) {
            const verb = enabled ? 'Disable' : 'Enable';
            line.append(text, switchControl(item.title, enabled, () => confirm(
                verb + ' ' + item.title + '?', item.description,
                {action:'toggle', key:item.key, enabled:!enabled}
            )));
        } else {
            if (!item.managed) text.append(el('small', 'Managed by deployment'));
            line.append(text, pill(enabled ? 'On' : item.configured ? 'Off' : 'Unconfigured', enabled));
        }
        box.append(line);
    }
}

function links(box, state, confirm, run, changed) {
    const list = el('div'), toolbar = group();
    const editable = state.writable === true;
    const sources = Object.entries(state.links?.projects || {});
    const active = state.features.some(item => item.key === 'links' && item.enabled === true);
    box.append(el('p', 'Pulls look in the source first, then each authorized destination in order. Writes stay in the source.'),
        pill(active ? 'Lookup enabled' : 'Lookup disabled', active), list);
    if (!sources.length && !editable) list.append(el('p', 'No linked projects.'));

    function source(name, targets) {
        if (!editable) {
            const summary = row();
            summary.append(el('strong', name), el('span', targets.map((value, i) => (i+1) + '. ' + value).join(' · ')));
            list.append(summary);
            return;
        }
        const entry = card(), top = row(), ranks = el('div');
        const from = input(top, 'Source project', 'delivery', 255);
        from.value = name;
        top.append(action('Remove source', () => { entry.remove(); changed(); }));
        const more = action('Add destination', () => { add(''); changed(); });
        const order = () => {
            const items = [...ranks.children];
            items.forEach((item, index) => {
                const title = 'Destination ' + (index + 1);
                item.querySelector('span').textContent = String(index + 1);
                item.querySelector('input').setAttribute('aria-label', title);
                const [up, down, remove] = item.querySelectorAll('button');
                up.disabled = index === 0;
                down.disabled = index === items.length - 1;
                up.setAttribute('aria-label', 'Move ' + title + ' up');
                down.setAttribute('aria-label', 'Move ' + title + ' down');
                remove.setAttribute('aria-label', 'Remove ' + title);
            });
            more.disabled = items.length >= 16;
        };
        function add(value) {
            const rank = group(), field = el('input');
            field.value = value;
            field.maxLength = 255;
            field.autocomplete = 'off';
            field.placeholder = 'Destination project';
            rank.append(el('span'), field,
                action('', () => { rank.previousElementSibling.before(rank); order(); changed(); }, 'cp-up'),
                action('', () => { rank.nextElementSibling.after(rank); order(); changed(); }, 'cp-down'),
                action('×', () => { rank.remove(); order(); changed(); }));
            ranks.append(rank);
            order();
        }
        entry.append(top, el('strong', 'Destinations in pull order'), ranks, more);
        list.append(entry);
        targets.forEach(add);
    }
    for (const [name, targets] of sources) source(name, targets);
    if (!editable) return;
    toolbar.append(action('Add source', () => { source('', ['']); changed(); }),
        action('Save links', () => run(() => {
            const links = projectLinks([...list.children].map(entry => {
                const [source, ...targets] = [...entry.querySelectorAll('input')].map(field => field.value);
                return [source, targets];
            }));
            const count = Object.keys(links.projects).length;
            confirm(count ? 'Replace project links?' : 'Remove all project links?',
                count ? 'Saving enables linked lookup and replaces every mapping. Changing the order can change which artifact a tag resolves to.' :
                    'This clears every mapping and disables linked lookup.',
                {action:'links', links});
        }), 'cp-primary'));
    box.append(toolbar);
}

function showManifest(entry, {digest, files, bytes, licenses}) {
    const count = files.length + (files.length === 1 ? ' file' : ' files') + ' · ' + bytes + ' bytes';
    const details = el('details', '', 'cp-manifest');
    details.append(el('summary', 'Review ' + count));
    // A profile can contain thousands of files. Build the complete list when
    // requested and preserve literal whitespace in paths.
    details.addEventListener('toggle', () => {
        if (!details.open || details.querySelector('ul')) return;
        const rows = el('ul');
        for (const file of files) {
            const item = el('li');
            item.append(el('strong', file.path), el('span', file.size + ' bytes'), el('code', file.object));
            rows.append(item);
        }
        details.append(rows);
    });
    entry.append(el('p', 'Licenses · ' + licenses.join(', ')), el('p', 'Manifest · ' + digest), details);
    return count + '. Manifest · ' + digest + '. ';
}

async function transfers(box, state, confirm, run) {
    if (!state.profiles?.length) {
        box.append(el('p', 'No transfer profiles. Configure SFTP or model sync in the deployment.'));
        return;
    }
    box.append(el('p', 'Review the mounted profile before starting a transfer. Refresh to check for changes and job status.'));
    for (const profile of state.profiles) {
        const {name, kind, status, schedule, job_id, schedule_status, schedule_id} = profile;
        const entry = card(), heading = row(), actions = group();
        const retired = kind === 'retired';
        const running = ['Pending', 'Running'].includes(status);
        const type = kind === 'sftp' ? 'SFTP' : kind === 'model-sync' ? 'Model sync' : kind;
        const {preview, profileFingerprint} = profile;
        const manifest = kind === 'model-sync' ? await verifiedManifest(preview) : null;
        const reviewed = typeof profileFingerprint === 'string' && /^[a-f0-9]{64}$/.test(profileFingerprint) &&
            preview?.source && preview.destination && (kind === 'sftp' || manifest);
        const handle = typeof schedule_id === 'string' && /^[0-9a-f]{24}$/.test(schedule_id);
        const repair = handle && ['Missing','Stopped','Untracked'].includes(schedule_status);
        const unavailable = schedule_status === 'Unavailable' ||
            (handle ? !schedule_status : Boolean(schedule_id || schedule || schedule_status));
        let summary = '';
        heading.append(el('strong', name), pill(type));
        entry.append(heading);
        if (reviewed) {
            const source = (kind === 'model-sync' ? 'Hugging Face · ' : '') + preview.source;
            const pin = preview.revision || 'Current tag at execution time';
            entry.append(el('p', 'Source · ' + source), el('p', 'Revision · ' + pin),
                el('p', 'Destination · ' + preview.destination));
            summary = source + ' → ' + preview.destination + '. Revision · ' + pin + '. ';
            if (manifest) summary += showManifest(entry, manifest);
        } else if (kind === 'model-sync') {
            entry.append(el('p', 'Model preview unavailable or invalid. Verify the mounted manifest and open Portal over HTTPS before starting a transfer.', 'cp-notice'));
        } else if (!retired) {
            entry.append(el('p', 'Preview unavailable. Check the Core version and refresh before starting a transfer.', 'cp-notice'));
        }
        entry.append(el('p', 'Last manual job · ' + (status || 'None') + (job_id ? ' · ' + job_id : '')),
            el('p', schedule ? 'Recurring · ' + schedule + ' UTC' :
                (unavailable || schedule_id) ? 'Recurring schedule unknown' : 'No recurring schedule'));
        if (schedule_status || schedule_id) {
            entry.append(el('p', ['Schedule', schedule_status, schedule_id].filter(Boolean).join(' · ')));
        }
        if (profile.manual_profile_changed) {
            entry.append(el('p', 'The last manual job used a previous profile.', 'cp-notice'));
        }
        let policyNotice = '';
        if (repair) {
            if (schedule_status === 'Untracked') {
                policyNotice = 'Jobservice has an active policy without a matching saved schedule. It can still run.';
            } else if (profile.schedule_active === true) {
                policyNotice = 'The policy is active. Recurring transfers can still run despite the reported job status.';
            } else if (profile.schedule_active === false) {
                policyNotice = 'Jobservice found no active policy. Repair clears the saved schedule ID.';
            } else {
                policyNotice = 'The saved schedule needs repair. Its status alone cannot confirm that recurring runs have stopped.';
            }
            entry.append(el('p', policyNotice, 'cp-notice'));
        } else if (unavailable) {
            entry.append(el('p', 'Cannot verify the schedule. Check Jobservice and refresh before changing it.', 'cp-notice'));
        }
        if (profile.schedule_profile_changed) {
            entry.append(el('p', 'This schedule uses a previous profile. Review the current profile before scheduling again.', 'cp-notice'));
        }
        box.append(entry);
        if (state.writable !== true) continue;
        const change = (verb, op, explanation, extras = {}) =>
            confirm(verb + ' ' + name + '?', explanation, {action:op, profile:name, ...extras});
        if (reviewed) {
            const start = action('Run now', () => change('Run', 'run',
                summary + 'This transfer can publish data at the destination.', {profileFingerprint}), 'cp-primary');
            start.disabled = running || status === 'Unavailable';
            actions.append(start);
        }
        if (job_id && running) actions.append(action('Cancel job', () => change('Cancel the latest manual job for',
            'cancel', 'Request cancellation. Previously transferred data may remain.')));
        if (repair) actions.append(action('Repair schedule', () => change('Repair the schedule for', 'repair',
            policyNotice + ' ' + (profile.schedule_profile_changed ? 'This schedule uses a previous profile. ' : '') +
            'Check policy ' + schedule_id + ' in Jobservice. Remove the matching policy if present and clear any saved ID only after confirming its absence. Manual jobs continue.',
            {scheduleID:schedule_id})));
        else if (schedule_id && !unavailable) actions.append(action('Stop schedule', () => change('Stop the schedule for', 'stop',
            'Stop future recurring runs. This does not cancel a manual job.')));
        if (actions.childElementCount) entry.append(actions);
        if (retired) {
            entry.append(el('p', 'This profile was removed from the deployment.'));
            continue;
        }
        if (!reviewed || repair || unavailable) continue;
        if (schedule_id) {
            entry.append(el('p', 'Stop the current schedule before replacing it.'));
            continue;
        }
        const cron = input(entry, 'Recurring schedule in UTC', '0 30 2 * * *', 256);
        const buttons = group();
        buttons.append(action('Save schedule', () => run(() => {
            const schedule = cronExpression(cron.value);
            change('Schedule', 'schedule', summary + 'Run on the UTC cron schedule ' + schedule + '.', {schedule, profileFingerprint});
        })));
        entry.append(el('p', 'Seconds (0), minute, hour, day, month, weekday. Example for daily at 02:30 UTC is 0 30 2 * * *.'), buttons);
    }
}

// Fetch only validated, locally mounted images and only on explicit preview.
function previewBranding(preview, theme) {
    const columns = el('div', '', 'cp-preview');
    preview.replaceChildren(el('h3', 'Branding preview'),
        el('p', 'Blank fields use sample values here. The live Portal uses the mounted defaults.'), columns);
    function picture(path, title) {
        const img = el('img');
        img.alt = title;
        img.addEventListener('error', () => {
            if (img.isConnected) preview.append(el('p', 'Could not load ' + path, 'cp-notice'));
        });
        img.src = path;
        return img;
    }
    for (const mode of ['Light', 'Dark']) {
        const column = el('div'), bar = el('div', '', 'cp-preview-header'), title = el('div', '', 'cp-preview-title');
        title.append(el('strong', mode));
        if (theme['favicon' + mode]) title.append(picture(theme['favicon' + mode], mode + ' browser icon'));
        if (theme['logo' + mode]) bar.append(picture(theme['logo' + mode], mode + ' logo'));
        bar.style.backgroundColor = theme['header' + mode] || (mode === 'Dark' ? '#10232e' : '#1e4156');
        bar.append(el('strong', theme.name || 'Registry'));
        column.append(title, bar);
        columns.append(column);
    }
    const signIn = el('div', '', 'cp-preview-login');
    if (theme.loginBackground) signIn.style.backgroundColor = theme.loginBackground;
    if (theme.loginImage) signIn.append(picture(theme.loginImage, 'Sign-in background'));
    signIn.append(el('strong', theme.loginTitle || 'Welcome'));
    preview.append(signIn);
    if (theme.introduction) preview.append(el('p', theme.introduction));
    preview.scrollIntoView({block:'nearest'});
}

function branding(box, state, confirm, run) {
    const active = state.features.some(item => item.key === 'branding' && item.enabled === true);
    const fields = new Map(), grid = el('div', '', 'cp-theme-grid');
    box.append(pill(active ? 'Branding enabled' : 'Branding disabled', active),
        el('p', 'These settings are public, including on the sign-in page. Use plain text, hex colors and files already mounted under /images/. Leave fields blank for the Portal defaults.'),
        grid);
    for (const [key, label, limit, placeholder, type] of themeFields) {
        const field = input(grid, label, placeholder, type ? limit : limit * 2);
        field.value = state.theme[key] || '';
        field.readOnly = state.writable !== true;
        if (type === 'color') {
            const swatch = el('span', '', 'cp-swatch');
            field.parentElement.append(swatch);
            const update = () => {
                swatch.style.backgroundColor = /^#[0-9a-fA-F]{6}$/.test(field.value) ? field.value : '';
            };
            field.addEventListener('input', update);
            update();
        }
        if (key === 'introduction') field.parentElement.classList.add('cp-full');
        fields.set(key, field);
    }
    box.append(el('p', 'A sign-in color without an image replaces the background with a solid color. Check header contrast against white text in both themes.'));
    if (state.writable !== true) return;
    function save(theme) {
        const reset = !Object.keys(theme).length;
        confirm(reset ? 'Restore Portal defaults?' : 'Publish registry branding?',
            reset ? 'Remove all overrides and keep the current branding switch. Reload Portal to use the mounted theme.' :
                'Enable branding and replace the public theme. Reload Portal to check the header, sign-in page and About dialog.',
            {action:'theme', theme});
    }
    const buttons = group(), preview = el('div');
    const draft = () => themeOverrides(Object.fromEntries([...fields].map(([key, field]) => [key, field.value])));
    grid.addEventListener('input', () => preview.replaceChildren());
    buttons.append(action('Save branding', () => run(() => save(draft())), 'cp-primary'),
        action('Preview', () => run(() => previewBranding(preview, draft()))));
    if (Object.keys(state.theme).length) buttons.append(action('Restore defaults', () => save({})));
    box.append(buttons, preview);
}

function routes(box, state, confirm, run) {
    const available = state.features.some(item => item.key === 'packages' && item.enabled === true);
    if (state.routeOverrides > 0) {
        const reset = row();
        reset.append(el('strong', 'Routes with overrides, including retired routes · ' + state.routeOverrides));
        if (state.writable === true) reset.append(action('Reset route overrides', () => confirm(
            'Reset all package route overrides?',
            'Paused routes may resume. Cache freshness returns to deployment defaults. This also clears overrides for retired routes and leaves the package service switch unchanged.',
            {action:'resetRoutes'}
        )));
        box.append(reset);
    }
    if (!state.routes.length) {
        box.append(el('p', 'No package routes. Configure repositories in the deployment.'));
        return;
    }
    box.append(pill(available ? 'Package service enabled' : 'Package service disabled', available),
        el('p', 'Each route uses a deployment-approved project and package format. Access also requires the package service and project permissions.'));
    for (const route of state.routes) {
        const {key, format, project, enabled, defaultRefreshSeconds} = route;
        const title = project + ' · ' + format;
        const entry = card(), head = row();
        head.append(el('strong', title));
        entry.append(head);
        box.append(entry);
        if (state.writable === true) {
            head.append(switchControl(title, enabled, () => confirm(
                (enabled ? 'Disable ' : 'Enable ') + title + '?',
                enabled ? 'Clients using this route will lose access.' : 'Allow authorized clients to use this route when the package service is enabled.',
                {action:'route', key, enabled:!enabled}
            )));
        } else head.append(pill(enabled ? 'On' : 'Off', enabled));
        if (!defaultRefreshSeconds) continue;
        entry.append(el('p', 'Cached data can be reused for ' + route.refreshSeconds + ' seconds. The deployment default is ' + defaultRefreshSeconds + ' seconds.'));
        if (state.writable !== true) continue;
        const value = input(entry, 'Cache freshness in seconds for ' + title, '60–86400', 5);
        value.value = String(route.refreshSeconds);
        value.inputMode = 'numeric';
        const change = seconds => confirm('Change cache freshness for ' + title + '?',
            'Reuse cached data for up to ' + (seconds || defaultRefreshSeconds) + ' seconds before checking upstream. Shorter periods can increase traffic.',
            {action:'refresh', key, refreshSeconds:seconds});
        const buttons = group();
        buttons.append(action('Save freshness', () => run(() => change(refreshSeconds(value.value))), 'cp-primary'),
            action('Use deployment default', () => change(0)));
        entry.append(buttons);
    }
}

function historyView(box, state) {
    box.append(el('p', state.history.length ? 'Up to 50 registry settings changes, newest first. Times are in UTC.' : 'No registry settings changes recorded.'));
    for (const {revision, at, actor, action, target} of state.history) {
        const line = row(), detail = el('div');
        const time = el('time', at.replace('T', ' ').replace(/(?:\.\d+)?Z$/, ' UTC'));
        time.dateTime = at;
        detail.append(el('strong', actor + ' · ' + action), el('p', target), time);
        line.append(detail, pill('Revision ' + revision));
        box.append(line);
    }
}

export async function administration(box, get, run) {
    let current = 'Controls', state, dirty;
    const changed = () => { dirty = true; };
    box.classList.add('cp-admin');
    box.addEventListener('input', changed);

    function confirm(title, explanation, operation) {
        const revision = state.revision;
        review(box, title, explanation, () => run(async () => {
            const response = await get(endpoint, operation ? {revision, ...operation} : undefined).catch(err => {
                if (operation?.action === 'repair') {
                    throw Error('Schedule repair could not be confirmed. Refresh and check the policy in Jobservice before retrying.');
                }
                if (err.status === 409 && operation?.profileFingerprint) {
                    throw Error('The settings or transfer profile changed. Refresh and review the transfer again.');
                }
                throw err;
            });
            await render(response);
            if (operation?.action === 'repair') return 'Schedule repaired. Review the current profile before saving a new schedule.';
            return operation ? 'Request accepted. Showing the latest registry settings.' : 'Settings refreshed.';
        }), dirty ? 'This reloads all sections. Any other unsaved edits will be lost.' : '');
    }

    async function render(data) {
        if (!Array.isArray(data?.features) || typeof data.revision !== 'string' || !data.revision) {
            throw Error('Unexpected response. Check the matching Harbor Core release.');
        }
        state = data;
        dirty = false;
        const top = row(), tabs = group();
        tabs.classList.add('cp-sections');
        top.append(tabs, action('Refresh', () => {
            if (dirty) return confirm('Reload registry settings?', 'Discard changes and read the current settings from Core.');
            run(async () => render(await get(endpoint)));
        }));
        box.replaceChildren(top);
        if (state.writable !== true) box.append(el('p', 'Read only. Live changes are disabled in this deployment.', 'cp-notice'));
        const views = new Map([['Controls', modules], ['Project links', links], ['Transfers', transfers]]);
        if (state.theme) views.set('Branding', branding);
        if (Array.isArray(state.routes)) views.set('Package routes', routes);
        if (Array.isArray(state.history)) views.set('History', historyView);
        const sections = [...views.keys()];
        const panes = sections.map(() => el('div'));
        const select = name => {
            current = name;
            for (const [index, tab] of [...tabs.children].entries()) {
                const visible = sections[index] === name;
                tab.setAttribute('aria-pressed', String(visible));
                panes[index].hidden = !visible;
            }
        };
        for (const name of sections) tabs.append(action(name, () => run(() => select(name))));
        box.append(...panes);
        select(views.has(current) ? current : sections[0]);
        await Promise.all(sections.map((name, i) => views.get(name)(panes[i], state, confirm, run, changed)));
    }
    await render(await get(endpoint));
}
