// SPDX-License-Identifier: Apache-2.0
import {action, el, input, review} from './ui.js';
import {cronExpression, projectLinks} from './model.js';

const endpoint = '/api/cp/v1/features';
const group = () => el('div', '', 'cp-buttons');
const row = () => el('div', '', 'cp-row');
const card = () => el('div', '', 'cp-card');
const pill = (label, active) => el('span', label, active ? 'cp-pill cp-on' : 'cp-pill');

function modules(box, state, confirm) {
    box.append(el('p', 'Changes apply to the registry. Reload Portal pages to pick up new display settings.'));
    for (const item of state.features) {
        const line = row(), text = el('div');
        text.append(el('strong', item.title), el('p', item.description));
        const enabled = item.enabled === true;
        if (state.writable === true && item.managed === true && (enabled || item.configured === true)) {
            const verb = enabled ? 'Disable' : 'Enable';
            const control = action(enabled ? 'On' : 'Off', () => confirm(
                verb + ' ' + item.title + '?', item.description,
                {action:'toggle', key:item.key, enabled:!enabled}
            ), 'cp-switch');
            control.setAttribute('role', 'switch');
            control.setAttribute('aria-checked', String(enabled));
            control.setAttribute('aria-label', item.title);
            line.append(text, control);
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

function transfers(box, state, confirm, run) {
    if (!state.profiles?.length) {
        box.append(el('p', 'No transfer profiles. Configure SFTP or model sync in the deployment.'));
        return;
    }
    box.append(el('p', 'Profiles use the source, destination and credentials configured in the deployment. Refresh to check job status.'));
    for (const profile of state.profiles) {
        const {name, kind, status, schedule, job_id, schedule_status, schedule_id} = profile;
        const entry = card(), heading = row(), actions = group();
        const retired = kind === 'retired';
        const running = ['Pending', 'Running'].includes(status);
        const type = kind === 'sftp' ? 'SFTP' : kind === 'model-sync' ? 'Model sync' : kind;
        heading.append(el('strong', name), pill(type));
        entry.append(heading, el('p', 'Last manual job · ' + (status || 'None') + (job_id ? ' · ' + job_id : '')),
            el('p', schedule ? 'Recurring · ' + schedule + ' UTC' : 'No recurring schedule'));
        if (schedule_status || schedule_id) {
            entry.append(el('p', ['Schedule', schedule_status, schedule_id].filter(Boolean).join(' · ')));
        }
        box.append(entry);
        if (state.writable !== true) continue;
        const change = (verb, op, explanation, extras = {}) =>
            confirm(verb + ' ' + name + '?', explanation, {action:op, profile:name, ...extras});
        const start = action('Run now', () => change('Run', 'run',
            'Start one transfer with this profile. It may publish or replace content at the destination.'), 'cp-primary');
        start.disabled = running || status === 'Unavailable';
        if (!retired) actions.append(start);
        if (job_id && running) actions.append(action('Cancel job', () => change('Cancel the latest manual job for',
            'cancel', 'Request cancellation. Previously transferred data may remain.')));
        if (schedule_id) actions.append(action('Stop schedule', () => change('Stop the schedule for', 'stop',
            'Stop future recurring runs. This does not cancel a manual job.')));
        if (actions.childElementCount) entry.append(actions);
        if (retired) {
            entry.append(el('p', 'This profile was removed from the deployment.'));
            continue;
        }
        if (schedule_id) {
            entry.append(el('p', 'Stop the current schedule before replacing it.'));
            continue;
        }
        const cron = input(entry, 'Recurring schedule in UTC', '0 30 2 * * *', 256);
        const buttons = group();
        buttons.append(action('Save schedule', () => run(() => {
            const schedule = cronExpression(cron.value);
            change('Schedule', 'schedule', 'Run on the UTC cron schedule ' + schedule + '.', {schedule});
        })));
        entry.append(el('p', 'Seconds (0), minute, hour, day, month, weekday. Example for daily at 02:30 UTC is 0 30 2 * * *.'), buttons);
    }
}

export async function administration(box, get, run) {
    const sections = ['Controls', 'Project links', 'Transfers'];
    let current = sections[0], state, dirty;
    const changed = () => { dirty = true; };
    box.classList.add('cp-admin');
    box.addEventListener('input', changed);

    function confirm(title, explanation, operation) {
        review(box, title, explanation, () => run(async () => {
            const response = await get(endpoint, operation ? {revision:state.revision, ...operation} : undefined);
            render(response);
            return operation ? 'Request accepted. Showing the latest registry settings.' : 'Settings refreshed.';
        }), dirty ? 'This reloads all sections. Any other unsaved edits will be lost.' : '');
    }

    function render(data) {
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
        const panes = sections.map(() => el('div'));
        const select = name => {
            current = name;
            for (const [index, tab] of [...tabs.children].entries()) {
                const visible = sections[index] === name;
                tab.setAttribute('aria-pressed', String(visible));
                panes[index].hidden = !visible;
            }
        };
        for (const name of sections) tabs.append(action(name, () => select(name)));
        box.append(...panes);
        select(current);
        modules(panes[0], state, confirm);
        links(panes[1], state, confirm, run, changed);
        transfers(panes[2], state, confirm, run);
    }
    render(await get(endpoint));
}
