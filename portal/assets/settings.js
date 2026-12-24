// SPDX-License-Identifier: Apache-2.0
import {action, el, input} from './ui.js';
import {availableRobot, parsePolicy, robotBinding, themeOverrides} from './model.js';

// Angular creates a fresh sign-in form after logout. Check Core once for each
// form and discard a late response if the user has already navigated away.
export function watchSaml(request) {
    const app = document.querySelector('harbor-app');
    if (!app) return;
    let group, controller;
    async function sync() {
        const current = app.querySelector('sign-in form.login #log_in')?.closest('.login-group');
        if (current === group) return;
        controller?.abort();
        group?.querySelector('.cp-saml')?.remove();
        group = current;
        if (!current) return;
        controller = new AbortController();
        const {signal} = controller;
        const status = await request('/c/saml/status', {signal}).catch(() => null);
        if (signal.aborted || !current.isConnected || status?.enabled !== true) return;

        // Navigate directly to Core. Never submit the local form or forward
        // query parameters, credentials, or a destination from configuration.
        const option = el('div', '', 'cp-saml');
        const link = el('a', 'Sign in with SAML', 'btn btn-primary btn-block');
        link.href = location.origin + '/c/login/saml';
        link.referrerPolicy = 'no-referrer';
        option.append(link, el('span', 'or use a local account'));
        current.prepend(option);
    }
    new MutationObserver(sync).observe(app, {subtree:true, childList:true});
    sync();
}

// The picker cannot widen the mounted trust boundary. System accounts may
// span multiple projects, so default to project scope even when opted in.
export function robotPicker(box, editor, toolbar, get, run, cfg) {
    const choices = el('ul'), lookup = el('div', '', 'cp-lookup');
    const system = el('input');
    system.type = 'checkbox';
    const allowed = cfg.allow_system_robots === true;
    if (allowed) {
        const label = el('label', 'Find system robots', 'cp-check');
        label.prepend(system);
        lookup.append(label, el('p', 'System robots may access multiple projects. Check their permissions in Harbor before granting a workload access. System bindings require federated-only login.'));
        if (cfg.secretless_system_prefix) {
            lookup.append(el('p', 'New visible system robots starting with “' + cfg.secretless_system_prefix + '” are created without static secrets. Existing robots keep their password until a federated-only binding is applied.'));
        }
    } else {
        lookup.append(el('p', 'Project robots only. To allow system robots, deploy a policy with allow_system_robots set to true.'));
    }
    const project = input(lookup, 'Project ID for robot lookup', 'e.g. 27', 18);
    project.value = /^\/harbor\/projects\/(\d+)/.exec(location.pathname)?.[1] || '';
    system.addEventListener('change', () => {
        project.parentElement.hidden = system.checked;
        choices.replaceChildren();
    });
    project.addEventListener('input', () => choices.replaceChildren());
    toolbar.append(action('Find robots', () => run(() => discover())));
    box.append(lookup, toolbar, choices);

    function add(robot, level) {
        const draft = parsePolicy(editor.value);
        draft.bindings.push(robotBinding(robot, level, draft, location.origin));
        editor.value = JSON.stringify(draft, null, 2);
        editor.dispatchEvent(new Event('input'));
        choices.replaceChildren();
        // Wait for the panel to release its loading state before focusing.
        requestAnimationFrame(() => {
            editor.focus();
            editor.scrollTop = editor.scrollHeight;
        });
        return 'Fill in the issuer, key URL, exact subject and claim rules. Review the static login restriction before rollout.';
    }

    async function discover(index = 1) {
        const level = allowed && system.checked ? 'system' : 'project';
        if (level === 'project' && !/^[1-9]\d*$/.test(project.value)) throw Error('Enter a project ID or open a project first.');
        const q = level === 'system' ? 'Level=system' : 'Level=project,ProjectID=' + project.value;
        const robots = await get('/api/v2.0/robots?' + new URLSearchParams({q, page_size: 20, page: index}));
        choices.replaceChildren();
        for (const robot of robots) {
            if (!availableRobot(robot, level)) continue;
            const row = el('li');
            row.append(el('span', robot.name + ' · #' + robot.id), action('Add binding', () => run(() => add(robot, level))));
            choices.append(row);
        }
        if (!choices.children.length) choices.append(el('li', 'No available ' + level + ' robots on this page.'));
        if (index > 1) choices.append(action('Previous', () => run(() => discover(index - 1))));
        if (robots.length === 20) choices.append(action('Next', () => run(() => discover(index + 1))));
    }
}

// Keep Angular's text nodes intact so translations and route changes still
// work. No markup, script, arbitrary URLs or stylesheet text comes from Core.
function text(node, value) {
    if (!node || !value || node.textContent === value) return;
    if (node.childNodes.length === 1 && node.firstChild.nodeType === Node.TEXT_NODE) {
        node.firstChild.data = value;
    } else if (!node.hasChildNodes()) node.textContent = value;
}

export function applyBranding(preferences, settings) {
    const original = settings?.product?.name;
    if (typeof original === 'string' && original.trim()) document.title = original;
    let theme;
    try { theme = themeOverrides(preferences?.theme); }
    catch { return; } // A malformed optional theme leaves native branding intact.
    if (!Object.keys(theme).length) return;
    const app = document.querySelector('harbor-app');
    if (!app) return;
    app.classList.add('cp-themed');
    const originalPaths = new WeakMap();
    function image(node, name, value) {
        if (!node) return;
        if (!originalPaths.has(node)) originalPaths.set(node, node.getAttribute(name));
        const path = value || originalPaths.get(node);
        if (path && node.getAttribute(name) !== path) node.setAttribute(name, path);
    }
    const icon = document.querySelector('link[rel~="icon"]');
    const title = document.querySelector('title');
    const searchValues = new WeakMap();
    function sync() {
        const dark = document.body.getAttribute('cds-theme') === 'dark';
        const logo = dark ? theme.logoDark : theme.logoLight;
        // document.title collapses repeated spaces. Compare the raw text to
        // avoid repeatedly replacing an otherwise identical title node.
        text(title, theme.name);
        if (theme.faviconDark || theme.faviconLight) image(icon, 'href', dark ? theme.faviconDark : theme.faviconLight);
        const header = app.querySelector('clr-header');
        if (header) {
            if (theme.headerDark || theme.headerLight) {
                const native = settings?.headerBgColor?.[dark ? 'darkMode' : 'lightMode'];
                const color = (dark ? theme.headerDark : theme.headerLight) || native;
                if (/^#[0-9a-fA-F]{6}$/.test(color)) header.style.setProperty('background-color', color, 'important');
                else header.style.removeProperty('background-color');
            }
            text(header.querySelector('.branding .title'), theme.name);
            if (theme.logoDark || theme.logoLight) image(header.querySelector('.branding img'), 'src', logo);
            const search = header.querySelector('#search_input');
            if (search && theme.name && search.placeholder && searchValues.get(search) !== search.placeholder) {
                search.placeholder = search.placeholder.replace(original || 'Harbor', () => theme.name);
                searchValues.set(search, search.placeholder);
            }
        }
        const login = app.querySelector('sign-in .login-wrapper');
        if (login) {
            text(login.querySelector('.login-body > .title'), theme.loginTitle);
            if (theme.loginBackground) login.style.backgroundColor = theme.loginBackground;
            if (theme.loginImage || theme.loginBackground) {
                login.style.backgroundImage = theme.loginImage ? 'url("' + theme.loginImage + '")' : 'none';
                login.style.backgroundBlendMode = 'normal';
            }
        }
        const about = app.querySelector('about-dialog .dialog-body');
        if (about) {
            if (theme.logoDark || theme.logoLight) image(about.querySelector('img.harbor-icon'), 'src', logo);
            text(about.querySelector('.content > div:first-child'), theme.name);
            if (theme.introduction) {
                // Preserve the native version, copyright and license link.
                const content = about.querySelector('.content');
                let description = content?.querySelector('.cp-intro, div:last-child > p:only-child');
                if (!description && content) {
                    description = el('p', '', 'p5 cp-intro');
                    content.append(description);
                }
                text(description, theme.introduction);
            }
        }
    }

    // Angular builds the login screen, header and About dialog lazily.
    // Coalesce route mutations and theme changes into one pass per frame.
    let frame;
    const observer = new MutationObserver(() => {
        if (!frame) frame = requestAnimationFrame(() => { frame = null; sync(); });
    });
    observer.observe(app, {subtree:true, childList:true, characterData:true, attributeFilter:['placeholder']});
    observer.observe(document.body, {attributeFilter:['cds-theme']});
    if (title) observer.observe(title, {childList:true, characterData:true, subtree:true});
    if (icon) observer.observe(icon, {attributeFilter:['href']});
    sync();
}
