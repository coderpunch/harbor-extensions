// SPDX-License-Identifier: Apache-2.0
import {action, el, input} from './ui.js';

const modes = {hosted:'Hosted', external:'External', cache:'Cache'};
const formats = {
    cargo: ['Cargo', 'fixture', /^[A-Za-z][A-Za-z0-9_-]{0,63}$/],
    npm: ['npm', '@group/fixture', /^(?:@[a-z0-9._-]+\/)?[a-z0-9_][a-z0-9._~-]*$/i],
    pypi: ['PyPI', 'fixture', /^[a-z0-9][a-z0-9._-]*$/i],
    maven: ['Maven', 'org.example:fixture', /^[a-z0-9_][a-z0-9._-]*:[a-z0-9_][a-z0-9._-]*$/i],
    go: ['Go', 'example.org/fixture', /^[a-z0-9][a-z0-9._-]*(?:\/[a-z0-9][a-z0-9._~-]*)*$/i],
    homebrew: ['Homebrew', 'openssl@3', /^[a-z0-9][a-z0-9.+_-]*(?:@[0-9.]+)?$/],
    nix: ['Nix', '0123456789abcdfghijklmnpqrsvwxyz', /^[0123456789abcdfghijklmnpqrsvwxyz]{32}$/],
};
const validProject = value => typeof value === 'string' && /^[a-z0-9][a-z0-9._-]{0,254}$/.test(value);
const validVersion = value => typeof value === 'string' && /^[a-z0-9_][a-z0-9._+~-]{0,255}$/i.test(value);
const validName = (format, value) => typeof value === 'string' && value.length <= 512 && !value.includes('..') &&
    Object.hasOwn(formats, format) && formats[format][2]?.test(value);

export function packageURL(project, format, name, version) {
    if (!validProject(project)) throw Error('Enter the exact Harbor project name.');
    const query = new URLSearchParams({project});
    if (format !== undefined) {
        if (!validName(format, name)) throw Error(format === 'nix' ?
            'Enter the 32-character store hash without the file extension.' : 'Check the package name and format.');
        query.set('format', format);
        query.set('name', name);
    }
    if (version !== undefined) {
        if (format !== 'cargo' || !validVersion(version) || version.length > 128) throw Error('Invalid crate version.');
        query.set('version', version);
    }
    return '/api/cp/v1/packages?' + query;
}

// Only generate commands from known protocols and a canonical HTTPS origin.
// An index cannot change the configured host or introduce a shell argument.
export function clientGuide(origin, project, route) {
    const {format, mode} = route;
    if (typeof origin !== 'string' || !/^https:\/\/[a-zA-Z0-9.:[\]-]+$/.test(origin) ||
        new URL(origin).origin !== origin) throw Error('Open Harbor over HTTPS to configure package clients.');
    if (!Object.hasOwn(formats, format) || !Object.hasOwn(modes, mode) || !validProject(project)) {
        throw Error('Unknown package route.');
    }
    const base = origin + '/api/cp/v1/pkg/' + format + '/' + project + '/';
    const url = base.slice(0, -1);
    const [title, placeholder] = formats[format];
    const guide = {
        cargo: {
            label: '.cargo/config.toml',
            setup: '[registries.harbor]\nindex = "sparse+' + base + '"\ncredential-provider = "cargo:token"',
            auth: 'Supply the complete Basic or Bearer authorization header through CARGO_REGISTRIES_HARBOR_TOKEN in your secret manager.',
            publish: 'cargo publish --registry harbor',
        },
        npm: {
            label: 'Private .npmrc',
            setup: 'registry=' + base + '\n' + base.slice(6) + ':_auth=${HARBOR_NPM_AUTH}',
            auth: 'Provide a base64-encoded username and secret in HARBOR_NPM_AUTH. Keep authentication scoped to this registry path.',
            publish: 'npm publish --registry=' + base,
        },
        pypi: {
            label: 'Shell environment',
            setup: 'export PIP_INDEX_URL=' + base + 'simple/',
            auth: 'Use a protected netrc file or keyring. Check pip for extra indexes before requesting private packages.',
            publish: 'python3 -m twine upload --repository-url ' + base + ' dist/*',
        },
        maven: {
            label: 'Mirror in settings.xml',
            setup: '<mirror>\n  <id>harbor</id>\n  <mirrorOf>*</mirrorOf>\n  <url>' + base + '</url>\n</mirror>',
            auth: 'Add the mirror under <mirrors> and match the server ID to harbor. This profile routes every repository through Harbor.',
            publish: 'mvn deploy -DaltDeploymentRepository=harbor::' + base,
        },
        nix: {
            label: 'Check the binary cache',
            setup: 'nix --extra-experimental-features nix-command store ping --store ' + base,
            auth: 'Use a protected netrc file and trusted cache public keys. Keep signature verification enabled.',
            publish: 'nix --extra-experimental-features nix-command copy --to ' + base + ' "$STORE_PATH"',
        },
        go: {
            label: 'Shell environment',
            setup: 'export GOPROXY=' + url + '\nexport GOAUTH=netrc',
            auth: 'Use netrc credentials. Keep checksum verification enabled and configure GONOSUMDB for private module paths.',
        },
        homebrew: {
            label: 'Bottle mirror',
            setup: 'export HOMEBREW_ARTIFACT_DOMAIN=' + url + '\nexport HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK=1',
            auth: 'Use an origin-scoped credential helper and trusted formulae. Verify bottle checksums. This route does not host Git taps.',
        },
    }[format];
    return {base, title, placeholder, ...guide,
        publish:route.publish === true && mode !== 'cache' ? guide.publish : undefined};
}

function pythonFiles({pypi}) {
    if (typeof pypi?.source !== 'boolean' || typeof pypi.wheel !== 'boolean' ||
        typeof pypi.generic_py3 !== 'boolean' || (pypi.generic_py3 && !pypi.wheel)) {
        return 'File types unavailable. Check the project index before downloading.';
    }
    if (!pypi.wheel) return pypi.source ?
        'Source distribution only. Review the source in an isolated environment before building.' :
        'No files are available for this version.';
    const files = pypi.source ? 'Wheel and source distribution.' : 'Wheel only.';
    return files + (pypi.generic_py3 ? ' A generic Python 3 wheel is available.' :
        ' Check the required Python version, ABI and platform on the target machine before downloading.');
}

export function usage(format, name, {version, yanked, pypi}) {
    if (yanked || !validVersion(version) || !validName(format, name)) return [];
    switch (format) {
        case 'cargo': return [
            ['Add dependency', 'cargo add ' + name + '@=' + version + ' --registry harbor'],
            ['Install binary crate', "cargo install " + name + " --registry harbor --version '=" + version + "'"],
        ];
        case 'npm': return [['Install', 'npm install ' + name + '@' + version]];
        case 'pypi': return pypi?.wheel === true && pypi.generic_py3 === true && typeof pypi.source === 'boolean' ?
            [['Download wheel', 'python3 -m pip download --only-binary=:all: --no-deps ' + name + '==' + version]] : [];
        case 'maven': return [['Fetch artifact', 'mvn dependency:get -Dartifact=' + name + ':' + version]];
        case 'go': return [['Fetch module', 'go mod download ' + name + '@' + version]];
        case 'homebrew': return [['Fetch current bottle', 'brew fetch --force-bottle ' + name]];
        default: return [];
    }
}

function packageMatches(format, requested, name) {
    if (!validName(format, name)) return false;
    if (format === 'cargo') return requested.toLowerCase() === name.toLowerCase();
    if (format === 'pypi') return requested.toLowerCase().replace(/[-_.]+/g, '-') === name;
    return requested === name;
}

function snippet(label, value) {
    const wrapper = el('div', '', 'cp-pkg-snippet');
    const heading = el('div', '', 'cp-pkg-row');
    const feedback = el('span');
    feedback.setAttribute('role', 'status');
    const copy = action('Copy', async () => {
        try {
            await navigator.clipboard.writeText(value);
            feedback.textContent = 'Copied';
        } catch {
            feedback.textContent = 'Select and copy the text below.';
        }
    }, 'cp-link');
    copy.setAttribute('aria-label', 'Copy ' + label);
    heading.append(el('strong', label), feedback, copy);
    wrapper.append(heading, el('pre', value));
    return wrapper;
}

// Nix identifies one immutable store object by hash. Keep the byte count
// exact and display only plain text, even when a publisher supplies the path.
export function nixDetails(hash, metadata) {
    const {store_path:path, nar_hash:digest, nar_size:size} = metadata ?? {};
    const parts = typeof path === 'string' && path.length <= 4096 ? path.split('/') : [];
    const file = parts.pop();
    if (!validName('nix', hash) || parts.length < 2 || parts.shift() !== '' ||
        !parts.every(part => /^[a-zA-Z0-9@!_+,~-][a-zA-Z0-9@!_+,.~-]*$/.test(part) && !part.endsWith('.')) ||
        !file.startsWith(hash + '-') || !/^[a-zA-Z0-9+._?=-]{1,211}$/.test(file.slice(33)) ||
        typeof digest !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(digest) ||
        typeof size !== 'string' || !/^[1-9][0-9]{0,19}$/.test(size) || BigInt(size) > 18446744073709551615n) {
        throw Error('Invalid Nix metadata.');
    }
    return {path, digest, bytes:BigInt(size).toLocaleString()};
}

function detailPanel(container, route, requested, data, changeVersion) {
    const {format, versions, name} = data;
    if (format !== route.format || !Array.isArray(versions) || versions.length > 4096 || !packageMatches(format, requested, name) ||
        !versions.every(row => typeof row?.version === 'string' && row.version.length <= 256 &&
            (format !== 'cargo' || (typeof row.yanked === 'boolean' && validVersion(row.version))))) {
        throw Error('Invalid package metadata.');
    }
    if (format === 'nix') {
        const {path, digest, bytes} = nixDetails(name, data.nix);
        const heading = el('div', '', 'cp-pkg-row');
        heading.append(el('h4', 'NAR size'), el('span', bytes + ' bytes'));
        container.append(heading, snippet('Store path', path), snippet('NAR hash', digest),
            el('p', 'These values come from local metadata. Verify the cache signature and archive with Nix.'));
        return;
    }
    const top = el('div', '', 'cp-pkg-row');
    top.append(el('h4', name), el('span', versions.length + (versions.length === 1 ? ' version' : ' versions')));
    container.append(top);
    if (!versions.length) return;
    const label = el('label', 'Version'), menu = el('select'), body = el('div');
    menu.setAttribute('aria-label', 'Version');
    for (const row of versions) {
        menu.append(new Option(row.version + (row.yanked ? ' · Yanked' : ''), row.version));
    }
    label.append(menu);
    container.append(label, body);
    if (data.version) menu.value = data.version;
    function render() {
        const row = versions[menu.selectedIndex];
        if (!row) throw Error('Version unavailable.');
        body.replaceChildren();
        if (row.yanked) {
            body.append(el('p', 'Yanked. Choose another version for new installations. Existing lockfiles may still use it.', 'cp-pkg-warning'));
        } else {
            const commands = usage(format, name, row);
            if (format === 'pypi') body.append(el('p', pythonFiles(row)));
            else if (!commands.length) body.append(el('p', 'No command available for this version.'));
            for (const args of commands) body.append(snippet(...args));
        }
        if (format === 'cargo') {
            const extra = el('details');
            extra.append(el('summary', 'More Cargo commands'),
                snippet('Search', 'cargo search ' + name + ' --registry harbor'),
                snippet('List owners', 'cargo owner --list ' + name + ' --registry harbor'),
                el('p', 'The owner entry represents the Harbor project team.'));
            body.append(extra, el('h4', 'README'));
            // Render as plain text. Never resolve links or request images
            // embedded in untrusted publisher content.
            if (typeof data.readme === 'string' && data.readme) {
                const readme = el('pre', data.readme, 'cp-pkg-readme');
                readme.tabIndex = 0;
                body.append(readme);
            } else body.append(el('p', 'No README available for this version.'));
        }
    }
    menu.addEventListener('change', () => {
        if (format === 'cargo') changeVersion(menu.value);
        else render();
    });
    render();
}

function searchForm(title, placeholder, limit, submit) {
    const form = el('form', '', 'cp-pkg-search');
    const field = input(form, title, placeholder, limit);
    field.required = true;
    const button = el('button', submit.label, 'cp-primary');
    button.type = 'submit';
    form.append(button);
    const status = el('p'), result = el('div');
    status.setAttribute('role', 'status');

    // Discard late responses on any edit, including typing a project name
    // while the request to resolve the current project ID is still pending.
    let generation = 0;
    function clear() {
        generation++;
        button.disabled = false;
        status.textContent = '';
        result.replaceChildren();
    }
    async function search(version) {
        clear();
        const seq = generation;
        const value = field.value.trim();
        status.textContent = 'Loading…';
        button.disabled = true;
        try {
            const data = await submit.read(value, version);
            if (seq !== generation) return;
            submit.render(result, value, data, search, version);
            status.textContent = '';
            if (version) result.querySelector('select')?.focus({preventScroll:true});
        } catch (err) {
            if (seq !== generation) return;
            result.replaceChildren();
            status.textContent = ({
                401: 'Sign in again to view packages.',
                403: 'Your account cannot read this project.',
                404: 'No matching local package data or enabled repository was found.',
                503: 'Package storage is unavailable. Try again later.',
            })[err.status] || err.message;
        } finally {
            if (seq === generation) button.disabled = false;
        }
    }
    field.addEventListener('input', clear);
    form.addEventListener('submit', event => {
        event.preventDefault();
        search();
    });
    return {form, status, result, clear, prefill(value) {
        if (generation === 0) {
            field.value = value;
            search();
        }
    }};
}

function routePanel(project, route, request) {
    const {format} = route;
    const guide = clientGuide(location.origin, project, route);
    const box = el('div', '', 'cp-pkg-grid'), details = el('div'), setup = el('div', '', 'cp-card');
    const heading = el('div', '', 'cp-pkg-row');
    heading.append(el('h4', guide.title), el('span', modes[route.mode] + (guide.publish ? ' · Publish enabled' : ' · Read only')));
    setup.append(heading, snippet('Repository URL', guide.base), snippet(guide.label, guide.setup), el('p', guide.auth));
    if (guide.publish) {
        const show = el('details');
        show.append(el('summary', 'Publish'), snippet('Publish command', guide.publish));
        setup.append(show);
    }
    if (route.details === true && guide.placeholder) {
        const nameLabel = {cargo:'Crate name', nix:'Store hash'}[format] || 'Package name';
        const search = searchForm(nameLabel, guide.placeholder, 512, {
            label: 'Look up',
            read: (name, version) => request(packageURL(project, format, name, version)),
            render(result, name, data, reload, version) {
                if (data.project !== project || (version && data.version !== version)) throw Error('Unexpected package metadata.');
                detailPanel(result, route, name, data, reload);
            },
        });
        details.append(search.form, search.status, search.result,
            el('p', 'Only local metadata appears here. Linked projects and missing or expired cache entries are excluded.'));
    } else {
        details.append(el('h4', 'Client access'), el('p', 'Use the client to browse this repository. Package details are unavailable in Portal.'));
    }
    box.append(setup, details);
    return box;
}

export function mountPackages(root, {request}) {
    const box = el('div', '', 'cp-packages');
    const project = searchForm('Project name', 'e.g. demo', 255, {
        label: 'Find repositories',
        read: name => request(packageURL(name)),
        render(result, name, data) {
            if (data.project !== name || !Array.isArray(data.routes)) throw Error('Unexpected project response.');
            const routes = data.routes.filter(route => Object.hasOwn(formats, route.format) && Object.hasOwn(modes, route.mode));
            if (!routes.length) throw Error('No enabled package repositories found.');
            const choices = el('div', '', 'cp-buttons'), panel = el('div');
            choices.setAttribute('role', 'group');
            choices.setAttribute('aria-label', 'Package formats');
            function select(route) {
                for (const button of choices.children) {
                    button.setAttribute('aria-pressed', String(button.dataset.format === route.format));
                }
                panel.replaceChildren(routePanel(name, route, request));
            }
            for (const route of routes) {
                const button = action(formats[route.format][0], () => select(route));
                button.dataset.format = route.format;
                choices.append(button);
            }
            select(routes[0]);
            result.append(choices, panel);
        },
    });
    box.append(project.form, project.status, project.result);
    root.replaceChildren(box);
    const id = /^\/harbor\/projects\/([1-9]\d{0,9})(?:\/|$)/.exec(location.pathname)?.[1];
    if (id) request('/api/v2.0/projects/' + id).then(data => {
        if (validProject(data.name) && data.project_id === Number(id)) project.prefill(data.name);
    }).catch(() => {});
    return project.clear;
}
