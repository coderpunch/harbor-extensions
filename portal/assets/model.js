// SPDX-License-Identifier: Apache-2.0
// Keep URLs relative and re-validate local data every time it is read.
export function viewPath(value) {
    if (typeof value !== 'string' || value.length > 2048 || !value.startsWith('/harbor/')) return null;
    const url = new URL(value, 'https://portal.invalid');
    if (!/^\/harbor\/projects(?:\/|$)/.test(url.pathname) || /[\\\x00-\x1f]/.test(value)) return null;
    const search = new URLSearchParams();
    for (const [key, v] of url.searchParams) {
        if (['q', 'page', 'page_size', 'sort', 'search', 'filter', 'tag', 'name'].includes(key)) search.append(key, v);
    }
    return url.pathname + (search.size ? '?' + search : '');
}

export function repository(path) {
    const match = /^\/harbor\/projects\/([1-9]\d*)\/repositories\/([^/?]+)/.exec(path);
    if (!match) return null;
    let name;
    try { name = decodeURIComponent(match[2]); } catch { return null; }
    if (!name.split('/').every(part => /^[a-z0-9]+(?:[._-]+[a-z0-9]+)*$/.test(part))) return null;
    return { id: match[1], name, base: '/harbor/projects/' + match[1] + '/repositories/' + encodeURIComponent(name) + '/artifacts-tab' };
}

export function record(title, path, tag = '', filter = '') {
    const href = viewPath(path);
    if (!href || typeof title !== 'string' || !title.trim() || title.length > 100) throw Error('Choose a project page and enter a bookmark name.');
    if (typeof tag !== 'string' || (tag && (!repository(href) || !/^[\w][\w.-]{0,127}$/.test(tag)))) throw Error('Enter a valid tag for this repository.');
    if (typeof filter !== 'string' || filter.length > 512 || (filter && tag)) throw Error('Choose either an artifact tag or a list filter.');
    return { title: title.trim(), href, tag, filter };
}

export function readBookmarks(raw) {
    let rows;
    try { rows = JSON.parse(raw); } catch { return []; }
    if (!Array.isArray(rows)) return [];
    return rows.slice(0, 100).flatMap(row => {
        try { return [record(row.title, row.href, row.tag, row.filter)]; } catch { return []; }
    });
}

export function artifactURL(repo, project, tag) {
    if (!/^[a-z0-9][a-z0-9._-]*$/.test(project)) throw Error('Project name unavailable.');
    // The Harbor API takes a double-encoded repository path for nested images.
    return '/api/v2.0/projects/' + project + '/repositories/' +
        encodeURIComponent(encodeURIComponent(repo.name)) + '/artifacts' + (tag ? '/' + encodeURIComponent(tag) : '');
}

export function artifactLink(repo, digest) {
    if (!/^sha(?:256|384|512):[a-f0-9]{64,128}$/.test(digest)) throw Error('No digest found for this tag.');
    return repo.base + '/artifacts/' + digest;
}

export function parsePolicy(raw) {
    const cfg = JSON.parse(raw);
    if (!Array.isArray(cfg?.bindings)) throw Error('A bindings array is required.');
    if (raw.length > 1048576 || /-----BEGIN [^-]*PRIVATE KEY-----/.test(raw)) throw Error('Use public CA certificates only. Keep the file under 1 MiB.');
    return cfg;
}

export function adminEnabled(flags, user, feature) {
    return (feature === 'workloadIdentity' || feature === 'administration') &&
        flags?.[feature] === true && user?.sysadmin_flag === true;
}

// A public server response can override local preferences only where the
// operator mounted the administration flag. It cannot grant admin access.
export function portalFlags(local, overrides) {
    const flags = {...local};
    if (local.administration === true) {
        for (const key of ['branding', 'bookmarks', 'workloadIdentity']) {
            if (typeof overrides?.[key] === 'boolean') flags[key] = overrides[key];
        }
    }
    return flags;
}

export function projectLinks(entries) {
    const valid = name => name.length <= 255 && /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$/.test(name);
    const projects = new Map();
    for (const [source, targets] of entries) {
        const name = source.trim();
        const ranked = targets.map(target => target.trim());
        if (!valid(name) || !ranked.every(valid)) throw Error('Enter valid lowercase project names.');
        if (projects.has(name)) throw Error('Use each source project once.');
        if (!ranked.length || ranked.length > 16) throw Error('Choose 1 to 16 destinations for each source.');
        if (ranked.includes(name) || new Set(ranked).size !== ranked.length) {
            throw Error('Each destination must be unique and different from its source.');
        }
        projects.set(name, ranked);
    }
    return {projects:Object.fromEntries(projects)};
}

export function cronExpression(text) {
    const fields = text.trim().split(/\s+/);
    if (fields.length !== 6 || fields[0] !== '0') {
        throw Error('Enter six cron fields with seconds set to 0. Example for daily at 02:30 UTC is 0 30 2 * * *.');
    }
    return fields.join(' ');
}
