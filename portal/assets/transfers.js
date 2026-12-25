// SPDX-License-Identifier: Apache-2.0

const filePart = /^[a-zA-Z0-9_][a-zA-Z0-9_. +@-]*$/;
const objectID = /^(git:[0-9a-f]{40}|sha256:[0-9a-f]{64})$/;
const weights = /\.(safetensors|onnx|gguf)$/;
const config = /\.(md|json|txt|model|tiktoken|jinja|yaml|yml)$/;
const documentName = /^(readme|license|notice)(\.txt)?$/i;
const text = (value, pattern) => typeof value === 'string' && pattern.test(value);

// Reconstruct the same ordered bytes as the model planner and worker. A
// malformed preview must leave unrelated profiles and stop controls usable.
export async function verifiedManifest(preview) {
    const {source:model, revision, destination:tag, manifest} = preview ?? {};
    if (!manifest || !text(model, /^[A-Za-z0-9][A-Za-z0-9._-]*\/[A-Za-z0-9][A-Za-z0-9._-]*$/) ||
        model.length > 256 || !text(revision, /^[0-9a-f]{40}$/) ||
        typeof tag !== 'string' || !tag.endsWith(':' + revision)) return null;
    const destination = tag.slice(0, -revision.length - 1);
    const endpoint = /^([a-zA-Z0-9][a-zA-Z0-9.-]*)(?::([0-9]+))?(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*){2,}$/.exec(destination);
    if (!endpoint || endpoint[1].includes('..') || endpoint[1].endsWith('.') ||
        (endpoint[2] && (+endpoint[2] < 1 || +endpoint[2] > 65535))) return null;
    const {digest, files, licenses} = manifest;
    if (!text(digest, /^sha256:[a-f0-9]{64}$/) || Object.keys(manifest).length !== 3 ||
        !Array.isArray(licenses) || !licenses.length || licenses.length > 64 ||
        !licenses.every(id => text(id, /^[a-zA-Z0-9][a-zA-Z0-9.+_-]{0,127}$/)) ||
        !Array.isArray(files) || !files.length || files.length > 4096) return null;
    let bytes = 0, previous = '';
    const selected = [], seen = new Set();
    for (const file of files) {
        const {object, path, size} = file ?? {};
        if (!text(object, objectID) || Object.keys(file).length !== 3 ||
            typeof path !== 'string' || path.length > 512 || path <= previous ||
            !Number.isSafeInteger(size) || size < 0 || bytes + size > 2**40) return null;
        const parts = path.split('/');
        if (!parts.every(part => filePart.test(part)) ||
            !(weights.test(path) || config.test(path) || documentName.test(parts.at(-1)))) return null;
        for (let i = path.indexOf('/'); i >= 0; i = path.indexOf('/', i + 1)) {
            if (seen.has(path.slice(0, i))) return null;
        }
        seen.add(path);
        selected.push({object, path, size});
        bytes += size;
        previous = path;
    }
    if (!selected.some(file => weights.test(file.path)) || !globalThis.crypto?.subtle) return null;
    const payload = JSON.stringify({destination, files:selected, licenses, model, revision});
    const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload)).catch(() => null);
    if (!hash) return null;
    const hex = Array.from(new Uint8Array(hash), n => n.toString(16).padStart(2, '0')).join('');
    if (digest !== 'sha256:' + hex) return null;
    return {digest, files:selected, licenses, bytes};
}
