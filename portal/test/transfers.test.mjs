// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {verifiedManifest} from '../assets/transfers.js';
import {modelPreview} from './transfer-fixture.mjs';

test('CLI, Portal and worker agree on the exact approved model selection', async () => {
    const result = await verifiedManifest(modelPreview);
    assert.deepEqual(result, {...modelPreview.manifest, bytes:125});
});

test('a preview requires the exact source, commit, destination, license, files and object IDs', async () => {
    for (const change of [
        p => delete p.manifest,
        p => p.source = 'org/other',
        p => p.revision = '1'.repeat(40),
        p => p.destination = 'harbor.example.org/models/replacement:' + p.revision,
        p => p.manifest.digest = 'sha256:' + 'f'.repeat(64),
        p => p.manifest.licenses.push('apache-2.0'),
        p => p.manifest.files.pop(),
        p => p.manifest.files[0].path = 'layers/config.json',
        p => p.manifest.files[0].object = 'git:' + '1'.repeat(40),
        p => p.manifest.files[0].size++,
    ]) {
        const preview = structuredClone(modelPreview);
        change(preview);
        assert.equal(await verifiedManifest(preview), null, String(change));
    }
});

test('a matching digest cannot override manifest format, ordering or resource limits', async () => {
    for (const change of [
        m => m.licenses = [],
        m => m.licenses = ['<script>'],
        m => m.licenses = Array(65).fill('mit'),
        m => m.files.reverse(),
        m => m.files.push(m.files[1]),
        m => m.files = [],
        m => m.files[0].path = '../outside',
        m => m.files[0].path = 'a//b.json',
        m => m.files[0].path = 'a.zip',
        m => m.files[1].path = 'config.json/model.gguf',
        m => m.files[1].path = 'weights/model.json',
        m => m.files[0].path = 'a'.repeat(513),
        m => m.files[0].object = 'sha256:' + 'a'.repeat(40),
        m => m.files[0].size = -1,
        m => m.files[0].size = 1.5,
        m => m.files[0].size = 2**40,
    ]) {
        const preview = structuredClone(modelPreview);
        const m = preview.manifest;
        change(m);
        const body = {destination:'harbor.example.org/models/demo',
            files:m.files.map(({path, size, object}) => ({object, path, size})),
            licenses:m.licenses, model:preview.source, revision:preview.revision};
        m.digest = 'sha256:' + createHash('sha256').update(JSON.stringify(body)).digest('hex');
        assert.equal(await verifiedManifest(preview), null, String(change));
    }
});
