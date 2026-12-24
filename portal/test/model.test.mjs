// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {adminEnabled, artifactLink, artifactURL, parsePolicy, readBookmarks, record, repository, viewPath} from '../assets/model.js';

const current = '/harbor/projects/5/repositories/group%2Fapp/artifacts-tab';
const load = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8');

test('disabled image defaults and enabled branding sample', () => {
    const flags = JSON.parse(load('assets/features.json'));
    assert.deepEqual(flags, {branding:false, bookmarks:false, workloadIdentity:false});
    const settings = JSON.parse(load('examples/setting.json'));
    assert.match(settings.headerBgColor.lightMode, /^#[0-9a-f]{6}$/i);
    for (const file of [settings.loginBgImg, settings.product.logo]) assert.match(load('examples/' + file), /^<svg /);
});

test('only authenticated administrator view is eligible for identity tools', () => {
    for (const stale of [null, {}, {sysadmin_flag:'true'}, {sysadmin_flag:false}]) {
        assert.equal(adminEnabled({workloadIdentity:true}, stale), false);
    }
    assert.equal(adminEnabled({workloadIdentity:false}, {sysadmin_flag:true}), false);
    assert.equal(adminEnabled({workloadIdentity:true}, {sysadmin_flag:true}), true);
});

test('saved routes exclude external URLs, login flows, fragments and unknown parameters', () => {
    for (const path of ['//outside.invalid/harbor/projects', 'javascript:alert(1)', '/api/v2.0/projects',
        '/harbor/projects/../../account/sign-in', '/harbor/projects/%2e%2e/reset',
        '/harbor/projects-and-more', 'https://registry.invalid/harbor/projects']) {
        assert.equal(viewPath(path), null);
    }
    assert.equal(viewPath(current + '?q=tag%3Da&page=2&code=bad&redirect_url=x#token'), current + '?q=tag%3Da&page=2');
});

test('project, filtered repository and live tag bookmarks round trip and reject invalid input', () => {
    const records = [
        record(' Projects ', '/harbor/projects'),
        record('Demos', '/harbor/projects/5/repositories', '', 'name=~demo'),
        record('Builds', current),
        record('Deployment', current, 'stable-4.3'),
    ];
    assert.equal(records[0].title, 'Projects');
    assert.deepEqual(readBookmarks(JSON.stringify(records)), records);
    for (const data of [null, '{}', '[', '[null,1,{"title":"bad","href":"//evil"}]']) {
        assert.deepEqual(readBookmarks(data), []);
    }
    assert.throws(() => record(' ', current));
    assert.throws(() => record('Tag', '/harbor/projects', 'stable'));
    assert.throws(() => record('Tag', current, 'stable', 'name=~demo'));
    assert.throws(() => record('Tag', current, '../test'));
});

test('nested repository paths are double-encoded in API requests and resolved to digest pages', () => {
    const repo = repository(current);
    assert.equal(repo.name, 'group/app');
    assert.equal(artifactURL(repo, 'demo', 'latest'), '/api/v2.0/projects/demo/repositories/group%252Fapp/artifacts/latest');
    const digest = 'sha256:' + 'b'.repeat(64);
    assert.equal(artifactLink(repo, digest), current + '/artifacts/' + digest);
    assert.throws(() => artifactLink(repo, 'invalid'));
    assert.equal(repository('/harbor/projects/5/repositories/a%2F..%2Fapp'), null);
    assert.equal(repository('/harbor/projects/5/repositories/%zz'), null);
});

test('policy drafts retain new robot settings and reject private keys before submission', () => {
    const config = {secretless_prefix:'federated-', bindings:[{username:'wi-1', federated_only:true}]};
    assert.deepEqual(parsePolicy(JSON.stringify(config)), config);
    assert.throws(() => parsePolicy('{broken'));
    assert.throws(() => parsePolicy('{"bindings":"array"}'));
    assert.throws(() => parsePolicy('{"bindings":[{"ca_bundle":"-----BEGIN RSA PRIVATE KEY-----"}]}'));
});
