// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import {
    adminEnabled, artifactLink, artifactURL, availableRobot, cronExpression, isHarborAdmin, parsePolicy, portalFlags,
    projectLinks, readBookmarks, record, refreshSeconds, repository, robotBinding, themeOverrides, viewPath,
} from '../assets/model.js';

const current = '/harbor/projects/5/repositories/group%2Fapp/artifacts-tab';
const load = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8');

test('disabled image defaults and enabled branding sample', () => {
    const flags = JSON.parse(load('assets/features.json'));
    assert.deepEqual(flags, {branding:false, saml:false, bookmarks:false, workloadIdentity:false, administration:false, organizations:false, reports:false, packages:false});
    const settings = JSON.parse(load('examples/setting.json'));
    assert.match(settings.headerBgColor.lightMode, /^#[0-9a-f]{6}$/i);
    for (const file of [settings.loginBgImg, settings.product.logo]) assert.match(load('examples/' + file), /^<svg /);
});

test('the SAML login switch can only come from the mounted Portal file', () => {
    const off = {administration:true, saml:false};
    assert.equal(portalFlags(off, {saml:true}).saml, false);
    assert.equal(portalFlags({administration:true}, {saml:true}).saml, undefined);
    assert.equal(portalFlags({...off, saml:true}, {saml:false}).saml, true);
});

test('effective administrator status matches Harbor for local and external roles', () => {
    for (const sysadmin_flag of [true, false, null, undefined, 'true', 1]) {
        for (const admin_role_in_auth of [true, false, null, undefined, 'true', 1]) {
            assert.equal(isHarborAdmin({sysadmin_flag, admin_role_in_auth}),
                sysadmin_flag === true || admin_role_in_auth === true);
        }
    }
});

test('privileged tabs require each flag and an effective system administrator', () => {
    for (const name of ['workloadIdentity', 'administration', 'reports']) {
        const flags = {[name]:true};
        for (const stale of [null, {}, {sysadmin_flag:'true'}, {sysadmin_flag:false}, {admin_role_in_auth:'true'},
            {admin_role_in_auth:false, sysadmin_flag:false}, {has_admin_role:true}]) {
            assert.equal(adminEnabled(flags, stale, name), false);
        }
        for (const admin of [{sysadmin_flag:true}, {sysadmin_flag:false, admin_role_in_auth:true}]) {
            assert.equal(adminEnabled({[name]:'true'}, admin, name), false);
            assert.equal(adminEnabled({}, admin, name), false);
            assert.equal(adminEnabled(flags, admin, name), true);
            assert.equal(adminEnabled({bookmarks:true}, admin, 'bookmarks'), false);
        }
    }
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

test('public overrides are typed preferences and cannot enable administration', () => {
    const local = {bookmarks:true, administration:false};
    const active = {...local, administration:true};
    assert.deepEqual(portalFlags(local, {administration:true, bookmarks:false}), local);
    for (const data of [null, {}, {administration:false, bookmarks:'true', unexpected:true, reports:true, organizations:true}]) {
        assert.deepEqual(portalFlags(active, data), active);
    }
    assert.deepEqual(portalFlags(active, {bookmarks:false, branding:true}), {...active, bookmarks:false, branding:true});
});

test('link drafts preserve ranked destinations and reject invalid mappings', () => {
    assert.deepEqual(projectLinks([]), {projects:{}});
    assert.deepEqual(projectLinks([[' demo ', ['prod', 'base']]]), {projects:{demo:['prod','base']}});
    assert.deepEqual(projectLinks([['constructor', ['library']]]).projects.constructor, ['library']);
    for (const invalid of [
        [['demo', []]], [['demo', ['demo']]], [['demo', ['base',' base']]],
        [['Demo', ['base']]], [['demo', ['bad/input']]], [['x'.repeat(256), ['base']]],
        [['demo', ['prod']], ['demo', ['base']]], [['demo', Array.from({length:17}, (_, i) => 'p' + i)]],
    ]) assert.throws(() => projectLinks(invalid));
});

test('cron input requires minute alignment and six fields', () => {
    assert.equal(cronExpression(' 0  30 2 * * * '), '0 30 2 * * *');
    for (const invalid of ['', '1 0 2 * * *', '0 2 * * *']) assert.throws(() => cronExpression(invalid));
});

test('branding permits plain text, local images and hex colors only', () => {
    const theme = {name:'<Registry>', loginImage:'/images/team/back-1.jpg', logoDark:'/images/icon.1.svg', headerLight:'#34d648'};
    assert.deepEqual(themeOverrides({...theme, introduction:'', unknown:'ignored'}), theme);
    assert.deepEqual(themeOverrides(null), {});
    for (const logoLight of ['/api/admin.png', '/images//icon.ico', '/images/.hidden.svg', '/images/a.svg?redirect',
        '/images/../hidden.svg', '/images/%2e%2e/admin.ico', '//external/logo.svg', 'url(https://example.org)', '/images/image.bmp']) {
        assert.throws(() => themeOverrides({logoLight}));
    }
    for (const headerDark of ['#fff', '#12345678', 'black', 'red;display:none', '#000000\n']) {
        assert.throws(() => themeOverrides({headerDark}));
    }
    for (const name of [' leading', 'trailing ', 'one\ntwo', 'a\u0080', 1, false, 'a'.repeat(81)]) {
        assert.throws(() => themeOverrides({name}));
    }
    const name = '🌐'.repeat(80);
    assert.equal(themeOverrides({name}).name, name);
});

test('robot drafts keep mounted scope settings and require opt-in for system accounts', () => {
    const system = {id:9, level:'system', name:'robot$release', expires_at:-1};
    const policy = {allow_system_robots:true, secretless_system_prefix:'sso-', bindings:[]};
    const account = robotBinding(system, 'system', policy, 'https://registry.test');
    assert.equal(account.level, 'system');
    assert.equal(account.robot_name, system.name);
    assert.equal(account.federated_only, true);
    assert.equal(account.robot_id, 9);
    assert.throws(() => robotBinding(system, 'system', {bindings:[]}, ''));
    assert.throws(() => robotBinding(system, 'project', policy, ''));
    policy.bindings.push(account);
    assert.throws(() => robotBinding(system, 'system', policy, ''));
    assert.deepEqual(parsePolicy(JSON.stringify(policy)), policy);
    for (const invalid of [{level:'project'}, {disable:true}, {disabled:true}, {editable:false}, {expires_at:123},
        {name:'robot$team+build'}, {name:''}, {id:0}, {id:Number.MAX_SAFE_INTEGER + 1}]) {
        assert.equal(availableRobot({...system, ...invalid}, 'system'), false);
    }
    const project = {id:5, name:'robot$team+build', level:'project'};
    const regular = robotBinding(project, 'project', {bindings:[]}, 'https://registry.test');
    assert.equal('level' in regular, false);
    assert.equal(regular.federated_only, true);
});

test('cache freshness requires bounded whole seconds and an explicit separate reset', () => {
    assert.equal(refreshSeconds('60'), 60);
    assert.equal(refreshSeconds('86400'), 86400);
    for (const bad of ['0', '59', '86401', '1e3', '60.5', '-100', '']) assert.throws(() => refreshSeconds(bad));
});
