// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {clientGuide, nixDetails, packageURL, usage} from '../assets/packages.js';

const host = 'https://registry.test:8443';
const guide = (format, mode = 'hosted', publish = true) => clientGuide(host, 'demo', {format, mode, publish});
const read = '1.2.3';

test('package guides follow the authenticated canonical path for all seven clients', () => {
    for (const format of ['cargo', 'npm', 'pypi', 'maven', 'nix', 'go', 'homebrew']) {
        const item = guide(format);
        assert.equal(item.base, host + '/api/cp/v1/pkg/' + format + '/demo/');
        assert.ok(item.setup.includes(item.base.slice(0, -1)));
        assert.ok(item.auth.length > 20);
        assert.equal(!!item.publish, !['go','homebrew'].includes(format));
        assert.equal(guide(format, 'cache').publish, undefined);
        assert.equal(guide(format, 'external', false).publish, undefined);
        assert.equal(guide(format, 'hosted', 'true').publish, undefined);
    }
    assert.match(guide('cargo').setup, /index = "sparse\+https:\/\/registry.test:8443\/api\/cp\/v1\/pkg\/cargo\/demo\/"/);
    assert.ok(guide('npm').setup.includes('//registry.test:8443/api/cp/v1/pkg/npm/demo/:_auth=${HARBOR_NPM_AUTH}'));
    assert.ok(guide('pypi').setup.endsWith('/simple/'));
    assert.ok(!guide('go').setup.includes('direct'));
    assert.ok(guide('homebrew').setup.includes('NO_FALLBACK=1'));
});

test('selectors reject extra fields and encode scopes, group IDs and build metadata', () => {
    assert.equal(packageURL('demo'), '/api/cp/v1/packages?project=demo');
    assert.ok(packageURL('demo', 'npm', '@group/fixture').endsWith('name=%40group%2Ffixture'));
    assert.ok(packageURL('demo', 'maven', 'org.example:fixture').endsWith('name=org.example%3Afixture'));
    assert.ok(packageURL('demo', 'go', 'example.org/fixture').endsWith('name=example.org%2Ffixture'));
    assert.ok(packageURL('demo', 'cargo', 'Base', '1.0.1+ci').endsWith('version=1.0.1%2Bci'));
    assert.throws(() => packageURL('demo', 'npm', 'hello', '1.1.0'));
    assert.throws(() => packageURL('demo', 'cargo', 'hello', 'x'.repeat(129)));
    for (const format of ['nix', 'other', 'constructor', '__proto__']) {
        assert.throws(() => packageURL('demo', format, 'foo'));
    }
});

test('client examples contain no references to unrelated endpoints or untrusted shell options', () => {
    for (const invalid of ['http://unsafe.test', 'https://user:pass@example.org', 'https://example.org/path',
        'https://unsafe.test?key=abc', 'https://unsafe.test;bad', 'https://unsafe.test#change']) {
        assert.throws(() => clientGuide(invalid, 'demo', {format:'cargo', mode:'hosted'}));
    }
    for (const bad of ['Demo', '../elsewhere', '-foo', 'a/b', 'foo\nbar', 'foo?bar', 'foo&&bar', '%20demo']) {
        assert.throws(() => packageURL(bad));
        assert.throws(() => clientGuide(host, bad, {format:'go', mode:'hosted'}));
    }
    for (const bad of ['pkg;run', 'x$(unsafe)', 'pkg\n--install', "pkg'arg", '--version', '../demo', 'a?x', 'a|b']) {
        for (const format of ['npm','cargo','homebrew','maven','go','pypi']) {
            assert.deepEqual(usage(format, bad, {version:read}), []);
            assert.deepEqual(usage(format, guide(format).placeholder, {version:bad}), []);
        }
    }
});

test('Nix lookups bind one store hash to a safe path, digest and exact NAR size', () => {
    const hash = guide('nix').placeholder;
    const item = {
        store_path:'/nix/store/' + hash + '-test-1.0',
        nar_size:'9007199254740993', nar_hash:'sha256:' + 'a'.repeat(64),
    };
    assert.equal(packageURL('demo', 'nix', hash), '/api/cp/v1/packages?project=demo&format=nix&name=' + hash);
    for (const invalid of [hash + '.narinfo', hash.slice(1), hash.toUpperCase(), 'e'.repeat(32), item.store_path]) {
        assert.throws(() => packageURL('demo', 'nix', invalid), /store hash/);
    }
    assert.deepEqual(nixDetails(hash, item), {
        path:item.store_path, digest:item.nar_hash, bytes:9007199254740993n.toLocaleString(),
    });
    assert.deepEqual(usage('nix', hash, {version:'1.0'}), []);
    for (const invalid of [{store_path:item.store_path.replace(hash, '1'.repeat(32))},
        {store_path:'/../store/' + hash + '-artifact'}, {store_path:item.store_path + '$(bad)'},
        {store_path:item.store_path + '<img>'}, {store_path:'https://example.org/' + hash + '-file'},
        {nar_hash:'sha256:BAD'}, {nar_size:'0'}, {nar_size:12}, {nar_size:'18446744073709551616'}]) {
        assert.throws(() => nixDetails(hash, {...item, ...invalid}), /Invalid Nix metadata/);
    }
});

test('installation snippets pin the selected release and hide yanked versions', () => {
    for (const format of ['npm','cargo','maven','go']) {
        const {placeholder} = guide(format);
        const commands = usage(format, placeholder, {version:read});
        assert.ok(commands.length);
        for (const [, value] of commands) assert.ok(value.includes(placeholder) && value.includes(read));
        assert.deepEqual(usage(format, placeholder, {version:read, yanked:true}), []);
    }
    assert.equal(usage('cargo','fixture',{version:read})[0][1], 'cargo add fixture@=1.2.3 --registry harbor');
    assert.equal(usage('homebrew','openssl@3',{version:read})[0][1], 'brew fetch --force-bottle openssl@3');
});

test('wheel download requires an available generic Python 3 wheel on the selected release', () => {
    const release = {version:read, pypi:{wheel:true, source:false, generic_py3:true}};
    const download = [['Download wheel', 'python3 -m pip download --only-binary=:all: --no-deps fixture==1.2.3']];
    for (const source of [true, false]) {
        const pypi = {...release.pypi, source};
        assert.deepEqual(usage('pypi', 'fixture', {...release, pypi}), download);
        assert.deepEqual(usage('pypi', 'fixture', {...release, pypi:{...pypi, generic_py3:false}}), []);
    }
    assert.deepEqual(usage('pypi', 'fixture', {...release, yanked:true}), []);
    assert.deepEqual(usage('pypi', 'fixture;bad', release), []);
    assert.deepEqual(usage('pypi', 'fixture', {...release,version:'1.0;bad'}), []);
    for (const pypi of [undefined, null, {}, {source:true,wheel:false,generic_py3:false},
        {source:true,wheel:false,generic_py3:true}, {wheel:true,source:true,generic_py3:'true'}]) {
        assert.deepEqual(usage('pypi', 'fixture', {version:read, pypi}), []);
    }
});
