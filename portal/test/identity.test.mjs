// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {claimMap, identityDraft, projectID, projectUpdate, trustDraft} from '../assets/identity.js';

const binding = {
    username:'wi-builder', robot_id:27, robot_name:'robot$demo+builder', federated_only:true,
    jwks_url:'https://issuer.example.org/keys', ca_bundle:'public', api_access:true,
    issuer_claims:{organization:'one'}, claim_paths:true, claims:{repository:'app'},
};
const publicSet = {keys:[{kty:'RSA', e:'AQAB', n:'fixture', kid:'public'}]};
const changes = {
    issuer:'https://issuer.example.org', subject:'build', audience:'registry', delegate:'27',
    rules:[['/team/name', 'demo']], inherited:[['groups', 'builders']], paths:true,
    source:'jwks_keys', value:JSON.stringify(publicSet), algorithm:'RS256',
};

test('delegation is scoped to one alias and never resubmits trust or robot permissions', () => {
    assert.deepEqual(projectUpdate('4', binding, 'workload', [['/team/name', 'qa']], false), {
        revision:'4', username:'wi-builder', subject:'workload', claims:{'/team/name':'qa'}, disabled:false,
    });
    assert.deepEqual(projectUpdate('4', binding, 'workload', [], true).claims, {});
    assert.throws(() => projectUpdate('', binding, 'workload', [], true));
    assert.throws(() => projectUpdate('1', binding, 'workload', [], 'false'));
    assert.throws(() => projectUpdate('1', binding, ' build ', [], false));
    assert.throws(() => projectUpdate('1', binding, 'é'.repeat(513), [], true));
    assert.throws(() => projectUpdate('1', binding, 'build', Array.from({length:32}, (_, i) =>
        [String(i), '"'.repeat(1024)]), false));
    assert.equal(projectID('43'), 43);
    for (const value of ['-1','0','003','1e3','1?project_id=2','9'.repeat(17),1]) assert.throws(() => projectID(value));
});

test('literal keys and escaped pointers remain exact, and ambiguous rules are refused', () => {
    const map = claimMap([['__proto__','literal'],['/team~1name/role~0id','dev']], true);
    assert.equal(Object.getPrototypeOf(map), Object.prototype);
    assert.equal(map.__proto__, 'literal');
    assert.equal(map['/team~1name/role~0id'], 'dev');
    assert.deepEqual(claimMap([['/team~x','value']], false), {'/team~x':'value'});
    for (const entries of [
        [['/team~x','value']], [['groups','x'],['groups','y']], [['xx','']], [['x','y\nz']],
        [['é'.repeat(129),'value']], [['x','ü'.repeat(513)]], [[' x','value']],
        Array.from({length:33}, (_, i) => [String(i), 'value']),
    ]) assert.throws(() => claimMap(entries, true));
});

test('offline and discovery drafts choose one key source and preserve the pinned robot', () => {
    const next = trustDraft(binding, changes);
    assert.equal(next.robot_id, binding.robot_id);
    assert.equal(next.api_access, true);
    assert.equal(next.jwks_url, undefined);
    assert.equal(next.ca_bundle, undefined);
    assert.deepEqual(next.jwks_keys, publicSet);
    assert.deepEqual(next.issuer_claims, {groups:'builders'});
    assert.deepEqual(next.claims, {'/team/name':'demo'});
    assert.equal(next.delegate_project_id, 27);
    assert.equal(binding.ca_bundle, 'public');
    const url = 'https://issuer.example.org/.well-known/openid-configuration';
    const remote = trustDraft(next, {...changes, source:'discovery_url', value:url, delegate:''});
    assert.equal(remote.discovery_url, url);
    assert.equal(remote.jwks_keys, undefined);
    assert.equal(remote.jwks_url, undefined);
    assert.equal(remote.delegate_project_id, undefined);
    assert.throws(() => trustDraft({...binding, level:'system'}, changes));
    assert.throws(() => trustDraft({...binding, federated_only:false}, changes));
});

test('the raw editor and guided draft both reject private, symmetric and malformed key sets', () => {
    const draft = set => identityDraft(JSON.stringify({bindings:[{jwks_keys:set}]}));
    assert.deepEqual(draft(publicSet).bindings[0].jwks_keys, publicSet);
    for (const invalid of [
        {}, null, {keys:[]}, {keys:[{kty:'oct', k:'secret'}]}, {keys:[{kty:'EC', d:'secret'}]},
        ...['d','p','q','dp','dq','qi','oth','k'].map(name => ({keys:[{kty:'RSA',[name]:'secret'}]})),
    ]) {
        assert.throws(() => draft(invalid), /public JWKS/);
        assert.throws(() => trustDraft(binding, {...changes,value:JSON.stringify(invalid)}), /public JWKS/);
    }
    assert.throws(() => identityDraft('{"bindings":[{"jwks_keys":"secret"}]}'), /public JWKS/);
    assert.throws(() => identityDraft('{"bindings":[{"ca_bundle":"-----BEGIN PRIVATE KEY-----"}]}'), /public keys/);
    assert.throws(() => identityDraft('{"bindings":[surely-secret]}'), error => !error.message.includes('surely-secret'));
});

test('reject conflicting key IDs, invalid algorithms and off-origin discovery before validation', () => {
    assert.throws(() => trustDraft(binding, {...changes, source:'discovery_url', value:'https://other.example.org/.well-known/openid-configuration'}));
    const first = publicSet.keys[0];
    const update = keys => trustDraft(binding, {...changes, value:JSON.stringify({keys})});
    for (const keys of [
        [first,first], [first,{...first,kid:''}], [{...first,key_ops:['sign']}], [{...first,alg:'ES256'}],
        [{...first,kty:'EC'}], Array.from({length:33}, (_, i) => ({...first,kid:String(i)})),
    ]) assert.throws(() => update(keys));
    assert.equal(update([first,{...first,kid:'two',key_ops:['verify']}]).jwks_keys.keys.length, 2);
});
