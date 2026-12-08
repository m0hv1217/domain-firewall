import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const ctx = vm.createContext({});
vm.runInContext(fs.readFileSync(path.join(ROOT, 'consent-policies.js'), 'utf8'), ctx);
const P = ctx.ConsentPolicies;

test('defaults to ask and validates modes', () => {
  assert.equal(P.DEFAULT_MODE, 'ask');
  assert.equal(P.normalizeMode('observe'), 'observe');
  assert.equal(P.normalizeMode('bogus'), 'ask');
});

test('exact host wins over subdomain policy', () => {
  const policies = [
    { host: 'example.com', mode: 'quarantine', includeSubdomains: true, ttlMs: 300000 },
    { host: 'a.example.com', mode: 'allow', includeSubdomains: false, ttlMs: 300000 },
  ];
  assert.equal(P.resolvePolicy('a.example.com', policies), 'allow');
  assert.equal(P.resolvePolicy('b.example.com', policies), 'quarantine');
});

test('resolvePolicyEntry returns matched policy so TTL follows the site', () => {
  const policies = [
    { host: 'example.com', mode: 'quarantine', includeSubdomains: true, ttlMs: 600000 },
    { host: 'a.example.com', mode: 'observe', includeSubdomains: false, ttlMs: 120000 },
  ];
  assert.equal(P.resolvePolicyEntry('a.example.com', policies).ttlMs, 120000);
  assert.equal(P.resolvePolicyEntry('b.example.com', policies).ttlMs, 600000);
  assert.equal(P.resolvePolicyEntry('elsewhere.test', policies), null);
});

test('subdomain boundary does not match evil-example.com', () => {
  const policies = [{ host: 'example.com', mode: 'observe', includeSubdomains: true, ttlMs: 300000 }];
  assert.equal(P.resolvePolicy('evil-example.com', policies), 'ask');
  assert.equal(P.resolvePolicy('x.example.com', policies), 'observe');
});

test('sanitize and validate reject duplicates / bad hosts', () => {
  const result = P.validatePolicies([
    { host: 'Example.com', mode: 'quarantine', includeSubdomains: false, ttlMs: 1 },
    { host: 'example.com', mode: 'observe', includeSubdomains: false, ttlMs: 1 },
    { host: 'bad host', mode: 'observe' },
  ]);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('duplicate')));
  assert.ok(result.errors.some((e) => e.includes('invalid')));
  assert.equal(result.policies[0].ttlMs, P.TTL_MIN_MS);
});

test('upsert replaces same host and remove works', () => {
  let list = P.upsertPolicy([], { host: 'example.com', mode: 'ask', ttlMs: 300000 });
  list = P.upsertPolicy(list, { host: 'example.com', mode: 'quarantine', ttlMs: 600000 });
  assert.equal(list.length, 1);
  assert.equal(list[0].mode, 'quarantine');
  assert.equal(P.removePolicy(list, 'example.com').length, 0);
});
