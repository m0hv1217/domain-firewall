import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const source = fs.readFileSync(path.join(ROOT, 'background.js'), 'utf8');
const match = source.match(/\/\/ <audit-limiter-helper>([\s\S]*?)\/\/ <\/audit-limiter-helper>/);
assert.ok(match, 'background.js must expose the audit limiter helper markers');
const api = new Function(match[1] + '\nreturn { createMinuteKeyLimiter, makeForbiddenAuditKey };')();

test('audit key combines message type and site', () => {
  const a = api.makeForbiddenAuditKey('media-session', 'a.test');
  const b = api.makeForbiddenAuditKey('media-session', 'b.test');
  const c = api.makeForbiddenAuditKey('media-session', '');
  assert.equal(a, 'media-session|a.test');
  assert.notEqual(a, b);
  assert.equal(c, 'media-session|unknown');
});

test('same key is throttled for one minute, different sites are independent', () => {
  const limiter = api.createMinuteKeyLimiter({ maxKeys: 50, windowMs: 60000 });
  assert.equal(limiter.shouldRecord('media-session|a.test', 0), true);
  assert.equal(limiter.shouldRecord('media-session|a.test', 1000), false);
  assert.equal(limiter.shouldRecord('media-session|b.test', 1000), true);
  assert.equal(limiter.size(), 2);
  assert.equal(limiter.shouldRecord('media-session|a.test', 60000), true);
});

test('key table caps at 50 and evicts the earliest inserted key', () => {
  const limiter = api.createMinuteKeyLimiter({ maxKeys: 50, windowMs: 60000 });
  for (let i = 0; i < 50; i++) assert.equal(limiter.shouldRecord('type|s' + i + '.test', 0), true);
  assert.equal(limiter.size(), 50);
  assert.equal(limiter.shouldRecord('type|s50.test', 0), true);
  assert.equal(limiter.size(), 50);
  // s1 is still tracked and remains throttled.
  assert.equal(limiter.shouldRecord('type|s1.test', 1000), false);
  // s0 was evicted, so a second record inside the window is allowed again; adding it evicts s1.
  assert.equal(limiter.shouldRecord('type|s0.test', 1000), true);
});