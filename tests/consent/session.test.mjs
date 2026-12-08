import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const ctx = vm.createContext({});
vm.runInContext(fs.readFileSync(path.join(ROOT, 'consent-session.js'), 'utf8'), ctx);
const S = ctx.ConsentSession;

test('creates bounded session and expires', () => {
  const s = S.createSession({ tabId: 7, pageHost: 'example.com', mode: 'quarantine', ttlMs: 1 }, 1000);
  assert.equal(s.mode, 'quarantine');
  assert.equal(s.expiresAt, 1000 + S.MIN_TTL_MS);
  assert.equal(S.isExpired(s, 2000), false);
  assert.equal(S.isExpired(s, 1000 + S.MIN_TTL_MS), true);
  assert.equal(s.rejectState, 'attempted');
  assert.equal(s.rejectEvidence, null);
  assert.equal(s.attemptCount, 0);
});

test('tracks reject confirmation separately from session lifecycle', () => {
  const s = S.createSession({ tabId: 7, pageHost: 'example.com', mode: 'observe', attemptCount: 2 }, 1000);
  assert.equal(s.attemptCount, 2);
  S.applyRejectState(s, 'confirmed', 'banner_hidden', 2000);
  assert.equal(s.rejectState, 'confirmed');
  assert.equal(s.rejectEvidence, 'banner_hidden');
  assert.equal(s.confirmedAt, 2000);
  const ended = S.endSession(s, 'ended', 3000);
  assert.equal(ended.status, 'ended');
  assert.equal(ended.rejectState, 'confirmed');
  assert.equal(S.sanitizeRejectState('bogus'), 'unconfirmed');
  assert.equal(S.sanitizeRejectState('verifying'), 'verifying');
});

test('sanitizes findings and never keeps values', () => {
  const f = S.sanitizeFinding({ requestHost: 'tracker.test', cookieHeaderPresent: true, authHeaderPresent: true, at: 5 });
  assert.equal(f.cookieHeaderPresent, true);
  assert.equal(f.requestHost, 'tracker.test');
  assert.equal(Object.prototype.hasOwnProperty.call(f, 'cookie'), false);
});
