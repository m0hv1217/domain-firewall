import test from 'node:test';
import assert from 'node:assert/strict';
import {
  deriveTrackerDomains,
  validateTrackerData,
  validateVendorData,
} from '../../scripts/privacy-data-lib.mjs';

const iso = '2026-12-06T00:00:00.000Z';

test('valid tracker data passes', () => {
  const data = { schemaVersion: 1, generatedAt: iso, sources: ['easylist'], domains: ['ads.example.com', 'tracker.test'] };
  assert.deepEqual(validateTrackerData(data), { ok: true, errors: [] });
});

test('tracker data rejects duplicates and bad hosts', () => {
  const data = {
    schemaVersion: 1,
    generatedAt: iso,
    sources: ['easylist'],
    domains: ['ads.example.com', 'ads.example.com', 'https://bad.test/x', 'UPPER.test'],
  };
  const result = validateTrackerData(data);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('duplicate')));
  assert.ok(result.errors.some((e) => e.includes('invalid domain')));
});

test('tracker data rejects missing fields', () => {
  const result = validateTrackerData({ schemaVersion: 1, generatedAt: 'not-a-date', sources: [], domains: [] });
  assert.equal(result.ok, false);
  assert.ok(result.errors.length >= 2);
});

test('empty vendor data is valid', () => {
  const data = { schemaVersion: 1, generatedAt: iso, vendors: [] };
  assert.deepEqual(validateVendorData(data), { ok: true, errors: [] });
});

test('vendor duplicates and cross-vendor domains are rejected', () => {
  const data = {
    schemaVersion: 1,
    generatedAt: iso,
    vendors: [
      { vendorId: 1, name: 'A', domains: ['a.test'], source: 'manual', confidence: 0.8, updatedAt: iso },
      { vendorId: 1, name: 'B', domains: ['b.test'], source: 'manual', confidence: 1.2, updatedAt: iso },
      { vendorId: 2, name: 'C', domains: ['a.test'], source: 'manual', confidence: 0.5, updatedAt: iso },
    ],
  };
  const result = validateVendorData(data);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('duplicate vendorId')));
  assert.ok(result.errors.some((e) => e.includes('confidence')));
  assert.ok(result.errors.some((e) => e.includes('mapped to multiple vendors')));
});

test('derive keeps explicit block hosts from requestDomains and urlFilter', () => {
  const data = deriveTrackerDomains({
    easylist: [
      { action: { type: 'block' }, condition: { requestDomains: ['ads.example.com', 'ads.example.com'] } },
      { action: { type: 'allow' }, condition: { requestDomains: ['allow.example.com'] } },
      { action: { type: 'block' }, condition: { urlFilter: '||path-only.example.com^' } },
      { action: { type: 'block' }, condition: { urlFilter: '||cacheserve.*/promodisplay/' } },
      { action: { type: 'block' }, condition: { requestDomains: ['bad host'] } },
    ],
  }, { generatedAt: iso });
  assert.deepEqual(data.sources, ['easylist']);
  assert.deepEqual(data.domains, ['ads.example.com', 'path-only.example.com']);
  assert.equal(validateTrackerData(data).ok, true);
});

test('derive rejects non-array rulesets', () => {
  assert.throws(() => deriveTrackerDomains({ easylist: {} }), /must be an array/);
});
