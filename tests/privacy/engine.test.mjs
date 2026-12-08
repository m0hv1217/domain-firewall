import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const ctx = vm.createContext({});
// 生产环境在启用隐私审计时加载 psl.js；隐私分析器用 getRootDomain 做 eTLD+1 同站判断。
vm.runInContext(fs.readFileSync(path.join(ROOT, 'psl.js'), 'utf8'), ctx);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'privacy-engine.js'), 'utf8'), ctx);
const Engine = ctx.PrivacyEngine;

const index = Engine.createIndex({
  trackerDomains: ['ads.example.com'],
  vendors: [{ vendorId: 7, name: 'Vendor Seven', domains: ['vendor.test'] }],
});
const at = 1_700_000_000_000;

test('normalizes hosts and rejects non-hosts', () => {
  assert.equal(Engine.normalizeHost(' Ads.Example.COM. '), 'ads.example.com');
  assert.equal(Engine.normalizeHost('https://ads.example.com/x'), null);
  assert.equal(Engine.normalizeHost('bad host'), null);
  assert.equal(Engine.normalizeSensitivity('bogus'), 'L2');
});

test('L1 records known tracker domains only', () => {
  const known = Engine.classify({ pageHost: 'www.example.com', requestHost: 'ads.example.com', resourceType: 'script', at }, index, 'L1');
  assert.equal(known.risk, 'known_tracker');
  assert.equal(known.confidence, 'high');
  assert.ok(known.signals.includes('known_tracker_domain'));

  const vendor = Engine.classify({ pageHost: 'www.example.com', requestHost: 'vendor.test', resourceType: 'script', at }, index, 'L1');
  assert.equal(vendor, null);
});

test('L2 records declared vendors but not generic third parties', () => {
  const vendor = Engine.classify({ pageHost: 'www.example.com', requestHost: 'vendor.test', resourceType: 'xmlhttprequest', at }, index, 'L2');
  assert.equal(vendor.risk, 'declared_vendor');
  assert.equal(vendor.vendorId, 7);
  assert.ok(vendor.signals.includes('different_site'));

  const unknown = Engine.classify({ pageHost: 'www.example.com', requestHost: 'cdn.other.test', resourceType: 'image', at }, index, 'L2');
  assert.equal(unknown, null);
});

test('L2 catches third-party ping/beacon as suspected', () => {
  const finding = Engine.classify({ pageHost: 'www.example.com', requestHost: 'beacon.other.test', resourceType: 'ping', method: 'POST', at }, index, 'L2');
  assert.equal(finding.risk, 'unknown_third_party');
  assert.ok(finding.signals.includes('beacon_request'));
});

test('L3 records generic third parties; L4 also same-site requests', () => {
  const unknown = Engine.classify({ pageHost: 'www.example.com', requestHost: 'cdn.other.test', resourceType: 'image', at }, index, 'L3');
  assert.equal(unknown.risk, 'unknown_third_party');

  assert.equal(Engine.classify({ pageHost: 'www.example.com', requestHost: 'www.example.com', resourceType: 'script', at }, index, 'L3'), null);
  const same = Engine.classify({ pageHost: 'www.example.com', requestHost: 'www.example.com', resourceType: 'script', at }, index, 'L4');
  assert.equal(same.risk, 'same_site');

  // eTLD+1：页面子域发出的同站请求不能被当成第三方；这正是旧 isSameHost 的误判。
  assert.equal(Engine.isSameSite('www.example.com', 'api.example.com'), true);
  assert.equal(Engine.isSameSite('www.example.com', 'evil-example.com'), false);
  assert.equal(Engine.classify({ pageHost: 'www.example.com', requestHost: 'api.example.com', resourceType: 'xmlhttprequest', at }, index, 'L3'), null);
  const sub = Engine.classify({ pageHost: 'www.example.com', requestHost: 'api.example.com', resourceType: 'xmlhttprequest', at }, index, 'L4');
  assert.equal(sub.risk, 'same_site');
  assert.ok(sub.signals.includes('same_site'));
});

test('without PSL only exact hosts are treated as same-site', () => {
  const bare = vm.createContext({});
  vm.runInContext(fs.readFileSync(path.join(ROOT, 'privacy-engine.js'), 'utf8'), bare);
  const E = bare.PrivacyEngine;
  assert.equal(E.isSameSite('www.example.com', 'api.example.com'), false);
  assert.equal(E.isSameSite('example.co.uk', 'attacker.co.uk'), false);
  assert.equal(E.isSameSite('www.example.com', 'www.example.com'), true);
});

test('mergeFinding aggregates count, signals and resource types', () => {
  const a = Engine.classify({ pageHost: 'www.example.com', requestHost: 'ads.example.com', resourceType: 'script', at }, index, 'L2');
  const b = Engine.classify({ pageHost: 'www.example.com', requestHost: 'ads.example.com', resourceType: 'image', at: at + 1 }, index, 'L2');
  const merged = Engine.mergeFinding(Engine.mergeFinding(null, a), b);
  assert.equal(merged.count, 2);
  assert.equal(merged.firstSeenAt, at);
  assert.equal(merged.lastSeenAt, at + 1);
  assert.deepEqual([...merged.resourceTypes].sort(), ['image', 'script']);
  assert.equal(merged.signals.filter((s) => s === 'known_tracker_domain').length, 1);
  assert.equal(Engine.findingKey(merged), 'www.example.com|ads.example.com|known_tracker|');
});
