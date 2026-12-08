import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const ctx = vm.createContext({});
vm.runInContext(fs.readFileSync(path.join(ROOT, 'consent-cmp.js'), 'utf8'), ctx);
const C = ctx.ConsentCmp;

test('classifies reject and accept text', () => {
  assert.equal(C.classifyText('Reject all'), 'reject');
  assert.equal(C.classifyText('仅必要'), 'reject');
  assert.equal(C.classifyText('Accept all'), 'accept');
  assert.equal(C.classifyText('同意全部'), 'accept');
  assert.equal(C.classifyText('Learn more'), null);
  assert.equal(C.classifyText('Necessary only'), 'reject');
  // "disagree" 含 "agree"，必须先识别为拒绝，不能点成同意。
  assert.equal(C.classifyText('I disagree'), 'reject');
  assert.equal(C.classifyText('Deny'), 'reject');
  assert.equal(C.classifyText('Accetta solo i cookie necessari'), 'reject');
  assert.equal(C.classifyText('拒绝'), 'reject');
  assert.equal(C.classifyText('接受并关闭'), 'accept');
  // 同一段文本里同时出现接受/拒绝时不分类，宁可不动也不误点。
  assert.equal(C.classifyText('Accept all and reject all'), null);
  assert.equal(C.isPreferencesText('More options'), true);
  assert.equal(C.isPreferencesText('OPTIONS'), true);
  assert.equal(C.isPreferencesText('Accept all'), false);
});

test('pickReject never picks accept buttons', () => {
  assert.equal(C.pickReject(['Accept all', 'Reject all']), 'Reject all');
  assert.equal(C.pickReject(['Accept all', 'Learn more']), null);
});

test('functional CMP selector groups are non-empty', () => {
  const groups = Object.values(C.CMP_SELECTORS);
  assert.ok(groups.length > 0);
  for (const selectors of groups) {
    assert.ok(Array.isArray(selectors) && selectors.length > 0);
  }
});
