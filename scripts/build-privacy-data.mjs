// 从静态规则集派生 privacy/tracker-domains.json。
// 规则集是构建产物（rules/），本地没有时回退到 dist/chrome/rules（仅开发便利）。
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  PRIVACY_SCHEMA_VERSION,
  deriveTrackerDomains,
  validateTrackerData,
} from './privacy-data-lib.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT = path.join(ROOT, 'privacy', 'tracker-domains.json');
const CANDIDATES = [
  { name: 'easylist', paths: ['rules/easylist.json', 'dist/chrome/rules/easylist.json'] },
  { name: 'adguard-base', paths: ['rules/adguard-base.json', 'dist/chrome/rules/adguard-base.json'] },
];

function readRuleset(name, paths) {
  for (const rel of paths) {
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) continue;
    const rules = JSON.parse(fs.readFileSync(abs, 'utf8'));
    if (!Array.isArray(rules)) throw new Error(`${rel} is not an array`);
    return { name, rules, source: rel };
  }
  throw new Error(`missing ruleset ${name}: tried ${paths.join(', ')}`);
}

const loaded = {};
const sources = [];
for (const { name, paths } of CANDIDATES) {
  const { rules, source } = readRuleset(name, paths);
  loaded[name] = rules;
  sources.push(source);
}

const data = deriveTrackerDomains(loaded);
const result = validateTrackerData(data);
if (!result.ok) {
  console.error('派生数据未通过校验：');
  for (const e of result.errors) console.error(' - ' + e);
  process.exit(1);
}

fs.mkdirSync(path.dirname(OUT), { recursive: true });
fs.writeFileSync(OUT, JSON.stringify(data, null, 2) + '\n');
console.log(`wrote ${path.relative(ROOT, OUT)}: ${data.domains.length} domains from ${sources.join(' + ')}`);
console.log(`schemaVersion=${PRIVACY_SCHEMA_VERSION} generatedAt=${data.generatedAt}`);
