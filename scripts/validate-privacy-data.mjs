// 离线校验 privacy/ 下的生产数据。失败退出码 1。
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateTrackerData, validateVendorData } from './privacy-data-lib.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const checks = [
  ['privacy/tracker-domains.json', validateTrackerData],
  ['privacy/vendor-domains.json', validateVendorData],
];

let failed = false;
for (const [rel, validate] of checks) {
  const abs = path.join(ROOT, rel);
  if (!fs.existsSync(abs)) {
    console.error(`MISSING ${rel}`);
    failed = true;
    continue;
  }
  let data;
  try {
    data = JSON.parse(fs.readFileSync(abs, 'utf8'));
  } catch (e) {
    console.error(`INVALID_JSON ${rel}: ${e.message}`);
    failed = true;
    continue;
  }
  const result = validate(data);
  if (!result.ok) {
    failed = true;
    console.error(`INVALID ${rel}`);
    for (const e of result.errors) console.error(' - ' + e);
  } else {
    console.log(`OK ${rel}`);
  }
}
if (failed) process.exit(1);
