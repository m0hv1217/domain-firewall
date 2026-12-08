// Privacy Intelligence 数据 schema 与离线校验。
// 只给构建脚本/单元测试使用；不进扩展运行时。

export const PRIVACY_SCHEMA_VERSION = 1;
export const MAX_TRACKER_DOMAINS = 50000;
export const MAX_VENDORS = 5000;

const HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

export function normalizeHost(raw) {
  if (typeof raw !== 'string') return null;
  const host = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!host || host.length > 253) return null;
  if (host.includes('/') || host.includes(':') || host.includes('*') || host.includes('?')) return null;
  if (!HOST_RE.test(host)) return null;
  return host;
}

function isPlainObject(v) {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

function isoLike(v) {
  return typeof v === 'string' && !Number.isNaN(Date.parse(v));
}

export function validateTrackerData(data, { maxDomains = MAX_TRACKER_DOMAINS } = {}) {
  const errors = [];
  if (!isPlainObject(data)) return { ok: false, errors: ['root must be an object'] };
  if (data.schemaVersion !== PRIVACY_SCHEMA_VERSION) errors.push('schemaVersion must be 1');
  if (!isoLike(data.generatedAt)) errors.push('generatedAt must be an ISO date');
  if (!Array.isArray(data.sources) || data.sources.length === 0) {
    errors.push('sources must be a non-empty array');
  } else {
    for (const s of data.sources) if (typeof s !== 'string' || !s.trim()) errors.push('sources must contain non-empty strings');
  }
  if (!Array.isArray(data.domains)) {
    errors.push('domains must be an array');
  } else {
    if (data.domains.length > maxDomains) errors.push(`domains exceeds ${maxDomains}`);
    const seen = new Set();
    for (const raw of data.domains) {
      const host = normalizeHost(raw);
      if (!host || host !== raw) errors.push(`invalid domain: ${String(raw).slice(0, 80)}`);
      else if (seen.has(host)) errors.push(`duplicate domain: ${host}`);
      else seen.add(host);
    }
  }
  return { ok: errors.length === 0, errors };
}

export function validateVendorData(data, { maxVendors = MAX_VENDORS } = {}) {
  const errors = [];
  if (!isPlainObject(data)) return { ok: false, errors: ['root must be an object'] };
  if (data.schemaVersion !== PRIVACY_SCHEMA_VERSION) errors.push('schemaVersion must be 1');
  if (!isoLike(data.generatedAt)) errors.push('generatedAt must be an ISO date');
  if (!Array.isArray(data.vendors)) {
    errors.push('vendors must be an array');
  } else {
    if (data.vendors.length > maxVendors) errors.push(`vendors exceeds ${maxVendors}`);
    const vendorIds = new Set();
    const allDomains = new Set();
    for (const v of data.vendors) {
      if (!isPlainObject(v)) { errors.push('vendor must be an object'); continue; }
      if (!Number.isInteger(v.vendorId) || v.vendorId <= 0) errors.push('vendorId must be a positive integer');
      else if (vendorIds.has(v.vendorId)) errors.push(`duplicate vendorId: ${v.vendorId}`);
      else vendorIds.add(v.vendorId);
      if (typeof v.name !== 'string' || !v.name.trim()) errors.push('vendor.name is required');
      if (typeof v.source !== 'string' || !v.source.trim()) errors.push('vendor.source is required');
      if (!isoLike(v.updatedAt)) errors.push('vendor.updatedAt must be an ISO date');
      if (typeof v.confidence !== 'number' || v.confidence < 0 || v.confidence > 1) {
        errors.push('vendor.confidence must be 0..1');
      }
      if (!Array.isArray(v.domains) || v.domains.length === 0) {
        errors.push('vendor.domains must be a non-empty array');
      } else {
        for (const raw of v.domains) {
          const host = normalizeHost(raw);
          if (!host || host !== raw) errors.push(`invalid vendor domain: ${String(raw).slice(0, 80)}`);
          else if (allDomains.has(host)) errors.push(`domain mapped to multiple vendors: ${host}`);
          else allDomains.add(host);
        }
      }
    }
  }
  return { ok: errors.length === 0, errors };
}

function domainFromUrlFilter(urlFilter) {
  if (typeof urlFilter !== 'string' || !urlFilter.startsWith('||')) return null;
  const rest = urlFilter.slice(2);
  const cut = rest.search(/[\^/?$]/);
  const host = cut >= 0 ? rest.slice(0, cut) : rest;
  return normalizeHost(host);
}

// 从静态规则集派生已知追踪域名。
// DNR 转换器主要输出 urlFilter；只认 `||domain^` / `||domain/path` 这种
// 能明确取出 host 的写法，带通配符或路径变量的规则跳过，避免猜测。
export function deriveTrackerDomains(rulesets, { generatedAt = new Date().toISOString() } = {}) {
  const domains = new Set();
  const sources = [];
  for (const [name, rules] of Object.entries(rulesets)) {
    if (!Array.isArray(rules)) throw new Error(`ruleset ${name} must be an array`);
    sources.push(name);
    for (const rule of rules) {
      if (!isPlainObject(rule)) continue;
      if (rule.action && rule.action.type !== 'block') continue;
      const list = rule.condition && rule.condition.requestDomains;
      if (Array.isArray(list)) {
        for (const raw of list) {
          const host = normalizeHost(raw);
          if (host) domains.add(host);
        }
      }
      const filterHost = rule.condition && domainFromUrlFilter(rule.condition.urlFilter);
      if (filterHost) domains.add(filterHost);
    }
  }
  const sorted = [...domains].sort();
  return {
    schemaVersion: PRIVACY_SCHEMA_VERSION,
    generatedAt,
    sources,
    domains: sorted,
  };
}
