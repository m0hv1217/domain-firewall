// Consent Guard 按站点策略：纯函数，供 background/options/单元测试共用。
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.ConsentPolicies = api;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  const MODES = Object.freeze(['ask', 'observe', 'quarantine', 'allow']);
  const DEFAULT_MODE = 'ask';
  const MAX_POLICIES = 500;
  const TTL_MIN_MS = 60 * 1000;
  const TTL_MAX_MS = 30 * 60 * 1000;

  function normalizeHost(raw) {
    if (typeof raw !== 'string') return null;
    const host = raw.trim().toLowerCase().replace(/\.$/, '');
    if (!host || host.length > 253) return null;
    if (host.includes('/') || host.includes(':') || host.includes('*') || host.includes('?')) return null;
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(host)) return null;
    return host;
  }

  function normalizeMode(raw) {
    return MODES.includes(raw) ? raw : DEFAULT_MODE;
  }

  function normalizeTtl(raw) {
    const n = Number(raw);
    if (!Number.isFinite(n)) return 5 * 60 * 1000;
    return Math.max(TTL_MIN_MS, Math.min(TTL_MAX_MS, Math.round(n)));
  }

  function sanitizePolicy(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const host = normalizeHost(raw.host);
    if (!host) return null;
    return {
      host,
      mode: normalizeMode(raw.mode),
      includeSubdomains: raw.includeSubdomains === true,
      ttlMs: normalizeTtl(raw.ttlMs),
      updatedAt: Number.isFinite(raw.updatedAt) ? raw.updatedAt : 0,
    };
  }

  function validatePolicies(raw) {
    const errors = [];
    const list = [];
    if (!Array.isArray(raw)) return { ok: false, errors: ['policies must be an array'], policies: [] };
    if (raw.length > MAX_POLICIES) errors.push(`policies exceeds ${MAX_POLICIES}`);
    const seen = new Set();
    for (const item of raw) {
      const p = sanitizePolicy(item);
      if (!p) { errors.push('invalid policy'); continue; }
      if (seen.has(p.host)) { errors.push(`duplicate host: ${p.host}`); continue; }
      seen.add(p.host);
      list.push(p);
    }
    return { ok: errors.length === 0, errors, policies: list };
  }

  // 精确 host 优先；includeSubdomains 按域名边界匹配，取最长匹配。
  function resolvePolicyEntry(pageHost, policies) {
    const host = normalizeHost(pageHost);
    if (!host) return null;
    const list = Array.isArray(policies) ? policies : [];
    const exact = list.find((p) => p && p.host === host);
    if (exact) return exact;
    let best = null;
    for (const p of list) {
      if (!p || p.includeSubdomains !== true || !p.host) continue;
      if (host === p.host || host.endsWith('.' + p.host)) {
        if (!best || p.host.length > best.host.length) best = p;
      }
    }
    return best;
  }

  function resolvePolicy(pageHost, policies, fallback = DEFAULT_MODE) {
    const entry = resolvePolicyEntry(pageHost, policies);
    return entry ? normalizeMode(entry.mode) : normalizeMode(fallback);
  }

  function upsertPolicy(policies, raw) {
    const next = sanitizePolicy(raw);
    if (!next) throw new Error('invalid policy');
    next.updatedAt = Date.now();
    const list = Array.isArray(policies) ? policies.filter((p) => p && p.host !== next.host) : [];
    list.push(next);
    return list.slice(-MAX_POLICIES);
  }

  function removePolicy(policies, host) {
    const h = normalizeHost(host);
    return (Array.isArray(policies) ? policies : []).filter((p) => p && p.host !== h);
  }

  return {
    MODES, DEFAULT_MODE, MAX_POLICIES, TTL_MIN_MS, TTL_MAX_MS,
    normalizeHost, normalizeMode, normalizeTtl, sanitizePolicy,
    validatePolicies, resolvePolicyEntry, resolvePolicy, upsertPolicy, removePolicy,
  };
});
