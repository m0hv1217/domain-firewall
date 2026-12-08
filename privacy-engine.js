// Privacy Intelligence 纯分析器。
// 只做分类，不读写存储、不碰 DNR；供 background.js 与单元测试共用。
// 通过 importScripts 以经典脚本加载；Node 测试用 vm 载入。
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.PrivacyEngine = api;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  const SENSITIVITY = Object.freeze(['L1', 'L2', 'L3', 'L4']);
  const DEFAULT_SENSITIVITY = 'L2';
  const MAX_SIGNALS = 8;
  const MAX_RESOURCE_TYPES = 8;

  function normalizeHost(raw) {
    if (typeof raw !== 'string') return null;
    const host = raw.trim().toLowerCase().replace(/\.$/, '');
    if (!host || host.length > 253) return null;
    if (host.includes('/') || host.includes(':') || host.includes('*') || host.includes('?')) return null;
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(host)) return null;
    return host;
  }

  function normalizeSensitivity(value) {
    return SENSITIVITY.includes(value) ? value : DEFAULT_SENSITIVITY;
  }

  // 域名集合的 suffix 匹配：请求 a.b.example.com 命中 example.com。
  function hostInSet(host, set) {
    let h = host;
    while (h) {
      if (set.has(h)) return true;
      const i = h.indexOf('.');
      if (i < 0) break;
      h = h.slice(i + 1);
    }
    return false;
  }

  function lookupDomainMap(host, map) {
    let h = host;
    while (h) {
      if (map.has(h)) return map.get(h);
      const i = h.indexOf('.');
      if (i < 0) break;
      h = h.slice(i + 1);
    }
    return null;
  }

  function isSameHost(a, b) {
    return a === b || a.endsWith('.' + b) || b.endsWith('.' + a);
  }

  // 与防火墙一致：同站按可注册域名（eTLD+1）判断，而不是主机名后缀。
  // psl.js 在 background 顶层加载；单元测试也会先加载它。
  // 极端情况下 PSL 不可用（例如第三方构建漏了 psl.js）只认完全相同的主机，
  // 不再退回到可能把不同站点判成同站的后缀比较。
  function rootDomainOf(host) {
    try {
      if (typeof getRootDomain === 'function') {
        const root = getRootDomain(host);
        if (typeof root === 'string' && root) return root;
      }
    } catch { /* fall through */ }
    return null;
  }

  function isSameSite(a, b) {
    const ra = rootDomainOf(a);
    const rb = rootDomainOf(b);
    if (ra && rb) return ra === rb;
    // PSL 不可用时只认完全相同的主机：宁可少判同站，也不把可能不同的站点判成同站。
    return a === b;
  }

  function createIndex(data) {
    const tracker = new Set();
    for (const raw of (data && Array.isArray(data.trackerDomains)) ? data.trackerDomains : []) {
      const host = normalizeHost(raw);
      if (host) tracker.add(host);
    }
    const byDomain = new Map();
    const vendors = (data && Array.isArray(data.vendors)) ? data.vendors : [];
    for (const v of vendors) {
      if (!v || !Array.isArray(v.domains)) continue;
      for (const raw of v.domains) {
        const host = normalizeHost(raw);
        if (!host || byDomain.has(host)) continue;
        byDomain.set(host, { vendorId: v.vendorId, name: v.name });
      }
    }
    return { tracker, byDomain };
  }

  function classify(request, index, sensitivity) {
    const pageHost = normalizeHost(request && request.pageHost);
    const requestHost = normalizeHost(request && request.requestHost);
    if (!pageHost || !requestHost) return null;
    const level = normalizeSensitivity(sensitivity);
    const sameSite = isSameSite(pageHost, requestHost);
    const isKnownTracker = index && index.tracker ? hostInSet(requestHost, index.tracker) : false;
    const vendor = isKnownTracker || !index || !index.byDomain ? null : lookupDomainMap(requestHost, index.byDomain);
    const signals = [];
    let risk = 'unknown_third_party';
    let confidence = 'low';

    if (isKnownTracker) {
      risk = 'known_tracker';
      confidence = 'high';
      signals.push('known_tracker_domain');
    } else if (vendor) {
      risk = 'declared_vendor';
      confidence = 'medium';
      signals.push('declared_vendor');
    } else if (sameSite) {
      risk = 'same_site';
    } else {
      signals.push('third_party');
    }
    if (sameSite) {
      signals.push('same_site');
    } else {
      signals.push('different_site');
    }
    if (request && request.resourceType === 'ping') signals.push('beacon_request');

    let keep = false;
    if (risk === 'known_tracker') keep = true;
    else if (risk === 'declared_vendor') keep = level !== 'L1';
    else if (risk === 'unknown_third_party') {
      keep = level === 'L3' || level === 'L4' || (level === 'L2' && request && request.resourceType === 'ping');
    } else if (risk === 'same_site') {
      keep = level === 'L4';
    }
    if (!keep) return null;

    return {
      pageHost,
      requestHost,
      risk,
      confidence,
      sensitivity: level,
      signals: [...new Set(signals)].slice(0, MAX_SIGNALS),
      vendorId: vendor ? vendor.vendorId : null,
      vendorName: vendor ? vendor.name : null,
      resourceType: request && typeof request.resourceType === 'string' ? request.resourceType : null,
      method: request && typeof request.method === 'string' ? request.method : null,
      at: Number.isFinite(request && request.at) ? request.at : Date.now(),
    };
  }

  function findingKey(finding) {
    if (!finding) return '';
    return [finding.pageHost, finding.requestHost, finding.risk, finding.vendorId || ''].join('|');
  }

  function uniqueLimited(list, item, max) {
    const out = Array.isArray(list) ? list.slice() : [];
    if (item && !out.includes(item)) out.push(item);
    return out.slice(-max);
  }

  // 同一页面 + 同一请求 host + 同一风险合并；避免一次请求一条记录刷满。
  function mergeFinding(previous, incoming) {
    if (!previous) {
      return {
        ...incoming,
        count: 1,
        firstSeenAt: incoming.at,
        lastSeenAt: incoming.at,
        signals: Array.isArray(incoming.signals) ? incoming.signals.slice(0, MAX_SIGNALS) : [],
        resourceTypes: incoming.resourceType ? [incoming.resourceType] : [],
      };
    }
    return {
      ...previous,
      count: (previous.count || 0) + 1,
      lastSeenAt: incoming.at,
      confidence: previous.confidence === 'high' ? 'high' : incoming.confidence,
      signals: (incoming.signals || []).reduce((acc, s) => uniqueLimited(acc, s, MAX_SIGNALS), previous.signals || []),
      resourceTypes: uniqueLimited(previous.resourceTypes || [], incoming.resourceType, MAX_RESOURCE_TYPES),
    };
  }

  return {
    SENSITIVITY,
    DEFAULT_SENSITIVITY,
    normalizeHost,
    normalizeSensitivity,
    hostInSet,
    isSameHost,
    isSameSite,
    createIndex,
    classify,
    findingKey,
    mergeFinding,
  };
});
