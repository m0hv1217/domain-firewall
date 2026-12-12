// Consent Guard 内容脚本：由站点策略（observe/quarantine）或 popup 手动消息触发，
// 只点击拒绝按钮；不自动同意，DOM 选择器来自 consent-cmp.js。
// 点击后会等待 CMP 横幅消失，再把 confirmed / unconfirmed 上报给后台。
(function () {
  'use strict';
  if (window.__dfConsentHelperLoaded) return;
  window.__dfConsentHelperLoaded = true;

  const VERIFY_TIMEOUT_MS = 2500;
  const VERIFY_POLL_MS = 200;
  const RETRY_COOLDOWN_MS = 1000;
  const MAX_OBSERVE_ATTEMPTS = 2;

  // Firefox 的内容脚本沙箱里 globalThis !== window；consent-cmp.js 把 API 挂在
  // globalThis 上，旧代码却只查 window，导致火狐上永远报 cmp_module_missing。
  // 先取词法全局（Chrome/Firefox 通用），再回退到 globalThis / window。
  function cmpApi() {
    try {
      if (typeof ConsentCmp !== 'undefined' && ConsentCmp) return ConsentCmp;
      if (typeof globalThis !== 'undefined' && globalThis.ConsentCmp) return globalThis.ConsentCmp;
      if (typeof window !== 'undefined' && window.ConsentCmp) return window.ConsentCmp;
    } catch { /* ignore */ }
    return null;
  }

  function attemptState() {
    if (!window.__dfConsentAttempt || typeof window.__dfConsentAttempt !== 'object') {
      window.__dfConsentAttempt = {
        count: 0,
        state: 'idle',
        evidence: null,
        lastAt: 0,
        sessionId: null,
        clickedText: '',
      };
    }
    return window.__dfConsentAttempt;
  }

  function sendMessage(msg) {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(msg, (res) => {
          void chrome.runtime.lastError;
          resolve(res || null);
        });
      } catch {
        resolve(null);
      }
    });
  }

  function allRoots(root, out = []) {
    out.push(root);
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
    let n;
    while ((n = walker.nextNode())) {
      if (n.shadowRoot) allRoots(n.shadowRoot, out);
    }
    return out;
  }

  function parentOrHost(node) {
    if (!node) return null;
    if (node.parentElement) return node.parentElement;
    try {
      const root = node.getRootNode && node.getRootNode();
      return root && root.host ? root.host : null;
    } catch { return null; }
  }

  // 只把“像同意横幅”的通用按钮当候选：dialog / aria-modal，或 class/id 含
  // cookie|consent|gdpr|cmp|privacy。fixed/sticky 本身不算——普通吸顶导航也可能固定定位。
  // 向上最多找 SURFACE_MAX_DEPTH 层，并且不把 <html> / <body> 当横幅容器：
  // 页面级的 class（page-privacy、has-cookie-banner）会让整页所有按钮都成为候选，
  // 页面上任何一个文字是 Decline / Reject / Deny 的按钮都会被误点。
  const SURFACE_MAX_DEPTH = 10;

  function isSurfaceNode(node) {
    try {
      if (node.getAttribute('role') === 'dialog' || node.getAttribute('aria-modal') === 'true') return true;
      const token = ((node.id || '') + ' ' + (typeof node.className === 'string' ? node.className : '')).toLowerCase();
      return /(cookie|consent|gdpr|cmp|privacy)/.test(token);
    } catch { return false; }
  }

  // 返回离按钮最近的“横幅容器”；没有（或先碰到 <html> / <body>）返回 null。
  function findSurface(el) {
    let node = el;
    for (let depth = 0; node && depth < SURFACE_MAX_DEPTH; depth++) {
      if (node.nodeType === 1) {
        if (node === document.documentElement || node === document.body) return null;
        if (isSurfaceNode(node)) return node;
      }
      node = parentOrHost(node);
    }
    return null;
  }

  function inConsentSurface(el) {
    return !!findSurface(el);
  }

  function candidates() {
    const out = [];
    const roots = allRoots(document);
    const cmp = cmpApi();
    for (const root of roots) {
      for (const sel of Object.values((cmp && cmp.CMP_SELECTORS) || {})) {
        for (const s of sel) {
          try {
            root.querySelectorAll(s).forEach(el => {
              out.push(el);
              // 已知 CMP 容器里的按钮/链接也作为候选（容器本身可能是 banner 而不是按钮）。
              try { el.querySelectorAll('button, [role="button"], a').forEach(x => out.push(x)); } catch { /* ignore */ }
            });
          } catch { /* ignore */ }
        }
      }
      // 通用回退只收 button / role=button，且必须在疑似同意横幅内；不扫普通链接。
      try {
        root.querySelectorAll('button, [role="button"]').forEach(el => {
          if (inConsentSurface(el)) out.push(el);
        });
      } catch { /* ignore */ }
    }
    return [...new Set(out)];
  }

  function visible(el) {
    try {
      const r = el.getBoundingClientRect();
      const st = getComputedStyle(el);
      return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none';
    } catch { return false; }
  }

  function textOf(el) {
    return (el.innerText || el.textContent || el.getAttribute('aria-label') || '').trim();
  }

  function findReject(list) {
    const cmp = cmpApi();
    if (!cmp || typeof cmp.classifyText !== 'function') return null;
    for (const el of list) {
      if (!visible(el)) continue;
      const text = textOf(el);
      if (cmp.classifyText(text) === 'reject') return { el, text };
    }
    return null;
  }

  function findPreferences(list) {
    const cmp = cmpApi();
    if (!cmp || typeof cmp.isPreferencesText !== 'function') return null;
    for (const el of list) {
      if (!visible(el)) continue;
      const text = textOf(el);
      if (cmp.isPreferencesText(text)) return { el, text };
    }
    return null;
  }

  function anyCmpBannerVisible() {
    const cmp = cmpApi();
    const groups = (cmp && cmp.CMP_SELECTORS) || {};
    const roots = allRoots(document);
    for (const root of roots) {
      for (const sel of Object.values(groups)) {
        for (const s of sel) {
          try {
            for (const el of root.querySelectorAll(s)) {
              if (visible(el)) return true;
            }
          } catch { /* ignore */ }
        }
      }
    }
    return false;
  }

  // surfaceEl：被点按钮所在的横幅容器（可能为 null，比如已知 CMP 的按钮没有匹配到通用容器）。
  // 通用候选只看“按钮消失”会把“点完弹出新弹窗”误判成成功，所以容器也必须消失。
  async function verifyAcceptance(clickedEl, surfaceEl) {
    const deadline = Date.now() + VERIFY_TIMEOUT_MS;
    while (Date.now() < deadline) {
      const gone = !clickedEl || !clickedEl.isConnected || !visible(clickedEl);
      const surfaceGone = !surfaceEl || !surfaceEl.isConnected || !visible(surfaceEl);
      if (gone && surfaceGone && !anyCmpBannerVisible()) {
        return { state: 'confirmed', evidence: 'banner_hidden' };
      }
      await sleep(VERIFY_POLL_MS);
    }
    return { state: 'unconfirmed', evidence: 'timeout' };
  }

  async function reject(options = {}) {
    const st = attemptState();
    if (st.state === 'confirmed') {
      return { ok: false, error: 'already_confirmed', state: 'confirmed', sessionId: st.sessionId };
    }
    if (st.state === 'verifying') {
      return { ok: false, error: 'already_verifying', state: 'verifying', sessionId: st.sessionId };
    }
    if (st.state === 'unconfirmed') {
      if (options.allowRetry !== true) {
        return { ok: false, error: 'unconfirmed', state: 'unconfirmed', evidence: st.evidence, sessionId: st.sessionId };
      }
      if (st.count >= MAX_OBSERVE_ATTEMPTS) {
        return { ok: false, error: 'attempt_limit', state: 'unconfirmed', evidence: st.evidence, sessionId: st.sessionId };
      }
      if (Date.now() - st.lastAt < RETRY_COOLDOWN_MS) {
        return { ok: false, error: 'retry_cooldown', state: 'unconfirmed', evidence: st.evidence, sessionId: st.sessionId };
      }
    }
    const cmp = cmpApi();
    if (!cmp || typeof cmp.classifyText !== 'function') {
      return { ok: false, error: 'cmp_module_missing' };
    }
    let list = candidates();
    let hit = findReject(list);
    let openedPreferences = 0;
    // 部分 CMP 把拒绝放在 “Options / More options” 二级页；
    // 点击设置本身不代表同意，进去后再找拒绝按钮。
    for (let i = 0; !hit && i < 2; i++) {
      const prefs = findPreferences(list);
      if (!prefs) break;
      prefs.el.click();
      openedPreferences++;
      await sleep(700);
      list = candidates();
      hit = findReject(list);
    }
    if (!hit) {
      return { ok: false, error: 'reject_button_not_found', candidates: list.length, openedPreferences, state: st.state };
    }
    const surface = findSurface(hit.el);   // 点击前先记下容器，点完它可能已经被移除
    try {
      hit.el.click();
    } catch (e) {
      return { ok: false, error: 'click_failed: ' + String(e).slice(0, 120), state: st.state };
    }
    st.count += 1;
    st.state = 'verifying';
    st.evidence = null;
    st.lastAt = Date.now();
    st.sessionId = null;
    st.clickedText = hit.text.slice(0, 120);

    const start = await sendMessage({ type: 'consent-session-start', attempt: st.count });
    const session = start && start.ok && start.session ? start.session : null;
    if (!session) {
      st.state = 'unobserved';
      st.evidence = start && start.error ? String(start.error).slice(0, 40) : 'no_session';
      return {
        ok: true, clicked: true, confirmed: null, state: 'unobserved',
        evidence: st.evidence, sessionId: null, attempt: st.count,
        candidates: list.length, openedPreferences,
      };
    }
    st.sessionId = session.id;

    const verdict = await verifyAcceptance(hit.el, surface);
    st.state = verdict.state;
    st.evidence = verdict.evidence;
    const verify = await sendMessage({
      type: 'consent-session-verify',
      id: session.id,
      state: verdict.state,
      evidence: verdict.evidence,
      attempt: st.count,
    });
    return {
      ok: true, clicked: true, confirmed: verdict.state === 'confirmed',
      state: verdict.state, evidence: verdict.evidence,
      sessionId: session.id, attempt: st.count,
      candidates: list.length, openedPreferences,
      verified: !!(verify && verify.ok),
    };
  }

  function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
  function isTopFrame() {
    try { return window.top === window; } catch { return false; }
  }
  function policyGet() {
    return new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage({ type: 'consent-policy-get' }, (res) => {
          void chrome.runtime.lastError;
          resolve(res || null);
        });
      } catch { resolve(null); }
    });
  }

  // 仅当站点策略被显式设为 observe / quarantine 时自动尝试点击拒绝。
  // ask / allow / 未启用一律不动；永远不点同意。
  async function autoRun() {
    if (!isTopFrame()) return;
    const p = await policyGet();
    if (!p || !p.ok || !p.enabled) return;
    if (p.mode !== 'observe' && p.mode !== 'quarantine') return;
    for (const delay of [300, 1200, 3000, 6000, 10000]) {
      await sleep(delay);
      const st = attemptState();
      if (st.state === 'confirmed' || st.state === 'unobserved') return;
      const res = await reject({ allowRetry: p.mode === 'observe' });
      if (res.state === 'confirmed') return;
      if (res.state === 'unconfirmed' && p.mode !== 'observe') return;
      if (res.error === 'attempt_limit' || res.error === 'already_confirmed') return;
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => { autoRun().catch(() => {}); }, { once: true });
  } else {
    autoRun().catch(() => {});
  }

  // popup 的消息会发给本标签页的所有 frame，而 sendResponse 只有第一个生效：
  //   - 子 frame 里没找到按钮就不回复；
  //   - 顶层 frame 找不到时多等一会儿，给子 frame（例如 CMP 自己的 iframe）留出点击并回复的时间，
  //     免得顶层抢先把“未找到”报给用户。
  const NOT_FOUND_GRACE_MS = 3000;
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || msg.type !== 'consent-reject') return;
    const top = isTopFrame();
    reject()
      .then(async (res) => {
        if (res && res.ok === false && res.error === 'reject_button_not_found') {
          if (!top) return;
          await sleep(NOT_FOUND_GRACE_MS);
        }
        sendResponse(res);
      })
      .catch((e) => { if (top) sendResponse({ ok: false, error: String(e).slice(0, 300) }); });
    return true;
  });
})();
