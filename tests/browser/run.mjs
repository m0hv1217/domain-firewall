// Domain Firewall 2.8.3  真机验收装置
// 用法：
//   node tests/browser/run.mjs --extension dist/chrome
//   node tests/browser/run.mjs --extension dist/chrome --repeat=5
//   node tests/browser/run.mjs --extension dist/chrome --phase=priority
//   node tests/browser/run.mjs --extension dist/chrome --phase=consent1
//   node tests/browser/run.mjs --extension dist/chrome --phase=consent2   # 只跑弹窗本页策略 + 导入导出
//   node tests/browser/run.mjs --extension dist/chrome --phase=xss
//
// 只使用本机 Chrome + 本地 HTTP 服务；Chrome 使用 .dsh-dev 下的临时 profile，跑完删除。
// 不接触用户日常浏览器 profile。所有网络判定以 CDP Network.* 事件为准。
import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startServer, PORT } from './server.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '../..');
const EXPECTED_VERSION = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8')).version;
const CHROME = process.env.DF_CHROME || (process.platform === 'win32'
  ? path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Google/Chrome/Application/chrome.exe')
  : '/usr/bin/google-chrome');
const PRIVACY_TRACKER_HOST = JSON.parse(
  fs.readFileSync(path.join(ROOT, 'privacy/tracker-domains.json'), 'utf8'),
).domains[0];

const argv = process.argv.slice(2);
function argVal(name, def) {
  const eq = argv.find((a) => a.startsWith(name + '='));
  if (eq) return eq.slice(name.length + 1);
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : def;
}
const EXT = path.resolve(ROOT, argVal('--extension', 'dist/chrome'));
const PHASE = argVal('--phase', 'all');
const REPEAT = Math.max(1, Math.min(20, Number(argVal('--repeat', '1')) || 1));

const results = [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function log(...args) { console.log(...args); }

function record(id, name, ok, details, error) {
  const item = { id, name, ok: !!ok, details, error: error ? String(error) : null };
  results.push(item);
  log(`${ok ? 'PASS' : 'FAIL'}  ${id}  ${name}`);
  if (!ok && details !== undefined) {
    try { log('      ' + JSON.stringify(details).slice(0, 1800)); } catch { /* ignore */ }
  }
  return !!ok;
}

async function waitUntil(fn, timeoutMs = 10000, intervalMs = 200) {
  const start = Date.now();
  let last = null;
  while (Date.now() - start < timeoutMs) {
    try {
      const v = await fn();
      if (v) return v;
      last = v;
    } catch (e) {
      last = e;
    }
    await sleep(intervalMs);
  }
  return false;
}

async function fetchJson(url, timeoutMs = 2000) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const r = await fetch(url, { signal: ac.signal });
    return await r.json();
  } finally {
    clearTimeout(timer);
  }
}

class CDP {
  constructor(wsUrl, label) {
    this.wsUrl = wsUrl;
    this.label = label || wsUrl;
    this.nextId = 0;
    this.pending = new Map();
    this.listeners = new Set();
    this.contexts = [];
    this.ws = new WebSocket(wsUrl);
    this.ws.addEventListener('message', (ev) => this.handleMessage(ev));
    this.ws.addEventListener('close', () => {
      for (const { reject, timer } of this.pending.values()) {
        clearTimeout(timer);
        reject(new Error('CDP closed: ' + this.label));
      }
      this.pending.clear();
    });
  }

  static async connect(wsUrl, label) {
    const cdp = new CDP(wsUrl, label);
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('CDP open timeout: ' + label)), 10000);
      cdp.ws.addEventListener('open', () => { clearTimeout(timer); resolve(); }, { once: true });
      cdp.ws.addEventListener('error', () => { clearTimeout(timer); reject(new Error('CDP open error: ' + label)); }, { once: true });
    });
    return cdp;
  }

  handleMessage(ev) {
    let msg;
    try { msg = JSON.parse(typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data).toString('utf8')); }
    catch { return; }
    if (msg.method === 'Runtime.executionContextCreated' && msg.params && msg.params.context) {
      this.contexts.push(msg.params.context);
    } else if (msg.method === 'Runtime.executionContextDestroyed' && msg.params) {
      this.contexts = this.contexts.filter((c) => c.id !== msg.params.executionContextId);
    } else if (msg.method === 'Runtime.executionContextsCleared') {
      this.contexts = [];
    }
    if (msg.id) {
      const p = this.pending.get(msg.id);
      if (!p) return;
      this.pending.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
      else p.resolve(msg.result);
      return;
    }
    for (const fn of this.listeners) {
      try { fn(msg); } catch { /* ignore */ }
    }
  }

  on(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  send(method, params = {}, timeoutMs = 20000, sessionId = undefined) {
    return new Promise((resolve, reject) => {
      const id = ++this.nextId;
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error('CDP timeout: ' + method));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      const payload = { id, method, params };
      if (sessionId) payload.sessionId = sessionId;
      try { this.ws.send(JSON.stringify(payload)); }
      catch (e) { this.pending.delete(id); clearTimeout(timer); reject(e); }
    });
  }

  async eval(expression, timeoutMs = 20000, contextId = undefined) {
    const params = {
      expression,
      awaitPromise: true,
      returnByValue: true,
      userGesture: true,
    };
    if (contextId !== undefined) params.contextId = contextId;
    const r = await this.send('Runtime.evaluate', params, timeoutMs);
    if (r && r.exceptionDetails) {
      const desc = r.exceptionDetails.exception && r.exceptionDetails.exception.description;
      throw new Error('eval exception: ' + (desc || r.exceptionDetails.text || 'unknown'));
    }
    return r && r.result ? r.result.value : undefined;
  }

  close() {
    try { this.ws.close(); } catch { /* ignore */ }
  }
}

async function waitForTarget(port, predicate, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const list = await fetchJson(`http://127.0.0.1:${port}/json/list`);
      const hit = (list || []).find(predicate);
      if (hit) return hit;
    } catch { /* not ready */ }
    await sleep(200);
  }
  return null;
}

async function connectBrowser(port) {
  const v = await fetchJson(`http://127.0.0.1:${port}/json/version`);
  if (!v || !v.webSocketDebuggerUrl) throw new Error('no browser webSocketDebuggerUrl');
  return CDP.connect(v.webSocketDebuggerUrl, 'browser');
}

async function launchChrome() {
  // 外部浏览器模式：某些受限会话（例如低完整性沙箱）里本进程无法直接 spawn Chromium，
  // 可以由上层用 Frida / 手工先启动 Chrome 并暴露 CDP 端口，再设 DF_CDP_PORT 复用。
  const externalPort = Number(process.env.DF_CDP_PORT || 0);
  if (Number.isInteger(externalPort) && externalPort > 0) {
    const v = await fetchJson(`http://127.0.0.1:${externalPort}/json/version`);
    if (!v || !v.webSocketDebuggerUrl) throw new Error('external CDP browser not available on port ' + externalPort);
    return { child: null, profileDir: null, port: externalPort, external: true };
  }
  if (!fs.existsSync(CHROME)) throw new Error('Chrome not found: ' + CHROME);
  if (!fs.existsSync(path.join(EXT, 'manifest.json'))) throw new Error('extension not found: ' + EXT);
  const profileDir = fs.mkdtempSync(path.join(ROOT, '.dsh-dev', 'chrome-profile-'));
  const args = [
    '--user-data-dir=' + profileDir,
    '--no-first-run',
    '--no-default-browser-check',
    '--no-proxy-server',
    '--host-resolver-rules=MAP *.test 127.0.0.1',
    '--remote-debugging-port=0',
    '--autoplay-policy=no-user-gesture-required',
    '--mute-audio',
    '--disable-background-timer-throttling',
    '--disable-renderer-backgrounding',
    '--disable-backgrounding-occluded-windows',
    '--window-size=1280,1000',
    '--window-position=40,40',
  ];
  const child = spawn(CHROME, args, { stdio: 'ignore', windowsHide: true });
  const portFile = path.join(profileDir, 'DevToolsActivePort');
  let port = null;
  for (let i = 0; i < 200; i++) {
    if (child.exitCode !== null) throw new Error('Chrome exited early: ' + child.exitCode);
    if (fs.existsSync(portFile)) {
      try {
        const first = fs.readFileSync(portFile, 'utf8').split(/\r?\n/)[0].trim();
        if (/^\d+$/.test(first)) { port = Number(first); break; }
      } catch { /* retry */ }
    }
    await sleep(100);
  }
  if (!port) throw new Error('DevToolsActivePort not found');
  return { child, profileDir, port };
}

function killChrome(ctx) {
  if (!ctx || !ctx.child) return;
  try { spawnSync('taskkill', ['/PID', String(ctx.child.pid), '/T', '/F'], { stdio: 'ignore' }); } catch { /* ignore */ }
}

async function openScenarioPage(browser, port, scenario, host = 'page.test') {
  const { targetId } = await browser.send('Target.createTarget', { url: 'about:blank' });
  const info = await waitForTarget(port, (t) => t.id === targetId, 10000);
  if (!info) throw new Error('target not found for scenario ' + scenario);
  const cdp = await CDP.connect(info.webSocketDebuggerUrl, scenario);
  const events = [];
  cdp.on((msg) => {
    if (msg.method && (msg.method.startsWith('Network.') || msg.method === 'Page.loadEventFired')) events.push(msg);
  });
  await cdp.send('Network.enable');
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('Page.navigate', { url: `http://${host}:${PORT}/?scenario=${encodeURIComponent(scenario)}` });
  await waitUntil(async () => {
    try { return (await cdp.eval('document.readyState')) === 'complete'; } catch { return false; }
  }, 15000);
  return { targetId, cdp, events, scenario };
}

async function openUrlPage(browser, port, url, label = 'live') {
  const { targetId } = await browser.send('Target.createTarget', { url: 'about:blank' });
  const info = await waitForTarget(port, (t) => t.id === targetId, 10000);
  if (!info) throw new Error('target not found for ' + url);
  const cdp = await CDP.connect(info.webSocketDebuggerUrl, label);
  const events = [];
  cdp.on((msg) => {
    if (msg.method && (msg.method.startsWith('Network.') || msg.method === 'Page.loadEventFired')) events.push(msg);
  });
  await cdp.send('Network.enable');
  await cdp.send('Page.enable');
  await cdp.send('Runtime.enable');
  await cdp.send('Page.navigate', { url });
  await waitUntil(async () => {
    try { return (await cdp.eval('document.readyState')) === 'complete'; } catch { return false; }
  }, 20000);
  return { targetId, cdp, events };
}

async function closePage(browser, page) {
  if (!page) return;
  try { page.cdp.close(); } catch { /* ignore */ }
  try { await browser.send('Target.closeTarget', { targetId: page.targetId }); } catch { /* ignore */ }
}

// 由 CDP Input 产生 isTrusted=true 的真实点击；不要用 Runtime.evaluate 的 userGesture 代替。
async function realClick(cdp, x = 20, y = 700) {
  await cdp.send('Input.dispatchMouseEvent', {
    type: 'mousePressed', x, y, button: 'left', buttons: 1, clickCount: 1,
  });
  await cdp.send('Input.dispatchMouseEvent', {
    type: 'mouseReleased', x, y, button: 'left', buttons: 0, clickCount: 1,
  });
}
async function waitPageDone(page, timeoutMs = 25000) {
  const ok = await waitUntil(async () => {
    try { return (await page.cdp.eval('window.__dfTest && window.__dfTest.done === true')) === true; }
    catch { return false; }
  }, timeoutMs);
  if (ok) {
    try { return await page.cdp.eval('window.__dfTest'); } catch { /* fallthrough */ }
  }
  try { return await page.cdp.eval('window.__dfTest || null'); } catch { return null; }
}

function requestIndex(events) {
  const map = new Map();
  for (const e of events) {
    if (e.method === 'Network.requestWillBeSent') map.set(e.params.requestId, e.params);
  }
  return map;
}

function failuresByUrl(events, urlPart) {
  const req = requestIndex(events);
  const out = [];
  for (const e of events) {
    if (e.method !== 'Network.loadingFailed') continue;
    const r = req.get(e.params.requestId);
    if (!r) continue;
    const url = r.request ? r.request.url : '';
    if (!url || !url.includes(urlPart)) continue;
    out.push({ ...e.params, url, type: r.type || null });
  }
  return out;
}

function responsesByUrl(events, urlPart) {
  const req = requestIndex(events);
  const out = [];
  for (const e of events) {
    if (e.method !== 'Network.responseReceived') continue;
    const r = req.get(e.params.requestId);
    if (!r) continue;
    const url = r.request ? r.request.url : '';
    if (!url || !url.includes(urlPart)) continue;
    out.push({ ...e.params, url, type: r.type || null });
  }
  return out;
}

function finishedByUrl(events, urlPart) {
  const req = requestIndex(events);
  const out = [];
  for (const e of events) {
    if (e.method !== 'Network.loadingFinished') continue;
    const r = req.get(e.params.requestId);
    if (!r) continue;
    const url = r.request ? r.request.url : '';
    if (!url || !url.includes(urlPart)) continue;
    out.push({ ...e.params, url });
  }
  return out;
}

async function openControlPage(browser, port, swCdp) {
  // 直接从扩展自己的 service worker 打开 options_ui；直接 Target.createTarget 到
  // chrome-extension:// URL 在 Chrome 158 会落到 chrome-error://，不要走那条路。
  await swCdp.eval('chrome.runtime.openOptionsPage().then(() => true)');
  const info = await waitForTarget(port, (t) => t.type === 'page' && /\/options\.html$/.test(t.url || ''), 10000);
  if (!info) throw new Error('control page target not found');
  const cdp = await CDP.connect(info.webSocketDebuggerUrl, 'control');
  await cdp.send('Runtime.enable');
  await waitUntil(async () => {
    try {
      return (await cdp.eval('document.readyState')) === 'complete' &&
        (await cdp.eval('typeof chrome !== "undefined" && !!chrome.storage && !!chrome.declarativeNetRequest'));
    } catch { return false; }
  }, 15000);
  return { targetId: info.id, cdp };
}

async function ctlEval(ctx, expr) {
  return ctx.control.cdp.eval(expr);
}

async function ctlMessage(ctx, message) {
  return ctlEval(ctx, `chrome.runtime.sendMessage(${JSON.stringify(message)})`);
}

// 在页面 A 的 content script 隔离世界里执行表达式。
// 页面主世界没有 chrome.runtime；隔离世界才有，且 sender.origin 是 A 站本身。
function findContentWorld(cdp, originPart = 'page.test') {
  const list = (cdp.contexts || []).filter((c) => c && c.auxData && c.auxData.isDefault === false);
  return list.find((c) => typeof c.name === 'string' && c.name.includes('Domain Firewall')) ||
    list.find((c) => typeof c.origin === 'string' && c.origin.includes(originPart)) ||
    null;
}
async function evalInContentWorld(cdp, expression, timeoutMs = 20000) {
  const world = await waitUntil(() => findContentWorld(cdp), 8000, 200);
  if (!world) {
    const seen = (cdp.contexts || []).map((c) => ({
      id: c.id, origin: c.origin, name: c.name,
      isDefault: c.auxData && c.auxData.isDefault, type: c.auxData && c.auxData.type,
    }));
    throw new Error('content script isolated world not found; contexts=' + JSON.stringify(seen));
  }
  return cdp.eval(expression, timeoutMs, world.id);
}

// 打开真正的扩展 action popup（不是 chrome.tabs.create 出来的 popup.html 标签页）。
// action popup 不属于任何标签页，实测 sender.tab 缺失；先用 media-hints 探测：
// 返回 no_tab 才算拿到真正的无 sender.tab上下文。打不开或仍有 tab 时返回 ok:false，
// 调用方退化为扩展页（chrome-extension:// 源，仍无站点归属）。
async function openNoTabPopup(ctx) {
  let info = null;
  let cdp = null;
  try {
    const opened = await ctlEval(ctx,
      `chrome.action.openPopup().then(() => true).catch((e) => String((e && e.message) || e))`);
    if (opened !== true) return { ok: false, error: 'openPopup: ' + opened };
    info = await waitForTarget(ctx.port, (t) => t.type === 'page' && /\/popup\.html$/.test(t.url || ''), 10000);
    if (!info) return { ok: false, error: 'popup target not found' };
    cdp = await CDP.connect(info.webSocketDebuggerUrl, 'popup-probe');
    await cdp.send('Runtime.enable');
    await waitUntil(async () => {
      try { return (await cdp.eval('document.readyState')) === 'complete'; } catch { return false; }
    }, 10000, 200);
    const probe = await cdp.eval(
      `chrome.runtime.sendMessage({ type: 'media-hints', hosts: ['popup-probe.test'] })`);
    const noTab = !!(probe && probe.ok === false && probe.error === 'no_tab');
    return {
      ok: noTab,
      probe,
      info,
      cdp,
      error: noTab ? null : 'popup still has sender.tab: ' + JSON.stringify(probe),
    };
  } catch (e) {
    return { ok: false, error: String(e), info, cdp };
  }
}

async function closeNoTabPopup(ctx, popup) {
  if (!popup) return;
  try { if (popup.cdp) popup.cdp.close(); } catch { /* ignore */ }
  try { if (popup.info) await ctx.browser.send('Target.closeTarget', { targetId: popup.info.id }); } catch { /* ignore */ }
}
function stableJson(v) {
  if (Array.isArray(v)) return '[' + v.map(stableJson).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).sort().map((k) => JSON.stringify(k) + ':' + stableJson(v[k])).join(',') + '}';
  }
  return JSON.stringify(v);
}

async function ruleSideEffectSnapshot(ctx) {
  const storage = await ctlEval(ctx,
    `chrome.storage.local.get(['mode','whitelist','pickerRules','customRules','customBatches','mediaGrants','enabledRulesets'])`);
  const dynamicRules = await getRules(ctx);
  return { storage, dynamicRules: dynamicRules.map((r) => stableJson(r)).sort() };
}

async function getRules(ctx) {
  return ctlEval(ctx, 'chrome.declarativeNetRequest.getDynamicRules()');
}

async function getPolicy(ctx) {
  try {
    return await ctlMessage(ctx, { type: 'security-policy' });
  } catch { return null; }
}

async function waitPolicyLevel(ctx, level, timeoutMs = 8000) {
  return waitUntil(async () => {
    const p = await getPolicy(ctx);
    return !!(p && p.ok && p.level === level);
  }, timeoutMs, 200);
}

async function setSecurity(ctx, patch) {
  await setStorage(ctx, patch);
  if (patch.securityLevel) await waitPolicyLevel(ctx, patch.securityLevel);
  await sleep(300);
}

async function getGrantView(ctx) {
  try {
    const res = await ctlMessage(ctx, { type: 'media-grants-list' });
    return res && Array.isArray(res.grants) ? res.grants : [];
  } catch { return []; }
}

async function getGrants(ctx) {
  const v = await ctlEval(ctx, 'chrome.storage.local.get({ mediaGrants: [] })');
  return Array.isArray(v.mediaGrants) ? v.mediaGrants : [];
}

async function getLogs(ctx) {
  const v = await ctlEval(ctx, 'chrome.storage.local.get({ logs: [] })');
  return Array.isArray(v.logs) ? v.logs : [];
}

async function setStorage(ctx, obj) {
  await ctlEval(ctx, `chrome.storage.local.set(${JSON.stringify(obj)})`);
}

async function waitCoreRule(ctx, shouldExist = true, timeoutMs = 8000) {
  return waitUntil(async () => {
    const rules = await getRules(ctx);
    const has = rules.some((r) => r.id === 1 && r.action && r.action.type === 'block');
    return shouldExist ? has : !has;
  }, timeoutMs, 200);
}

async function resetAll(ctx) {
  try { await ctlMessage(ctx, { type: 'media-grants-clear' }); } catch { /* ignore */ }
  await setStorage(ctx, {
    mode: 'block',
    whitelist: [],
    advancedMode: false,
    streamingGateEnabled: true,
    mediaGrantTtlMs: 10 * 60 * 1000,
    enabledRulesets: ['easylist'],
    mediaGrants: [],
    pickerRules: [],
    customRules: [],
    customBatches: [],
    securityEnabled: true,
    securityLevel: 'standard',
    auditEvents: [],
  });
  try {
    await ctlEval(ctx, 'chrome.storage.session.set({ mediaSessions: {}, mediaOffers: {} })');
  } catch { /* ignore */ }
  try {
    const rules = await getRules(ctx);
    const removeIds = rules
      .filter((r) => (r.id >= 1000000 && r.id < 2000000) || (r.id >= 3000000 && r.id < 4000000))
      .map((r) => r.id);
    if (removeIds.length) {
      await ctlEval(ctx, `chrome.declarativeNetRequest.updateDynamicRules(${JSON.stringify({ removeRuleIds: removeIds })})`);
    }
  } catch { /* ignore */ }
  await waitCoreRule(ctx, true, 8000);
  await sleep(700);
}

function hasBlocked(failures) {
  return failures.some((f) => f.errorText === 'net::ERR_BLOCKED_BY_CLIENT');
}

async function confirmRuleGone(ctx, ruleId, timeoutMs = 10000) {
  const firstGone = await waitUntil(async () => {
    const rules = await getRules(ctx);
    return !rules.some((r) => r.id === ruleId);
  }, timeoutMs, 1000);
  if (!firstGone) return false;
  let streak = 0;
  for (let i = 0; i < 3; i++) {
    const rules = await getRules(ctx);
    if (!rules.some((r) => r.id === ruleId)) streak++;
    else return false;
    if (i < 2) await sleep(2000);
  }
  return streak === 3;
}

function readStaticEasylistP2Rule() {
  try {
    const rules = JSON.parse(fs.readFileSync(path.join(ROOT, 'rules', 'easylist.json'), 'utf8'));
    return rules.find((r) => r.id === 2032426558) || null;
  } catch { return null; }
}

async function ensureEasylistEnabled(ctx) {
  const enabled = await ctlEval(ctx, 'chrome.declarativeNetRequest.getEnabledRulesets()');
  if (!Array.isArray(enabled) || !enabled.includes('easylist')) {
    // 已知偶发：刚启动时浏览器可能还在建索引，updateEnabledRulesets 会抛
    // "Internal error while parsing rules."；重试即可（不要当成产品缺陷）。
    let lastErr = null;
    let ok = false;
    for (let attempt = 1; attempt <= 3 && !ok; attempt++) {
      try {
        await ctlEval(ctx, `chrome.declarativeNetRequest.updateEnabledRulesets(${JSON.stringify({
          enableRulesetIds: ['easylist'],
          disableRulesetIds: ['adguard-base'],
        })})`);
        ok = true;
      } catch (e) {
        lastErr = e;
        log(`[run] enableRulesets 第 ${attempt} 次失败（已知偶发，重试）：${String(e).slice(0, 120)}`);
        await sleep(800 * attempt);
      }
    }
    if (!ok) throw lastErr;
    await waitUntil(async () => {
      const cur = await ctlEval(ctx, 'chrome.declarativeNetRequest.getEnabledRulesets()');
      return Array.isArray(cur) && cur.includes('easylist');
    }, 8000, 200);
  }
  await sleep(300);
}

async function testA1(ctx) {
  await resetAll(ctx);
  const page = await openScenarioPage(ctx.browser, ctx.port, 'baseline');
  try {
    await waitUntil(() => hasBlocked(failuresByUrl(page.events, 'cdn.test:' + PORT + '/a.js?case=baseline')), 10000);
    const fails = failuresByUrl(page.events, 'cdn.test:' + PORT + '/a.js?case=baseline');
    record('A1', '拦截基线：script 请求被 ERR_BLOCKED_BY_CLIENT 拦截', hasBlocked(fails), {
      failures: fails.map((f) => ({ errorText: f.errorText, type: f.type, url: f.url })),
    });
  } finally {
    await closePage(ctx.browser, page);
    await sleep(800);
  }
}

async function testPrivacy(ctx) {
  await resetAll(ctx);
  await setStorage(ctx, {
    mode: 'record',
    privacyIntelligenceEnabled: true,
    privacySensitivity: 'L2',
    privacyFindings: [],
  });
  await sleep(800);
  // 用 www.page.test 作为页面，api.page.test 作为同站子域：两者互不为后缀，
  // 只有按 eTLD+1 才会被正确判为同站。
  const page = await openScenarioPage(ctx.browser, ctx.port, 'baseline', 'www.page.test');
  try {
    const beforeRules = await getRules(ctx);
    await page.cdp.eval(`fetch('https://${PRIVACY_TRACKER_HOST}/gtm.js?df_privacy=1', { mode: 'no-cors' }).catch(() => false)`);
    const found = await waitUntil(async () => {
      const v = await ctlEval(ctx, 'chrome.storage.local.get({ privacyFindings: [] })');
      return Array.isArray(v.privacyFindings)
        ? v.privacyFindings.find((f) => f.requestHost === PRIVACY_TRACKER_HOST)
        : null;
    }, 10000, 300);

    record('P1', 'record 模式开启隐私情报后产生已知追踪域名 finding', !!found, { finding: found || null });
    if (found) {
      const serialized = JSON.stringify(found);
      record('P2', 'finding 只含主机名/证据，不含完整 URL、请求体、Cookie',
        found.pageHost === 'www.page.test' && found.risk === 'known_tracker' &&
        !Object.prototype.hasOwnProperty.call(found, 'url') &&
        !serialized.includes('://') && !serialized.toLowerCase().includes('cookie'),
        { finding: found });
    }

    const uiText = await waitUntil(async () => {
      try {
        const txt = await ctlEval(ctx, 'document.getElementById("privacy-body") && document.getElementById("privacy-body").innerText');
        return typeof txt === 'string' && txt.includes(PRIVACY_TRACKER_HOST) ? txt : false;
      } catch { return false; }
    }, 8000, 300);
    record('P3', '设置页隐私情报表渲染 finding', !!uiText, { text: uiText || null });

    const reportHtml = await ctlEval(ctx, 'window.__dfBuildPrivacyHtml ? window.__dfBuildPrivacyHtml() : ""');
    record('P5', '隐私 HTML 报告包含 finding 且不含 URL 协议',
      typeof reportHtml === 'string' && reportHtml.includes(PRIVACY_TRACKER_HOST) && !reportHtml.includes('://') &&
      reportHtml.includes('cell-scroll') && reportHtml.includes('fixed-table') && reportHtml.includes('table-wrap'),
      { bytes: typeof reportHtml === 'string' ? reportHtml.length : 0 });

    const afterRules = await getRules(ctx);
    record('P4', '隐私审计不创建 DNR 规则（没有对应追踪域名规则）',
      !afterRules.some((r) => JSON.stringify(r).includes(PRIVACY_TRACKER_HOST)),
      { beforeCount: beforeRules.length, afterCount: afterRules.length });

    // eTLD+1：www.page.test 与 api.page.test 同站但互不为后缀，L3 不应记成第三方；L4 才记同站。
    await setStorage(ctx, { privacySensitivity: 'L3', privacyFindings: [] });
    await sleep(500);
    await page.cdp.eval(`fetch('http://api.page.test:${PORT}/a.js?case=privacy-same-site', { cache: 'no-store' }).catch(() => false)`);
    await sleep(900);
    const l3 = await ctlEval(ctx, 'chrome.storage.local.get({ privacyFindings: [] })');
    const l3Same = Array.isArray(l3.privacyFindings)
      ? l3.privacyFindings.find((f) => f.requestHost === 'api.page.test')
      : null;
    await setStorage(ctx, { privacySensitivity: 'L4', privacyFindings: [] });
    await sleep(500);
    await page.cdp.eval(`fetch('http://api.page.test:${PORT}/a.js?case=privacy-same-site-l4', { cache: 'no-store' }).catch(() => false)`);
    const l4 = await waitUntil(async () => {
      const v = await ctlEval(ctx, 'chrome.storage.local.get({ privacyFindings: [] })');
      return Array.isArray(v.privacyFindings)
        ? v.privacyFindings.find((f) => f.requestHost === 'api.page.test' && f.risk === 'same_site')
        : null;
    }, 8000, 300);
    record('P6', '隐私同站判断使用 eTLD+1：子域在 L3 不误报、L4 才记录',
      !l3Same && !!l4, { l3: l3Same || null, l4: l4 || null });
  } finally {
    await closePage(ctx.browser, page);
    await setStorage(ctx, { mode: 'block', privacyIntelligenceEnabled: false, privacyFindings: [] });
    await waitCoreRule(ctx, true, 8000);
    await sleep(500);
  }
}

async function testA2A3(ctx) {
  await resetAll(ctx);
  const page = await openScenarioPage(ctx.browser, ctx.port, 'playlist');
  try {
    const t = await waitPageDone(page);
    const playlistUrl = 'cdn-a.test:' + PORT + '/media/playlist.m3u8';
    const fails = failuresByUrl(page.events, playlistUrl);
    const retry = t && t.results ? t.results.playlist_retry : null;
    const segment = t && t.results ? t.results.segment : null;
    const retryResp = responsesByUrl(page.events, playlistUrl).find((r) => r.response && r.response.status === 200);

    record('A2.1', '第一条 .m3u8 请求被拦', hasBlocked(fails) && t && t.results.playlist && t.results.playlist.ok === false, {
      failures: fails.map((f) => f.errorText), firstResult: t && t.results && t.results.playlist,
    });
    record('A2.2', '.m3u8 重试与 .ts 分片返回 HTTP 200 且响应体 > 0',
      !!(retry && retry.ok && retry.status === 200 && retry.bytes > 0 && retryResp) &&
      !!(segment && segment.ok && segment.status === 200 && segment.bytes > 0),
      { retry, retryHttpStatus: retryResp && retryResp.response && retryResp.response.status, segment });

    const rules = await getRules(ctx);
    const allow = rules.find((r) => r.action && r.action.type === 'allow' &&
      r.condition && Array.isArray(r.condition.requestDomains) && r.condition.requestDomains.includes('cdn-a.test') &&
      Array.isArray(r.condition.initiatorDomains) && r.condition.initiatorDomains.includes('page.test'));
    record('A2.3', 'getDynamicRules() 出现 allow 规则，含 CDN host 与发起 frame host', !!allow, {
      matched: allow || null,
    });

    await waitUntil(async () => {
      const gs = await getGrants(ctx);
      return gs.some((g) => g.host === 'cdn-a.test' && g.state === 'active' && g.reasonCode === 'playlist_blocked');
    }, 6000, 200);
    const grants = await getGrants(ctx);
    const grant = grants.find((g) => g.host === 'cdn-a.test' && g.state === 'active' && g.reasonCode === 'playlist_blocked');
    const activeSameHost = grants.filter((g) => g.host === 'cdn-a.test' && g.state === 'active');
    record('A2.4', 'storage.local.mediaGrants 出现 playlist_blocked / active 条目（分片复用同一规则，不产生 segment 条目）',
      !!grant && activeSameHost.length === 1,
      { grant: grant || null, activeSameHost });

    const reasonText = '播放器要的播放清单被拦住了，已临时放行';
    await waitUntil(async () => {
      try {
        const txt = await ctx.control.cdp.eval('document.getElementById("media-grant-body").innerText');
        return typeof txt === 'string' && txt.includes('cdn-a.test') && txt.includes(reasonText);
      } catch { return false; }
    }, 6000, 250);
    let rowText = '';
    try { rowText = await ctx.control.cdp.eval('document.getElementById("media-grant-body").innerText'); } catch { /* ignore */ }
    record('A2.5', 'options 最近放行记录首行同时显示域名/到期时间/固定原因文案',
      typeof rowText === 'string' && rowText.includes('cdn-a.test') && rowText.includes(reasonText) && /\d{1,2}:\d{2}/.test(rowText),
      { rowText });

    const scriptResult = t && t.results ? t.results.script_during_grant : null;
    const scriptFails = failuresByUrl(page.events, 'cdn-a.test:' + PORT + '/a.js?case=during-grant');
    record('A3.1', '放行生效期间 <script src> 仍然被拦',
      !!(scriptResult && scriptResult.blocked === true) && hasBlocked(scriptFails),
      { scriptResult, failures: scriptFails.map((f) => f.errorText) });

    const xhr = t && t.results ? t.results.xhr_js : null;
    record('A3.2', '放行生效期间 fetch(type=xmlhttprequest) 的脚本 URL 允许成功（有意放宽，写进 README）',
      !!(xhr && xhr.ok && xhr.status === 200 && xhr.bytes > 0), { xhr });
  } finally {
    await closePage(ctx.browser, page);
    await sleep(800);
  }
}

async function testA4a(ctx) {
  await resetAll(ctx);
  let page = await openScenarioPage(ctx.browser, ctx.port, 'tabclose');
  try {
    let t = await waitPageDone(page);
    let okPlaylist = !!(t && t.results && t.results.playlist_retry && t.results.playlist_retry.ok === true);
    let gs = await getGrants(ctx);
    let grant = gs.find((g) => g.host === 'cdn-a4.test' && g.state === 'active' && Number.isInteger(g.ruleId));
    if (!okPlaylist || !grant) {
      // 扩展刚加载 / content script 与媒体观察器还没就绪时，第一次 tabclose 场景可能整段被拦。
      // 这个断言考的是关标签页后回收，不是首次放行速度；重开一次页面再判，避免假失败。
      await closePage(ctx.browser, page);
      await sleep(1000);
      page = await openScenarioPage(ctx.browser, ctx.port, 'tabclose');
      t = await waitPageDone(page);
      okPlaylist = !!(t && t.results && t.results.playlist_retry && t.results.playlist_retry.ok === true);
      gs = await getGrants(ctx);
      grant = gs.find((g) => g.host === 'cdn-a4.test' && g.state === 'active' && Number.isInteger(g.ruleId));
    }
    if (!okPlaylist || !grant) {
      record('A4.1', '关闭标签页后 10 秒内规则消失（连续 3 次 / 间隔 2 秒）且审计 revoked',
        false, { reason: 'precondition', playlistOk: okPlaylist, results: t && t.results, grant: grant || null });
      return;
    }
    await closePage(ctx.browser, page);
    await sleep(800);
    const gone = await confirmRuleGone(ctx, grant.ruleId, 10000);
    const after = (await getGrants(ctx)).find((g) => g.id === grant.id);
    record('A4.1', '关闭标签页后 10 秒内规则消失（连续 3 次 / 间隔 2 秒）且审计 revoked',
      okPlaylist && !!grant && gone && !!after && after.state === 'revoked',
      { playlistOk: okPlaylist, grant, gone, audit: after || null });
  } finally {
    await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testA4b(ctx) {
  await resetAll(ctx);
  const page = await openScenarioPage(ctx.browser, ctx.port, 'ended');
  try {
    const ready = await waitUntil(async () => {
      try {
        const r = await page.cdp.eval('window.__dfTest && window.__dfTest.results && window.__dfTest.results.playlist_retry && window.__dfTest.results.playlist_retry.ok === true');
        return r === true;
      } catch { return false; }
    }, 15000);
    const gs = await getGrants(ctx);
    const grant = gs.find((g) => g.host === 'cdn-a3.test' && g.state === 'active' && Number.isInteger(g.ruleId));
    record('A4.2-pre', 'ended 用例取得 active 媒体规则', !!ready && !!grant, { ready, grant: grant || null });
    if (!grant) return;
    await page.cdp.eval('window.__dfEndedTrigger = true');
    await waitPageDone(page, 10000);
    const gone = await confirmRuleGone(ctx, grant.ruleId, 10000);
    const after = (await getGrants(ctx)).find((g) => g.id === grant.id);
    record('A4.2', '播放到末尾（ended）后 10 秒内规则消失且审计 revoked',
      gone && !!after && after.state === 'revoked', { gone, audit: after || null });
  } finally {
    await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testA4c(ctx) {
  await resetAll(ctx);
  let p1 = null;
  let p2 = null;
  try {
    p1 = await openScenarioPage(ctx.browser, ctx.port, 'twotabs');
    p2 = await openScenarioPage(ctx.browser, ctx.port, 'twotabs');
    const done1 = await waitPageDone(p1);
    const done2 = await waitPageDone(p2);
    const twoHolders = await waitUntil(async () => {
      const gs = await getGrants(ctx);
      const g = gs.find((x) => x.host === 'cdn-a4.test' && x.state === 'active');
      return !!(g && Array.isArray(g.holders) && g.holders.length >= 2);
    }, 9000, 300);
    const gs = await getGrants(ctx);
    const grant = gs.find((g) => g.host === 'cdn-a4.test' && g.state === 'active');
    record('A4.3-pre', '两个标签页共享同一条媒体规则（holders >= 2）', twoHolders && !!grant, {
      done1: done1 && done1.results, done2: done2 && done2.results, grant: grant || null,
    });
    if (!grant) return;
    await closePage(ctx.browser, p1);
    p1 = null;
    await sleep(1500);
    const rules = await getRules(ctx);
    const still = rules.some((r) => r.id === grant.ruleId);
    const after = (await getGrants(ctx)).find((g) => g.id === grant.id);
    let rowText = '';
    try { rowText = await ctx.control.cdp.eval('document.getElementById("media-grant-body").innerText'); } catch { /* ignore */ }
    record('A4.3', '关掉一个标签页不影响另一个：规则保留、审计 active、UI 显示仍在使用',
      still && !!after && after.state === 'active' && Array.isArray(after.holders) && after.holders.length === 1 && rowText.includes('仍在使用'),
      { still, audit: after || null, rowText });
  } finally {
    if (p1) await closePage(ctx.browser, p1);
    if (p2) await closePage(ctx.browser, p2);
    await sleep(500);
  }
}

async function testA4d(ctx) {
  await resetAll(ctx);
  let page = null;
  try {
    await setStorage(ctx, { mediaGrantTtlMs: 10 * 1000 });
    page = await openScenarioPage(ctx.browser, ctx.port, 'tabclose');
    const t = await waitPageDone(page);
    const gs = await getGrants(ctx);
    const grant = gs.find((g) => g.host === 'cdn-a4.test' && g.state === 'active' && Number.isInteger(g.ruleId));
    const alarm = await ctlEval(ctx, `chrome.alarms.get('df-transient-sweep')`);
    record('A4.4-pre', '到期用例：10 秒 TTL 已设置，sweep alarm 周期为 5 分钟',
      !!(t && t.results.playlist_retry && t.results.playlist_retry.ok) && !!grant && alarm && alarm.periodInMinutes === 5,
      { grant: grant || null, alarm });
    if (!grant) return;
    // 页面里的 audio 是 loop 的；先暂停，避免每圈 play 事件刷新 lastActivityAt。
    await page.cdp.eval('(function(){ const a = document.getElementById("tone"); a.loop = false; a.pause(); return true; })()');
    await sleep(14000);   // 超过 10 秒 TTL（再留出 2.8s 媒体线索补报的余量），不关闭标签页
    await ctlMessage(ctx, { type: 'sweep-now' });
    const gone = await confirmRuleGone(ctx, grant.ruleId, 10000);
    const after = (await getGrants(ctx)).find((g) => g.id === grant.id);
    record('A4.4', '空闲超过 TTL 后由 sweep 回收（独立函数），审计 expired',
      gone && !!after && after.state === 'expired', { gone, audit: after || null, alarm });
  } finally {
    if (page) await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testA4e(ctx) {
  await resetAll(ctx);
  let page = null;
  try {
    page = await openScenarioPage(ctx.browser, ctx.port, 'tabclose');
    const t = await waitPageDone(page);
    const gs = await getGrants(ctx);
    const grant = gs.find((g) => g.host === 'cdn-a4.test' && g.state === 'active' && Number.isInteger(g.ruleId));
    record('A4.5-pre', '刷新页面用例先取得 active 媒体规则',
      !!(t && t.results.playlist_retry && t.results.playlist_retry.ok) && !!grant, { grant: grant || null });
    if (!grant) return;
    await page.cdp.send('Page.navigate', { url: `http://page.test:${PORT}/?scenario=custom&run=unload` });
    await waitUntil(async () => {
      try {
        return (await page.cdp.eval('location.search.includes("run=unload")')) === true &&
          (await page.cdp.eval('document.readyState')) === 'complete';
      } catch { return false; }
    }, 15000);
    const gone = await confirmRuleGone(ctx, grant.ruleId, 10000);
    const after = (await getGrants(ctx)).find((g) => g.id === grant.id);
    record('A4.5', '刷新页面（pagehide 转 unload）后 10 秒内规则消失且审计 revoked',
      gone && !!after && after.state === 'revoked', { gone, audit: after || null });
  } finally {
    if (page) await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testA4f(ctx) {
  await resetAll(ctx);
  let page = null;
  try {
    await setStorage(ctx, { mediaGrantTtlMs: 10 * 1000 });
    page = await openScenarioPage(ctx.browser, ctx.port, 'heartbeat');
    const grant = await waitUntil(async () => {
      try {
        const ok = await page.cdp.eval('window.__dfTest && window.__dfTest.results && window.__dfTest.results.playlist_retry && window.__dfTest.results.playlist_retry.ok === true');
        if (!ok) return false;
      } catch { return false; }
      const gs = await getGrantView(ctx);
      return gs.find((g) => g.host === 'cdn-a8.test' && g.state === 'active' && Number.isInteger(g.ruleId)) || false;
    }, 20000, 250);
    record('A4.6-pre', '心跳用例取得 active 规则，TTL=10 秒', !!grant, { grant: grant || null });
    if (!grant) return;
    const exp0 = grant.expiresAt;

    await sleep(10000);   // 1TTL
    await ctlMessage(ctx, { type: 'sweep-now' });
    const rules1 = await getRules(ctx);
    const still1 = rules1.some((r) => r.id === grant.ruleId);
    const mid1 = (await getGrantView(ctx)).find((g) => g.id === grant.id);
    record('A4.6-1x', '持续播放跨过 1TTL 后 sweep 不回收，expiresAt 已顺延',
      still1 && !!mid1 && mid1.state === 'active' && mid1.expiresAt > exp0,
      { firstExpiresAt: exp0, expiresAt: mid1 && mid1.expiresAt, still: still1 });

    await sleep(10000);   // 2TTL
    await ctlMessage(ctx, { type: 'sweep-now' });
    const rules2 = await getRules(ctx);
    const still2 = rules2.some((r) => r.id === grant.ruleId);
    const mid2 = (await getGrantView(ctx)).find((g) => g.id === grant.id);
    record('A4.6-2x', '持续播放跨过 2TTL 后再 sweep 仍不回收，expiresAt 继续顺延',
      still2 && !!mid2 && mid2.state === 'active' && mid2.expiresAt > mid1.expiresAt,
      { firstExpiresAt: exp0, at1x: mid1 && mid1.expiresAt, at2x: mid2 && mid2.expiresAt, still: still2 });

    const t = await waitPageDone(page, 35000);
    const beats = [];
    for (let i = 1; i <= 5; i++) beats.push(t && t.results ? t.results['beat' + i] : null);
    const allBeats = beats.every((r) => r && r.ok && r.status === 200 && r.bytes > 0);
    const stillAfter = (await getRules(ctx)).some((r) => r.id === grant.ruleId);
    const after = (await getGrantView(ctx)).find((g) => g.id === grant.id);
    record('A4.6', '持续播放超过 2TTL：规则始终存在、5 次 .ts 首次 200、审计 active 且 expiresAt 顺延',
      still1 && still2 && !!mid1 && mid1.state === 'active' && mid1.expiresAt > exp0 &&
      !!mid2 && mid2.state === 'active' && mid2.expiresAt > mid1.expiresAt &&
      allBeats && stillAfter && !!after && after.state === 'active',
      { firstExpiresAt: exp0, at1x: mid1 && mid1.expiresAt, at2x: mid2 && mid2.expiresAt, beats, stillAfter, audit: after || null });
  } finally {
    if (page) await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testA5(ctx) {
  await resetAll(ctx);
  const page = await openScenarioPage(ctx.browser, ctx.port, 'switchoff');
  try {
    const t = await waitPageDone(page);
    const gs = await getGrants(ctx);
    const grant = gs.find((g) => g.host === 'cdn-a5.test' && g.state === 'active');
    record('A5-pre', '开关关闭前存在 active 放行', !!(t && t.results.playlist_retry && t.results.playlist_retry.ok) && !!grant, {
      results: t && t.results, grant: grant || null,
    });
    await setStorage(ctx, { streamingGateEnabled: false });
    const cleared = await waitUntil(async () => {
      const rules = await getRules(ctx);
      const mediaAllow = rules.filter((r) => r.action && r.action.type === 'allow' && r.condition &&
        Array.isArray(r.condition.requestDomains) && r.condition.requestDomains.length);
      const gg = await getGrants(ctx);
      return mediaAllow.length === 0 && gg.every((g) => g.state !== 'active');
    }, 2000, 100);
    record('A5.1', '关闭开关后 2 秒内媒体 allow 规则清空且 active 审计全部 revoked', !!cleared, {
      rules: (await getRules(ctx)).filter((r) => r.action && r.action.type === 'allow'),
      grants: await getGrants(ctx),
    });

    const mark = page.events.length;
    await page.cdp.send('Page.navigate', { url: `http://page.test:${PORT}/?scenario=switchoff&run=2` });
    await waitUntil(async () => {
      try {
        return (await page.cdp.eval('location.search.includes("run=2")')) === true &&
          (await page.cdp.eval('window.__dfTest && window.__dfTest.done === true')) === true;
      } catch { return false; }
    }, 20000);
    const t2 = await page.cdp.eval('window.__dfTest || null').catch(() => null);
    const postFails = page.events.slice(mark).filter((e) => e.method === 'Network.loadingFailed');
    const playlistFailuresAfter = failuresByUrl(page.events.slice(mark), 'cdn-a5.test:' + PORT + '/media/playlist.m3u8');
    record('A5.2', '重新加载页面后同一媒体请求恢复被拦',
      !!hasBlocked(playlistFailuresAfter) && t2 && t2.results && t2.results.playlist && t2.results.playlist.ok === false &&
      t2.results.playlist_retry && t2.results.playlist_retry.ok === false,
      { playlistFailuresAfter: playlistFailuresAfter.map((f) => f.errorText), results: t2 && t2.results, failedEvents: postFails.length });
    await setStorage(ctx, { streamingGateEnabled: true });
  } finally {
    await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testA6(ctx) {
  await resetAll(ctx);
  let page = null;
  try {
    // CORE 会拦第三方 sub_frame；先把 frame.test 加白名单，让 iframe 能加载。
    // 这只影响 iframe 自身，不会放行 cdn-a6.test 的媒体请求。
    await setStorage(ctx, { whitelist: ['frame.test'] });
    await waitUntil(async () => {
      const rules = await getRules(ctx);
      const core = rules.find((r) => r.id === 1);
      return !!(core && core.condition && Array.isArray(core.condition.excludedRequestDomains) &&
        core.condition.excludedRequestDomains.includes('frame.test'));
    }, 6000, 200);
    page = await openScenarioPage(ctx.browser, ctx.port, 'iframe');
    // A6 的产品语义是本框无互动，但整个标签页已有真实用户互动。
    // 自动化夹具同样必须像真人一样先产生一次 isTrusted 输入；这里用 CDP 派发真实鼠标
    // pressed/released（不是 Runtime.evaluate 的 userGesture 捷径），再等消息写入后台。
    // 点击坐标选页面左下空白处，避开随后创建的 iframe。
    const clickX = 20;
    const clickY = 700;
    await page.cdp.send('Input.dispatchMouseEvent', {
      type: 'mousePressed', x: clickX, y: clickY, button: 'left', buttons: 1, clickCount: 1,
    });
    await page.cdp.send('Input.dispatchMouseEvent', {
      type: 'mouseReleased', x: clickX, y: clickY, button: 'left', buttons: 0, clickCount: 1,
    });
    await sleep(500);
    const got = await waitUntil(async () => {
      const gs = await getGrants(ctx);
      return gs.find((g) => g.host === 'cdn-a6.test' && g.state === 'active');
    }, 15000, 300);
    const rules = await getRules(ctx);
    const allow = rules.find((r) => r.action && r.action.type === 'allow' && r.condition &&
      Array.isArray(r.condition.requestDomains) && r.condition.requestDomains.includes('cdn-a6.test'));
    record('A6', 'iframe 内静音 <video> 借标签页激活建立会话并放行媒体 host',
      !!got && !!allow && allow.condition.initiatorDomains.includes('frame.test'), { grant: got || null, allow: allow || null });
  } finally {
    await closePage(ctx.browser, page);
    await sleep(500);
  }

  await resetAll(ctx);
  page = null;
  try {
    page = await openScenarioPage(ctx.browser, ctx.port, 'audio');
    // 音频不能用标签页级激活兜底；正例必须在本 frame 里产生真实点击，再验证静音音频仍可放行。
    await sleep(100);
    await realClick(page.cdp, 20, 700);
    const frameActivated = await waitUntil(() => page.cdp.eval(
      'navigator.userActivation && navigator.userActivation.hasBeenActive === true'), 3000, 100);
    const t = await waitPageDone(page);
    const gs = await getGrants(ctx);
    const grant = gs.find((g) => g.host === 'cdn-a6b.test' && g.state === 'active');
    const m4a = t && t.results ? t.results.m4a : null;
    record('A6b', '<audio> 播放触发会话，.m4a 分片成功放行',
      !!frameActivated && !!grant && !!(m4a && m4a.ok && m4a.status === 200 && m4a.bytes > 0), {
      frameActivated: !!frameActivated, grant: grant || null, m4a, results: t && t.results,
    });
  } finally {
    await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testA7a(ctx) {
  await resetAll(ctx);
  let page = null;
  let msgPage = null;
  try {
    await setStorage(ctx, { advancedMode: true });
    // picker-add 的站点归属只信 sender；设置页的 origin 是 chrome-extension://，
    // 所以必须先打开一个 page.test 页面，再从它的 content script 隔离世界发消息。
    msgPage = await openScenarioPage(ctx.browser, ctx.port, 'custom');
    const pickerRes = await evalInContentWorld(msgPage.cdp,
      `chrome.runtime.sendMessage({ type: 'picker-add', selector: '#hide-me', url: 'http://cdn-a7a.test:${PORT}/media/picker-lock.m3u8' })`);
    const pickerReady = await waitUntil(async () => {
      const v = await ctlEval(ctx, 'chrome.storage.local.get({ pickerRules: [] })');
      const rec = (v.pickerRules || []).find((r) => Array.isArray(r.dnrRuleIds) && r.dnrRuleIds.length > 0);
      return rec || false;
    }, 5000, 200);
    await closePage(ctx.browser, msgPage);
    msgPage = null;
    page = await openScenarioPage(ctx.browser, ctx.port, 'picker');
    const t = await waitPageDone(page);
    const lockUrl = 'cdn-a7a.test:' + PORT + '/media/picker-lock.m3u8';
    const fails = failuresByUrl(page.events, lockUrl);
    const first = t && t.results ? t.results.picker_first : null;
    const second = t && t.results ? t.results.picker_second : null;
    record('A7.1', '元素拾取写的网络拦截（priority 5000）仍压过媒体放行',
      !!(pickerRes && pickerRes.ok && pickerReady) &&
        hasBlocked(fails) && fails.length >= 2 && first && first.ok === false && second && second.ok === false, {
      pickerRes, pickerReady: !!pickerReady,
      failures: fails.map((f) => f.errorText), first, second,
    });
  } finally {
    if (msgPage) await closePage(ctx.browser, msgPage);
    if (page) await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testA7b(ctx) {
  await resetAll(ctx);
  let page = null;
  try {
    await ctlEval(ctx, `chrome.declarativeNetRequest.updateDynamicRules(${JSON.stringify({
      addRules: [{
        id: 1900001,
        priority: 101,
        action: { type: 'block' },
        condition: {
          urlFilter: '|http://cdn-a7b.test:' + PORT + '/media/ad101.ts',
          resourceTypes: ['xmlhttprequest'],
        },
      }],
    })})`);
    page = await openScenarioPage(ctx.browser, ctx.port, 'adpriority');
    const t = await waitPageDone(page);
    const playlist = t && t.results ? t.results.playlist_retry : null;
    const ad101 = t && t.results ? t.results.ad101 : null;
    const never = t && t.results ? t.results.never_granted : null;
    const adFails = failuresByUrl(page.events, 'cdn-a7b.test:' + PORT + '/media/ad101.ts');
    const neverFails = failuresByUrl(page.events, 'cdn-never.test:' + PORT + '/x.ts');
    const gs = await getGrants(ctx);
    record('A7.2', '广告规则集 priority >= 101 的 block 不被媒体放行覆盖',
      !!(playlist && playlist.ok) && !!(ad101 && ad101.ok === false) && hasBlocked(adFails),
      { playlist, ad101, failures: adFails.map((f) => f.errorText) });
    record('A7.3', '会话激活期间，从未出现过媒体清单的第三方域 /x.ts 仍被拦且不写 mediaGrants',
      !!(never && never.ok === false) && hasBlocked(neverFails) && !gs.some((g) => g.host === 'cdn-never.test'),
      { never, failures: neverFails.map((f) => f.errorText), grants: gs.map((g) => ({ host: g.host, state: g.state })) });
  } finally {
    if (page) await closePage(ctx.browser, page);
    try {
      await ctlEval(ctx, 'chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [1900001] })');
    } catch { /* ignore */ }
    await sleep(500);
  }
}

async function testA8a(ctx) {
  await resetAll(ctx);
  let page = null;
  try {
    await setStorage(ctx, { whitelist: ['cdn-whitelist.test'] });
    await waitUntil(async () => {
      const rules = await getRules(ctx);
      const core = rules.find((r) => r.id === 1);
      return !!(core && core.condition && Array.isArray(core.condition.excludedRequestDomains) &&
        core.condition.excludedRequestDomains.includes('cdn-whitelist.test'));
    }, 6000, 200);
    page = await openScenarioPage(ctx.browser, ctx.port, 'whitelist');
    const t = await waitPageDone(page);
    const r = t && t.results ? t.results.whitelist : null;
    record('A8.1', '白名单生效：第三方脚本 URL 通过 fetch 成功', !!(r && r.ok && r.status === 200 && r.bytes > 0), { result: r });
  } finally {
    if (page) await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testA8b(ctx) {
  await resetAll(ctx);
  let page = null;
  try {
    page = await openScenarioPage(ctx.browser, ctx.port, 'custom');
    // 2.6 起 picker-add 只信 sender 的站点：必须从页面自己的 content script 隔离世界发，
    // 不能再从设置页假装 hostname（设置页的 origin 是 chrome-extension://）。
    const res = await evalInContentWorld(page.cdp,
      `chrome.runtime.sendMessage({ type: 'picker-add', selector: '#hide-me', url: null })`);
    const hidden = await waitUntil(async () => {
      try { return (await page.cdp.eval('getComputedStyle(document.getElementById("hide-me")).display')) === 'none'; }
      catch { return false; }
    }, 8000, 250);
    record('A8.2', '元素拾取隐藏生效（selector 命中后 display:none）', !!(res && res.ok) && hidden, { res, hidden });
  } finally {
    if (page) await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testA8c(ctx) {
  await resetAll(ctx);
  let page = null;
  try {
    await setStorage(ctx, { mode: 'record' });
    const coreGone = await waitCoreRule(ctx, false, 8000);
    await sleep(500);
    page = await openScenarioPage(ctx.browser, ctx.port, 'record');
    await waitPageDone(page);
    await sleep(1800);
    const logs = await getLogs(ctx);
    const hit = logs.find((l) => l.url && l.url.includes('cdn-a.test:' + PORT + '/a.js?case=record'));
    record('A8.3', '记录模式仍记日志（目标请求出现在 storage.local.logs）', !!coreGone && !!hit, {
      coreGone, logCount: logs.length, hit: hit || null,
    });
    await setStorage(ctx, { mode: 'block' });
    await waitCoreRule(ctx, true, 8000);
  } finally {
    if (page) await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testA8d(ctx) {
  await resetAll(ctx);
  try {
    const res = await ctlMessage(ctx, { type: 'custom-add', text: '||example.com^' });
    await sleep(800);
    const rules = await getRules(ctx);
    const custom = rules.find((r) => r.id >= 1000000 && r.id < 2000000 && r.action && r.action.type === 'block');
    record('A8.4', '自定义规则批量导入仍可跑（生成 CUSTOM 动态规则）',
      !!(res && res.ok && res.succeeded > 0) && !!custom, { result: res, customRule: custom || null });
  } finally {
    await resetAll(ctx);
  }
}

async function testA8e(ctx) {
  const chromeManifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'dist/chrome/manifest.json'), 'utf8'));
  const ffManifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'dist/firefox/manifest.json'), 'utf8'));
  const ffCs = Array.isArray(ffManifest.content_scripts) ? ffManifest.content_scripts : [];
  const ffHasContent = ffCs.some((c) => Array.isArray(c.js) && c.js.includes('content.js'));
  const ffHasObserver = ffCs.some((c) => Array.isArray(c.js) && c.js.includes('media-observer.js'));
  const ffBgScripts = ffManifest.background && Array.isArray(ffManifest.background.scripts)
    ? ffManifest.background.scripts : [];
  const bgIndex = (n) => ffBgScripts.indexOf(n);
  const ffBgOrderOk = bgIndex('budget-manager.js') >= 0 &&
    bgIndex('budget-manager.js') < bgIndex('background.js') &&
    bgIndex('dnr-converter.bundle.js') >= 0 &&
    bgIndex('dnr-converter.bundle.js') < bgIndex('background.js') &&
    bgIndex('psl.js') >= 0 && bgIndex('psl.js') < bgIndex('background.js') &&
    bgIndex('psl.js') < bgIndex('privacy-engine.js');
  const filesExist = fs.existsSync(path.join(ROOT, 'dist/firefox/content.js')) &&
    fs.existsSync(path.join(ROOT, 'dist/firefox/media-observer.js')) &&
    fs.existsSync(path.join(ROOT, 'dist/firefox/psl.js')) &&
    fs.existsSync(path.join(ROOT, 'dist/chrome/psl.js')) &&
    fs.existsSync(path.join(ROOT, 'dist/chrome/media-observer.js'));
  const versionOk = chromeManifest.version === EXPECTED_VERSION && ffManifest.version === EXPECTED_VERSION;
  record('A8.5', 'Firefox 包 content_scripts 含 content.js / media-observer.js，且 background.scripts 顺序仍正确',
    ffHasContent && ffHasObserver && ffBgOrderOk && filesExist && versionOk, {
      versionOk,
      chromeVersion: chromeManifest.version,
      firefoxVersion: ffManifest.version,
      firefoxContentScripts: ffCs,
      firefoxBackgroundScripts: ffBgScripts,
      ffBgOrderOk,
      filesExist,
    });
}

async function testA8f(ctx) {
  await resetAll(ctx);
  let info = null;
  let cdp = null;
  try {
    await ctlEval(ctx, `chrome.tabs.create({ url: chrome.runtime.getURL('popup.html'), active: true })`);
    info = await waitForTarget(ctx.port, (t) => t.type === 'page' && /\/popup\.html$/.test(t.url || ''), 10000);
    if (!info) throw new Error('popup target not found');
    cdp = await CDP.connect(info.webSocketDebuggerUrl, 'popup');
    await cdp.send('Runtime.enable');
    await waitUntil(async () => {
      try { return (await cdp.eval('document.readyState')) === 'complete'; } catch { return false; }
    }, 10000);
    await sleep(1500);
    const summary = await cdp.eval('document.getElementById("media-summary")?.textContent || ""');
    const status = await cdp.eval('document.getElementById("status")?.textContent || ""');
    const hasButton = await cdp.eval('!!document.getElementById("media-revoke")');
    record('A8.6', 'popup 摘要行渲染正常（本页播放中 / 立即撤销，无初始化失败）',
      typeof summary === 'string' && summary.includes('本页播放中') && !status.includes('初始化失败') && hasButton === true,
      { summary, status, hasButton });
  } finally {
    if (cdp) cdp.close();
    if (info) { try { await ctx.browser.send('Target.closeTarget', { targetId: info.id }); } catch { /* ignore */ } }
    await sleep(500);
  }
}

// ============ F4：消息来源校验（2.6 安全基础） ============
async function testF4MessageSource(ctx) {
  await resetAll(ctx);
  // Chrome 158 不允许 service worker 用 runtime.sendMessage 给同一个 SW 回投（会报
  // "Receiving end does not exist"）。为了真实覆盖缺 sender.tab的分支，这里打开真正的
  // 扩展 action popup（不是 chrome.tabs.create 出来的 popup.html 标签页），并用
  // media-hints 探测 sender.tab 是否缺失：返回 no_tab 才采用它。打不开或仍有 tab 时
  // 退化为扩展页（chrome-extension:// 源，同样没有可归属的网页站点）。
  let noTabPopup = null;
  let senderContext = 'extension-page';
  let senderNote = null;
  try {
    const p = await openNoTabPopup(ctx);
    if (p.ok) {
      noTabPopup = p;
      senderContext = 'action-popup-no-tab';
    } else {
      senderNote = p.error || 'popup probe failed';
      await closeNoTabPopup(ctx, p);
    }
  } catch (e) {
    senderNote = String(e);
  }

  const send = async (message) => {
    if (noTabPopup && noTabPopup.cdp) {
      try {
        return await noTabPopup.cdp.eval(`chrome.runtime.sendMessage(${JSON.stringify(message)})`, 5000);
      } catch (e) {
        senderNote = String(e);
        await closeNoTabPopup(ctx, noTabPopup);
        noTabPopup = null;
      }
    }
    senderContext = 'extension-page';
    return ctlMessage(ctx, message);
  };

  try {
    // F4.1 未知 type 必须显式拒绝，且不产生存储/规则副作用。
    let before = await ruleSideEffectSnapshot(ctx);
    let unknown = null;
    let unknownErr = null;
    try {
      unknown = await send({ type: 'df-not-a-real-message-type' });
    } catch (e) { unknownErr = String(e); }
    await sleep(500);
    let after = await ruleSideEffectSnapshot(ctx);
    record('F4.1', '未知消息 type 返回 unknown_type，且不产生存储 / 动态规则副作用',
      !unknownErr && !!unknown && unknown.ok === false && unknown.error === 'unknown_type' &&
        stableJson(before) === stableJson(after),
      { response: unknown, error: unknownErr, senderContext, senderNote, popupProbe: noTabPopup && noTabPopup.probe,
        sideEffectsUnchanged: stableJson(before) === stableJson(after), before, after });

    // F4.2 cosmetic-get 不再采信 msg.hostname。
    // 先真实写入一条 victim.test 的拾取规则 + 一条 page.test 的规则。
    await setStorage(ctx, {
      pickerRules: [
        { id: 'f4-victim', hostname: 'victim.test', selector: '.victim-ad', url: null,
          dnrRuleIds: [], expiresAt: null, dnrExpired: false, createdAt: Date.now(), active: true },
        { id: 'f4-self', hostname: 'page.test', selector: '#hide-me', url: null,
          dnrRuleIds: [], expiresAt: null, dnrExpired: false, createdAt: Date.now(), active: true },
      ],
    });
    before = await ruleSideEffectSnapshot(ctx);
    let extCosmetic = null;
    let extCosmeticErr = null;
    try {
      extCosmetic = await send({ type: 'cosmetic-get', hostname: 'victim.test' });
    } catch (e) { extCosmeticErr = String(e); }
    await sleep(300);
    after = await ruleSideEffectSnapshot(ctx);
    const extRules = extCosmetic && Array.isArray(extCosmetic.rules) ? extCosmetic.rules : null;
    const extOk = !extCosmeticErr && !!extRules && extRules.length === 0;

    // 加强：从 page.test 的 content script 隔离世界发同样自称 victim.test的消息，
    // 只能拿到 page.test 自己的规则，不能拿到 victim.test 的规则。
    let pageCheck = { available: false, ok: true };
    let page = null;
    try {
      page = await openScenarioPage(ctx.browser, ctx.port, 'f4-msg-source');
      const fromA = await evalInContentWorld(page.cdp,
        `chrome.runtime.sendMessage({ type: 'cosmetic-get', hostname: 'victim.test' })`);
      const aRules = fromA && Array.isArray(fromA.rules) ? fromA.rules : [];
      pageCheck = {
        available: true,
        ok: aRules.some((r) => r && r.hostname === 'page.test') &&
          !aRules.some((r) => r && r.hostname === 'victim.test'),
        rules: aRules,
      };
    } catch (e) {
      pageCheck = { available: false, ok: true, error: String(e) };
    } finally {
      if (page) await closePage(ctx.browser, page);
      await sleep(300);
    }
    const unchanged2 = stableJson(before) === stableJson(after);
    // 不许"页面侧检查不可用就静默通过"：pageCheck 必须真的跑过并成立。
    record('F4.2', 'cosmetic-get 不采信 msg.hostname：无站点发送方谎称 victim.test 返回空；A 站只拿到 A 的规则',
      extOk && unchanged2 && pageCheck.available === true && pageCheck.ok === true,
      { extCosmetic, extCosmeticErr, senderContext, senderNote, popupProbe: noTabPopup && noTabPopup.probe,
        extRuleCount: extRules ? extRules.length : null,
        pageCheck, sideEffectsUnchanged: unchanged2 });

    // 打开页面 A 后 Chrome 会关掉 action popup；F4.3 前重新打开，
    // 尽量保证这一条也由真实的无 sender.tab发送方发起。
    if (noTabPopup) {
      await closeNoTabPopup(ctx, noTabPopup);
      noTabPopup = null;
    }
    try {
      const p = await openNoTabPopup(ctx);
      if (p.ok) {
        noTabPopup = p;
        senderContext = 'action-popup-no-tab';
        senderNote = null;
      } else {
        senderNote = p.error || 'popup reopen failed';
        senderContext = 'extension-page';
        await closeNoTabPopup(ctx, p);
      }
    } catch (e) {
      senderNote = String(e);
      senderContext = 'extension-page';
    }

    // F4.3 无 sender.tab 的发送方（action popup；退化时用扩展页）发 picker-add 并谎称
    // hostname:evil.test 必须被拒绝，且 pickerRules 前后完全一致。
    before = await ruleSideEffectSnapshot(ctx);
    let pickerAdd = null;
    let pickerAddErr = null;
    try {
      pickerAdd = await send({ type: 'picker-add', hostname: 'evil.test', selector: '#evil', url: null });
    } catch (e) { pickerAddErr = String(e); }
    await sleep(300);
    after = await ruleSideEffectSnapshot(ctx);
    record('F4.3', 'picker-add 来自无标签页 / 无站点归属的发送方时返回 no_tab，且 pickerRules 不变',
      !pickerAddErr && !!pickerAdd && pickerAdd.ok === false && pickerAdd.error === 'no_tab' &&
        stableJson(before) === stableJson(after),
      { response: pickerAdd, error: pickerAddErr, senderContext, senderNote, popupProbe: noTabPopup && noTabPopup.probe,
        sideEffectsUnchanged: stableJson(before) === stableJson(after), before, after });
  } finally {
    if (noTabPopup) await closeNoTabPopup(ctx, noTabPopup);
  }
}
async function testF4Repeat(ctx) {
  const staticRule = readStaticEasylistP2Rule();
  const staticOk = !!(staticRule && staticRule.priority === 2 && staticRule.action && staticRule.action.type === 'block' &&
    staticRule.condition && staticRule.condition.urlFilter === '-ad-manager/');
  for (let i = 1; i <= REPEAT; i++) {
    await resetAll(ctx);
    await ensureEasylistEnabled(ctx);
    let page = null;
    try {
      page = await openScenarioPage(ctx.browser, ctx.port, 'staticp2');
      const t = await waitPageDone(page);
      const first = t && t.results ? t.results.staticp2 : null;
      const retry = t && t.results ? t.results.staticp2_retry : null;
      const urlPart = 'cdnpri.test:' + PORT + '/media/-ad-manager/list.m3u8';
      const fails = failuresByUrl(page.events, urlPart);
      const rules = await getRules(ctx);
      const allow = rules.find((r) => r.action && r.action.type === 'allow' &&
        r.condition && Array.isArray(r.condition.requestDomains) && r.condition.requestDomains.includes('cdnpri.test'));
      const gs = await getGrants(ctx);
      const grant = gs.find((g) => g.host === 'cdnpri.test' && g.state === 'active' && g.reasonCode === 'playlist_blocked');
      record('F4.repeat.' + i,
        '静态 EasyList p2 block vs 动态 allow p2（第 ' + i + '/' + REPEAT + ' 次）',
        staticOk && hasBlocked(fails) && !!first && first.ok === false &&
          !!retry && retry.ok && retry.status === 200 && retry.bytes > 0 &&
          !!allow && allow.priority === 2 && !!grant,
        {
          staticRule: staticRule ? { id: staticRule.id, priority: staticRule.priority, urlFilter: staticRule.condition && staticRule.condition.urlFilter } : null,
          failures: fails.map((f) => f.errorText),
          first, retry, allow: allow || null, grant: grant || null,
        });
    } finally {
      if (page) await closePage(ctx.browser, page);
      await sleep(500);
    }
  }
}

async function testF22HostLimit(ctx) {
  await resetAll(ctx);
  // 默认档位是“标准”（5 个域名上限）。这条断言考的是旧版“8 域名上限”的宽松档位，
  // 2.8 起 8 个是宽松档位的策略值，所以显式切到宽松再测，S1 另测四档与策略表一致。
  await setSecurity(ctx, { securityLevel: 'lenient' });
  let page = null;
  try {
    page = await openScenarioPage(ctx.browser, ctx.port, 'hostlimit');
    const t = await waitPageDone(page, 25000);
    const results = (t && t.results) || {};
    const firstEight = [];
    for (let i = 1; i <= 8; i++) firstEight.push(results['limit' + i + '_retry']);
    const firstEightOk = firstEight.every((r) => r && r.ok && r.status === 200 && r.bytes > 0);
    const ninthBlocked = results.limit9 && results.limit9.ok === false &&
      results.limit9_retry && results.limit9_retry.ok === false;
    const gs = await getGrants(ctx);
    const activeHosts = [...new Set(gs.filter((g) => g.state === 'active' && g.reasonCode === 'playlist_blocked').map((g) => g.host))];
    const limitGrants = gs.filter((g) => g.host === 'cdn-limit9.test' && g.reasonCode === 'limit_reached');
    const reasonText = '本标签页已放行 8 个域名（上限），这个域名没有放行';
    await waitUntil(async () => {
      try {
        const txt = await ctx.control.cdp.eval('document.getElementById("media-grant-body").innerText');
        return typeof txt === 'string' && txt.includes(reasonText);
      } catch { return false; }
    }, 6000, 250);
    let rowText = '';
    try { rowText = await ctx.control.cdp.eval('document.getElementById("media-grant-body").innerText'); } catch { /* ignore */ }
    record('F2-2', '每标签页 8 个域名上限：前 8 个正常放行；第 9 个被拦且记录 limit_reached / 正确人话原因',
      activeHosts.length === 8 && firstEightOk && ninthBlocked && limitGrants.length >= 1 && rowText.includes(reasonText),
      { activeHosts, firstEightOk, ninthBlocked, limitGrants, rowText });
  } finally {
    if (page) await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testConsent0(ctx) {
  await resetAll(ctx);
  const ids = [1900101, 1900102, 1900103];
  const results = {};
  const add = async (name, rule) => {
    try {
      await ctlEval(ctx, `chrome.declarativeNetRequest.updateSessionRules(${JSON.stringify({ addRules: [rule] })})`);
      results[name] = { accepted: true };
    } catch (e) {
      results[name] = { accepted: false, error: String(e).slice(0, 500) };
    }
  };
  try {
    await add('thirdPartyInitiator', {
      id: ids[0], priority: 100, action: { type: 'block' },
      condition: { domainType: 'thirdParty', initiatorDomains: ['page.test'], resourceTypes: ['xmlhttprequest'] },
    });
    await add('tabIds', {
      id: ids[1], priority: 100, action: { type: 'block' },
      condition: { tabIds: [1], resourceTypes: ['xmlhttprequest'] },
    });
    await add('removeCookie', {
      id: ids[2], priority: 100,
      action: { type: 'modifyHeaders', requestHeaders: [{ header: 'cookie', operation: 'remove' }] },
      condition: { domainType: 'thirdParty', initiatorDomains: ['page.test'], resourceTypes: ['xmlhttprequest'] },
    });
    const session = await ctlEval(ctx, 'chrome.declarativeNetRequest.getSessionRules()');
    record('C0.1', 'session rule: domainType thirdParty + initiatorDomains 可写', !!results.thirdPartyInitiator.accepted, results.thirdPartyInitiator);
    record('C0.2', 'session rule: tabIds 条件可写', !!results.tabIds.accepted, results.tabIds);
    record('C0.3', 'session rule: modifyHeaders 移除 Cookie 可写', !!results.removeCookie.accepted, results.removeCookie);
    record('C0.4', 'getSessionRules 返回测试规则', Array.isArray(session) && session.some((r) => ids.includes(r.id)), { rules: session });
  } finally {
    try {
      await ctlEval(ctx, `chrome.declarativeNetRequest.updateSessionRules(${JSON.stringify({ removeRuleIds: ids })})`);
    } catch { /* ignore */ }
  }
}

async function consentPageTabId(ctx) {
  return waitUntil(async () => {
    try {
      const tabs = await ctlEval(ctx, 'chrome.tabs.query({})');
      const t = (tabs || []).find((x) => x && x.url &&
        x.url.includes('page.test') && x.url.includes('scenario=consent'));
      return t ? t.id : false;
    } catch { return false; }
  }, 8000, 200);
}

async function setConsentPolicy(ctx, mode) {
  await setStorage(ctx, {
    consentGuardEnabled: true,
    consentGuardDefaultMode: 'ask',
    consentSitePolicies: [{
      host: 'page.test', mode, includeSubdomains: false,
      ttlMs: 120000, updatedAt: Date.now(),
    }],
  });
  await sleep(300);
}

async function testConsent1(ctx) {
  await resetAll(ctx);
  await setStorage(ctx, {
    mode: 'record',
    privacyIntelligenceEnabled: false,
    consentGuardEnabled: true,
    consentGuardDefaultMode: 'ask',
    consentSitePolicies: [],
    consentHistory: [],
  });
  try {
    await ctlEval(ctx, `chrome.declarativeNetRequest.updateEnabledRulesets(${JSON.stringify({
      disableRulesetIds: ['easylist', 'adguard-base'],
    })})`);
  } catch { /* ignore */ }
  try {
    const sessionRules = await ctlEval(ctx, 'chrome.declarativeNetRequest.getSessionRules()');
    const stale = (sessionRules || [])
      .filter((r) => r.id >= 1900200 && r.id < 1910200)
      .map((r) => r.id);
    if (stale.length) {
      await ctlEval(ctx, `chrome.declarativeNetRequest.updateSessionRules(${JSON.stringify({ removeRuleIds: stale })})`);
    }
  } catch { /* ignore */ }
  const coreGone = await waitCoreRule(ctx, false, 10000);
  record('C1.0', '记录模式下 CORE 拦截规则已移除（隔离测试基线）', !!coreGone);

  let page = null;
  let active = null;
  let history = null;
  try {
    // ---------- 设置页站点策略 ----------
    await setConsentPolicy(ctx, 'observe');
    const uiRows = await waitUntil(async () => {
      try {
        return await ctlEval(ctx,
          `document.querySelectorAll('#consent-policy-body button[data-host]').length`);
      } catch { return 0; }
    }, 5000);
    record('C1.1', '设置页渲染站点策略行', Number(uiRows) >= 1, { uiRows });

    // ---------- observe：自动点拒绝 + 只观察 ----------
    page = await openScenarioPage(ctx.browser, ctx.port, 'consent');
    const t = await waitPageDone(page, 40000);
    const r = (t && t.results) || {};
    record('C1.2', 'observe：自动点击 Reject all，且不点 Accept/普通业务/固定头部按钮',
      !!(r.autoClicked && r.acceptClicked !== true &&
        r.contentRejectClicked !== true && r.headerRejectClicked !== true),
      {
        autoClickedAt: r.autoClickedAt,
        acceptClicked: r.acceptClicked === true,
        contentRejectClicked: r.contentRejectClicked === true,
        headerRejectClicked: r.headerRejectClicked === true,
      });
    record('C1.3', 'observe：拒绝后第三方请求仍成功（不拦截）',
      !!(r.after_reject && r.after_reject.ok === true),
      { after_reject: r.after_reject });

    const list = await waitUntil(async () => {
      try {
        const x = await ctlMessage(ctx, { type: 'consent-session-list' });
        return x && Array.isArray(x.sessions) && x.sessions.find((s) => s && s.rejectState === 'confirmed') ? x : false;
      } catch { return false; }
    }, 10000);
    active = (list && list.sessions && list.sessions.find((s) => s.rejectState === 'confirmed')) || null;
    const activeTtl = active ? Number(active.expiresAt) - Number(active.startedAt) : null;
    record('C1.4', 'observe：后台建立 1 个 observe 会话，TTL 跟随站点策略且拒绝已确认',
      !!(active && active.mode === 'observe' && active.pageHost === 'page.test' &&
        activeTtl === 120000 && active.rejectState === 'confirmed' && active.rejectEvidence === 'banner_hidden'),
      { active: active && { id: active.id, mode: active.mode, pageHost: active.pageHost, ttl: activeTtl, findings: (active.findings || []).length, rejectState: active.rejectState, rejectEvidence: active.rejectEvidence } });
    const reportUi = await waitUntil(async () => {
      try {
        const txt = await ctlEval(ctx, `document.getElementById('consent-session-body').textContent`);
        return txt && txt.includes('page.test') && txt.includes('进行中') && txt.includes('已确认') ? txt : false;
      } catch { return false; }
    }, 6000);
    record('C1.4b', '设置页观察报告实时显示进行中的会话', !!reportUi,
      { text: reportUi ? reportUi.replace(/\s+/g, ' ').slice(0, 300) : null });
    const findings = (active && active.findings) || [];
    record('C1.5', '观察记录命中请求主机且识别 Authorization（不保存值）',
      findings.some((f) => f.requestHost === 'cdn-cg.test') &&
      findings.some((f) => f.authHeaderPresent === true),
      { sample: findings.slice(0, 5) });

    if (active) await ctlMessage(ctx, { type: 'consent-session-end', id: active.id });
    const hist = await waitUntil(async () => {
      try {
        const x = await ctlMessage(ctx, { type: 'consent-history-list' });
        return x && Array.isArray(x.sessions) && x.sessions.length ? x : false;
      } catch { return false; }
    }, 6000);
    history = (hist && hist.sessions && hist.sessions[0]) || null;
    record('C1.6', '结束后写入历史报告（保留观察明细）',
      !!(history && active && history.id === active.id &&
        Array.isArray(history.findings) && history.findings.length > 0),
      { history: history && { id: history.id, endReason: history.endReason, findings: (history.findings || []).length } });
    await closePage(ctx.browser, page);
    page = null;
    await sleep(400);

    // ---------- 未确认：点击后横幅仍在，不能把 session 当成拒绝成功 ----------
    await setConsentPolicy(ctx, 'observe');
    page = await openScenarioPage(ctx.browser, ctx.port, 'consent-stuck');
    await waitPageDone(page, 30000);
    const stuck = await waitUntil(async () => {
      try {
        const x = await ctlMessage(ctx, { type: 'consent-session-list' });
        return (x && Array.isArray(x.sessions) ? x.sessions : [])
          .find((s) => s && s.rejectState === 'unconfirmed') || false;
      } catch { return false; }
    }, 10000);
    const stuckBanner = await page.cdp.eval(`(() => {
      const b = document.getElementById('cookie-banner');
      if (!b) return false;
      const r = b.getBoundingClientRect();
      return r.width > 0 && r.height > 0 && getComputedStyle(b).display !== 'none';
    })()`).catch(() => false);
    const stuckUi = await waitUntil(async () => {
      try {
        const txt = await ctlEval(ctx, `document.getElementById('consent-session-body').textContent`);
        return txt && txt.includes('page.test') && txt.includes('未确认') ? txt : false;
      } catch { return false; }
    }, 6000);
    record('C1.16', '未确认：点击后横幅仍在时标记 unconfirmed，不能把 session 当拒绝成功',
      !!(stuck && stuck.rejectEvidence === 'timeout' && stuckBanner && stuckUi),
      { stuck: stuck && { id: stuck.id, state: stuck.rejectState, evidence: stuck.rejectEvidence }, stuckBanner, stuckUi: stuckUi ? stuckUi.replace(/\s+/g, ' ').slice(0, 240) : null });
    if (stuck) await ctlMessage(ctx, { type: 'consent-session-end', id: stuck.id });
    await closePage(ctx.browser, page);
    page = null;
    await sleep(400);

    // ---------- observe 重试：首次未确认，第二次点击才确认 ----------
    await setConsentPolicy(ctx, 'observe');
    page = await openScenarioPage(ctx.browser, ctx.port, 'consent-retry');
    await waitPageDone(page, 30000);
    const retried = await waitUntil(async () => {
      try {
        const x = await ctlMessage(ctx, { type: 'consent-session-list' });
        return (x && Array.isArray(x.sessions) ? x.sessions : [])
          .find((s) => s && s.rejectState === 'confirmed' && Number(s.attemptCount) >= 2) || false;
      } catch { return false; }
    }, 20000);
    const retryClicks = await page.cdp.eval('window.__dfTest.results.rejectClicks || 0').catch(() => 0);
    const retrySessions = await ctlMessage(ctx, { type: 'consent-session-list' }).catch(() => null);
    record('C1.17', 'observe：首次未确认时允许重试，第二次确认后记录 attemptCount=2',
      !!(retried && retryClicks >= 2 && retried.rejectEvidence === 'banner_hidden'),
      {
        retried: retried && { id: retried.id, state: retried.rejectState, evidence: retried.rejectEvidence, attemptCount: retried.attemptCount },
        retryClicks,
        sessions: retrySessions && retrySessions.sessions && retrySessions.sessions.map((s) => ({
          id: s.id, state: s.rejectState, evidence: s.rejectEvidence, attempts: s.attemptCount, tabId: s.tabId,
        })),
      });
    if (retried) await ctlMessage(ctx, { type: 'consent-session-end', id: retried.id });
    await closePage(ctx.browser, page);
    page = null;
    await sleep(400);

    // ---------- quarantine：临时拦截当前标签页第三方请求 ----------
    await setConsentPolicy(ctx, 'quarantine');
    page = await openScenarioPage(ctx.browser, ctx.port, 'consent');
    const t2 = await waitPageDone(page, 40000);
    const r2 = (t2 && t2.results) || {};
    record('C1.7', 'quarantine：拒绝后第三方请求被实际拦截',
      !!(r2.autoClicked && r2.after_reject && r2.after_reject.ok === false),
      { autoClicked: r2.autoClicked, after_reject: r2.after_reject });

    const tabId = await consentPageTabId(ctx);
    const sessionRules = await ctlEval(ctx, 'chrome.declarativeNetRequest.getSessionRules()');
    const qRule = (sessionRules || []).find((x) => x && x.condition &&
      Array.isArray(x.condition.tabIds) && x.condition.tabIds.includes(tabId));
    record('C1.8', 'quarantine：session rule 绑定当前 tabId / priority 100 / block',
      !!(qRule && qRule.priority === 100 && qRule.action && qRule.action.type === 'block' &&
        qRule.condition.domainType === 'thirdParty'),
      { tabId, rule: qRule || null });

    const qlist = await waitUntil(async () => {
      try {
        const x = await ctlMessage(ctx, { type: 'consent-session-list' });
        return x && Array.isArray(x.sessions) && x.sessions.length ? x : false;
      } catch { return false; }
    }, 8000);
    const qSession = (qlist && qlist.sessions && qlist.sessions[0]) || null;
    record('C1.9', 'quarantine：会话模式与站点正确',
      !!(qSession && qSession.mode === 'quarantine' && qSession.pageHost === 'page.test'),
      { qSession: qSession && { id: qSession.id, mode: qSession.mode } });

    if (qSession) await ctlMessage(ctx, { type: 'consent-session-end', id: qSession.id });
    const gone = await waitUntil(async () => {
      try {
        const rs = await ctlEval(ctx, 'chrome.declarativeNetRequest.getSessionRules()');
        return !(rs || []).some((x) => x && x.condition &&
          Array.isArray(x.condition.tabIds) && x.condition.tabIds.includes(tabId));
      } catch { return false; }
    }, 8000);
    let recovery = { ok: false, error: 'not_run' };
    try {
      recovery = await page.cdp.eval(`(async () => {
        let last = null;
        for (let i = 0; i < 6; i++) {
          try {
            const r = await fetch('http://cdn-cg.test:${PORT}/cg.ts?case=recovered', { cache: 'no-store' });
            return { ok: r.ok, status: r.status, attempt: i };
          } catch (e) { last = String(e); await new Promise(r => setTimeout(r, 500)); }
        }
        return { ok: false, error: last };
      })()`);
    } catch (e) { recovery = { ok: false, error: String(e) }; }
    const afterRules = await ctlEval(ctx, 'chrome.declarativeNetRequest.getSessionRules()').catch(() => []);
    const afterDyn = await ctlEval(ctx, 'chrome.declarativeNetRequest.getDynamicRules()').catch(() => []);
    const afterActive = await ctlMessage(ctx, { type: 'consent-session-list' }).catch(() => null);
    const reqIdx = requestIndex(page.events);
    const netFailures = page.events.filter((e) => e.method === 'Network.loadingFailed').map((e) => {
      const req = reqIdx.get(e.params.requestId);
      return {
        url: req && req.request ? req.request.url : null,
        errorText: e.params.errorText, blockedReason: e.params.blockedReason,
        corsErrorStatus: e.params.corsErrorStatus || null,
      };
    }).filter((x) => x.url && x.url.includes('cdn-cg.test'));
    record('C1.10', 'quarantine：结束会话后规则收回、请求恢复',
      !!gone && recovery && recovery.ok === true,
      {
        gone, recovery,
        sessionRules: afterRules,
        dynamicRules: (afterDyn || []).filter((x) => JSON.stringify(x).includes('cdn-cg') || x.id < 10),
        activeSessions: afterActive && afterActive.sessions,
        netFailures,
      });

    // ---------- 关闭标签页：隔离规则收回 + 历史标记 ----------
    await closePage(ctx.browser, page);
    page = null;
    await sleep(400);
    await setConsentPolicy(ctx, 'quarantine');
    page = await openScenarioPage(ctx.browser, ctx.port, 'consent');
    const t3 = await waitPageDone(page, 30000);
    const tabId3 = await consentPageTabId(ctx);
    const rule3 = await waitUntil(async () => {
      try {
        const rs = await ctlEval(ctx, 'chrome.declarativeNetRequest.getSessionRules()');
        return (rs || []).find((x) => x && x.condition && Array.isArray(x.condition.tabIds) &&
          x.condition.tabIds.includes(tabId3)) || false;
      } catch { return false; }
    }, 8000);
    const closedAt = Date.now();
    await closePage(ctx.browser, page);
    page = null;
    const gone3 = await waitUntil(async () => {
      try {
        const rs = await ctlEval(ctx, 'chrome.declarativeNetRequest.getSessionRules()');
        return !(rs || []).some((x) => x && x.condition && Array.isArray(x.condition.tabIds) &&
          x.condition.tabIds.includes(tabId3));
      } catch { return false; }
    }, 8000);
    const hist3 = await waitUntil(async () => {
      try {
        const h = await ctlMessage(ctx, { type: 'consent-history-list' });
        return (h && Array.isArray(h.sessions) ? h.sessions : []).find((s) =>
          s && s.pageHost === 'page.test' && s.endReason === 'tab_closed' &&
          Number(s.endedAt) >= closedAt - 5000) || false;
      } catch { return false; }
    }, 10000);
    record('C1.11', 'quarantine：关闭标签页后规则收回并写入历史',
      !!(t3 && t3.results && t3.results.autoClicked && rule3 && gone3 && hist3),
      { autoClicked: t3 && t3.results && t3.results.autoClicked, rule3: !!rule3, gone3, hist3: hist3 && { id: hist3.id, endReason: hist3.endReason } });

    // ---------- 页面导航：隔离规则收回 + 历史标记 ----------
    page = await openScenarioPage(ctx.browser, ctx.port, 'consent');
    const tabId4 = await consentPageTabId(ctx);
    try { await ctlEval(ctx, `chrome.tabs.sendMessage(${tabId4}, { type: 'consent-reject' })`); } catch { /* ignore */ }
    const t4 = await waitPageDone(page, 20000);
    const rule4 = await waitUntil(async () => {
      try {
        const rs = await ctlEval(ctx, 'chrome.declarativeNetRequest.getSessionRules()');
        return (rs || []).find((x) => x && x.condition && Array.isArray(x.condition.tabIds) &&
          x.condition.tabIds.includes(tabId4)) || false;
      } catch { return false; }
    }, 8000);
    const navAt = Date.now();
    await page.cdp.send('Page.navigate', { url: `http://page.test:${PORT}/?scenario=baseline` });
    const gone4 = await waitUntil(async () => {
      try {
        const rs = await ctlEval(ctx, 'chrome.declarativeNetRequest.getSessionRules()');
        return !(rs || []).some((x) => x && x.condition && Array.isArray(x.condition.tabIds) &&
          x.condition.tabIds.includes(tabId4));
      } catch { return false; }
    }, 10000);
    const hist4 = await waitUntil(async () => {
      try {
        const h = await ctlMessage(ctx, { type: 'consent-history-list' });
        return (h && Array.isArray(h.sessions) ? h.sessions : []).find((s) =>
          s && s.pageHost === 'page.test' && s.endReason === 'navigated' &&
          Number(s.endedAt) >= navAt - 5000) || false;
      } catch { return false; }
    }, 10000);
    record('C1.12', 'quarantine：页面导航后规则收回并写入历史',
      !!(t4 && t4.results && t4.results.autoClicked && rule4 && gone4 && hist4),
      { autoClicked: t4 && t4.results && t4.results.autoClicked, rule4: !!rule4, gone4, hist4: hist4 && { id: hist4.id, endReason: hist4.endReason } });

    // ---------- 隔离与白名单 / 媒体优先级的边界 ----------
    await closePage(ctx.browser, page);
    page = null;
    await sleep(400);
    await setStorage(ctx, { whitelist: ['cdn-cg.test'] });
    await setConsentPolicy(ctx, 'quarantine');
    page = await openScenarioPage(ctx.browser, ctx.port, 'consent');
    const tabId6 = await consentPageTabId(ctx);
    try { await ctlEval(ctx, `chrome.tabs.sendMessage(${tabId6}, { type: 'consent-reject' })`); } catch { /* ignore */ }
    const t6 = await waitPageDone(page, 20000);
    const wl = await ctlEval(ctx, 'chrome.storage.local.get({ whitelist: [] })');
    const q6 = await ctlMessage(ctx, { type: 'consent-session-list' }).catch(() => null);
    const qs6 = q6 && Array.isArray(q6.sessions)
      ? q6.sessions.find((s) => s && s.tabId === tabId6) : null;
    record('C1.13', 'quarantine：priority 100 压过白名单/CORE，且不改白名单',
      !!(t6 && t6.results && t6.results.autoClicked &&
        t6.results.after_reject && t6.results.after_reject.ok === false &&
        wl && Array.isArray(wl.whitelist) && wl.whitelist.includes('cdn-cg.test') && qs6),
      {
        autoClicked: t6 && t6.results && t6.results.autoClicked,
        after_reject: t6 && t6.results && t6.results.after_reject,
        whitelist: wl && wl.whitelist,
        session: qs6 && { id: qs6.id, mode: qs6.mode },
      });
    if (qs6) await ctlMessage(ctx, { type: 'consent-session-end', id: qs6.id });
    await closePage(ctx.browser, page);
    page = null;
    await sleep(400);
    await setStorage(ctx, { whitelist: [] });

    // ---------- 隔离 vs 媒体/XHR allow 规则 ----------
    await setStorage(ctx, { whitelist: [] });
    const allowRuleId = 1961001;
    const allowUrl = `http://cdn-cg.test:${PORT}/cg.ts?case=allow-during-quarantine`;
    let mediaAllowAdded = false;
    try {
      await ctlEval(ctx, `chrome.declarativeNetRequest.updateSessionRules(${JSON.stringify({
        addRules: [{
          id: allowRuleId, priority: 2, action: { type: 'allow' },
          condition: { urlFilter: '|' + allowUrl, resourceTypes: ['xmlhttprequest'] },
        }],
      })})`);
      mediaAllowAdded = true;
    } catch { /* ignore */ }
    await setConsentPolicy(ctx, 'quarantine');
    page = await openScenarioPage(ctx.browser, ctx.port, 'consent');
    const tabId7 = await consentPageTabId(ctx);
    try { await ctlEval(ctx, `chrome.tabs.sendMessage(${tabId7}, { type: 'consent-reject' })`); } catch { /* ignore */ }
    await waitPageDone(page, 20000);
    const allowedDuring = await page.cdp.eval(
      `fetch(${JSON.stringify(allowUrl)}, { cache: 'no-store' }).then(r => r.ok).catch(() => false)`);
    const q7 = await ctlMessage(ctx, { type: 'consent-session-list' }).catch(() => null);
    const qs7 = q7 && Array.isArray(q7.sessions)
      ? q7.sessions.find((s) => s && s.tabId === tabId7) : null;
    if (qs7) await ctlMessage(ctx, { type: 'consent-session-end', id: qs7.id });
    const allowedAfter = await page.cdp.eval(
      `fetch(${JSON.stringify(allowUrl)}, { cache: 'no-store' }).then(r => r.ok).catch(() => false)`);
    record('C1.14', 'quarantine 压过媒体/XHR allow，结束后 allow 恢复',
      !!(mediaAllowAdded && qs7 && allowedDuring === false && allowedAfter === true),
      { mediaAllowAdded, allowedDuring, allowedAfter, session: qs7 && qs7.id });
    if (mediaAllowAdded) {
      try {
        await ctlEval(ctx, `chrome.declarativeNetRequest.updateSessionRules(${JSON.stringify({ removeRuleIds: [allowRuleId] })})`);
      } catch { /* ignore */ }
    }
    await closePage(ctx.browser, page);
    page = null;
    await sleep(400);

    // ---------- service worker 被回收后恢复会话与隔离规则 ----------
    await closePage(ctx.browser, page);
    page = null;
    await sleep(400);
    await setConsentPolicy(ctx, 'quarantine');
    page = await openScenarioPage(ctx.browser, ctx.port, 'consent');
    const tabId5 = await consentPageTabId(ctx);
    try { await ctlEval(ctx, `chrome.tabs.sendMessage(${tabId5}, { type: 'consent-reject' })`); } catch { /* ignore */ }
    const t5 = await waitPageDone(page, 20000);
    const rule5 = await waitUntil(async () => {
      try {
        const rs = await ctlEval(ctx, 'chrome.declarativeNetRequest.getSessionRules()');
        return (rs || []).some((x) => x && x.condition && Array.isArray(x.condition.tabIds) &&
          x.condition.tabIds.includes(tabId5)) || false;
      } catch { return false; }
    }, 8000);
    let killed = false;
    try {
      await ctx.browser.send('Target.closeTarget', { targetId: ctx.swTargetId });
      killed = true;
    } catch { killed = false; }
    await sleep(700);
    const restored = await waitUntil(async () => {
      try {
        const r = await ctlMessage(ctx, { type: 'consent-session-list' });
        return (r && Array.isArray(r.sessions) ? r.sessions : []).find((x) =>
          x && x.tabId === tabId5 && x.mode === 'quarantine') || false;
      } catch { return false; }
    }, 15000);
    const ruleAfterRestart = await ctlEval(ctx, 'chrome.declarativeNetRequest.getSessionRules()').catch(() => []);
    const ruleKept = (ruleAfterRestart || []).some((x) => x && x.condition &&
      Array.isArray(x.condition.tabIds) && x.condition.tabIds.includes(tabId5));
    record('C1.15', 'service worker 回收后从 storage.session 恢复隔离会话、确认状态与规则',
      !!(killed && t5 && t5.results && t5.results.autoClicked && rule5 && restored && ruleKept &&
        restored.rejectState === 'confirmed'),
      { killed, autoClicked: t5 && t5.results && t5.results.autoClicked, rule5: !!rule5,
        restored: restored && { id: restored.id, mode: restored.mode, rejectState: restored.rejectState }, ruleKept });
    if (restored) {
      await ctlMessage(ctx, { type: 'consent-session-end', id: restored.id });
      await waitUntil(async () => {
        try {
          const rs = await ctlEval(ctx, 'chrome.declarativeNetRequest.getSessionRules()');
          return !(rs || []).some((x) => x && x.condition && Array.isArray(x.condition.tabIds) &&
            x.condition.tabIds.includes(tabId5));
        } catch { return false; }
      }, 8000);
    }
  } finally {
    if (page) await closePage(ctx.browser, page);
    try {
      await ctlEval(ctx, `chrome.declarativeNetRequest.updateEnabledRulesets(${JSON.stringify({
        enableRulesetIds: ['easylist'],
      })})`);
    } catch { /* ignore */ }
    await setStorage(ctx, {
      consentGuardEnabled: false,
      consentGuardDefaultMode: 'ask',
      consentSitePolicies: [],
      consentHistory: [],
      mode: 'block',
      whitelist: [],
    });
    try { await ctlEval(ctx, 'chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [1961001] })'); }
    catch { /* ignore */ }
    await sleep(300);
  }
}

// ============================================================================
// 2.8.4：弹窗"本页策略" + 站点策略 JSON 导入/导出
// 真实驱动：真实 action popup（chrome.action.openPopup，站点由后台按 tabId 推导）
// 与真实设置页 options.html 的 DOM；不 mock 存储。
// ============================================================================

async function listActionPopupTargets(ctx) {
  try {
    const list = await fetchJson(`http://127.0.0.1:${ctx.port}/json/list`);
    return (Array.isArray(list) ? list : []).filter((t) =>
      t && t.type === 'page' && /\/popup\.html$/.test(t.url || ''));
  } catch {
    return [];
  }
}

async function closeAnyActionPopupTargets(ctx) {
  const targets = await listActionPopupTargets(ctx);
  let closed = 0;
  for (const target of targets) {
    try {
      await ctx.browser.send('Target.closeTarget', { targetId: target.id });
      closed += 1;
    } catch { /* 目标可能已被浏览器关闭 */ }
  }
  if (targets.length) {
    await waitUntil(async () => (await listActionPopupTargets(ctx)).length === 0, 3000, 100);
  }
  return closed;
}

async function readPopupPolicyState(popup) {
  if (!popup || popup.ok !== true || !popup.cdp) {
    return {
      selectFound: false,
      value: null,
      options: [],
      optionsCount: 0,
      hint: null,
      disabled: null,
      readyState: null,
      readError: popup && popup.error ? String(popup.error) : 'popup_not_open',
    };
  }
  try {
    return await popup.cdp.eval(`(() => {
      const sel = document.getElementById('consent-page-policy');
      const hint = document.getElementById('consent-policy');
      const options = sel ? Array.from(sel.options).map((o) => o.value) : [];
      return {
        selectFound: !!sel,
        value: sel ? sel.value : null,
        options,
        optionsCount: options.length,
        hint: hint ? hint.textContent : null,
        disabled: sel ? sel.disabled : null,
        readyState: document.readyState,
      };
    })()`);
  } catch (error) {
    return {
      selectFound: false,
      value: null,
      options: [],
      optionsCount: 0,
      hint: null,
      disabled: null,
      readyState: null,
      readError: String(error),
    };
  }
}

async function readPopupRuntimeLastError(popup, tabId) {
  if (!popup || popup.ok !== true || !popup.cdp) {
    return { seen: false, reason: 'popup_not_open', value: null, status: 'not_run' };
  }
  if (!Number.isInteger(tabId)) {
    return { seen: false, reason: 'no_tab_id', value: null, status: 'not_run' };
  }
  try {
    const result = await popup.cdp.eval(`new Promise((resolve) => {
      let settled = false;
      let last = null;
      const finish = (status) => {
        if (settled) return;
        settled = true;
        resolve({ lastError: last, status });
      };
      try {
        chrome.runtime.sendMessage({ type: 'consent-policy-current', tabId: ${tabId} }, () => {
          last = chrome.runtime.lastError
            ? String(chrome.runtime.lastError.message || chrome.runtime.lastError)
            : null;
          finish('callback');
        });
      } catch (error) {
        last = 'sync:' + String(error);
        finish('sync_error');
      }
      setTimeout(() => finish('timeout'), 1500);
    })`);
    return {
      seen: !!(result && result.lastError),
      reason: null,
      value: result && result.lastError !== undefined ? result.lastError : null,
      status: result && result.status ? result.status : 'unknown',
    };
  } catch (error) {
    return { seen: false, reason: 'eval_error', value: String(error), status: 'eval_error' };
  }
}

async function waitForPopupPolicyState(popup, predicate, options = {}) {
  const timeoutMs = Number.isFinite(options.timeoutMs) ? options.timeoutMs : 5000;
  const intervalMs = Number.isFinite(options.intervalMs) ? options.intervalMs : 100;
  const started = Date.now();
  let attempts = 0;
  let state = await readPopupPolicyState(popup);
  if (!popup || popup.ok !== true) {
    const lastError = await readPopupRuntimeLastError(popup, popup && popup.tabId);
    return {
      ok: false,
      timedOut: false,
      state,
      attempts,
      elapsedMs: 0,
      lastError,
      popupOpen: {
        ok: false,
        attempts: (popup && popup.openAttempts) || 0,
        errors: (popup && popup.openErrors) || [],
        preclosedTargets: (popup && popup.preclosedTargets) || 0,
      },
    };
  }
  while (Date.now() - started < timeoutMs) {
    attempts += 1;
    state = await readPopupPolicyState(popup);
    let matched = false;
    try { matched = predicate(state) === true; } catch { matched = false; }
    if (matched) {
      const lastError = await readPopupRuntimeLastError(popup, popup.tabId);
      return {
        ok: true,
        timedOut: false,
        state,
        attempts,
        elapsedMs: Date.now() - started,
        lastError,
        popupOpen: {
          ok: true,
          attempts: popup.openAttempts || 0,
          errors: popup.openErrors || [],
          preclosedTargets: popup.preclosedTargets || 0,
        },
      };
    }
    await sleep(intervalMs);
  }
  state = await readPopupPolicyState(popup);
  const lastError = await readPopupRuntimeLastError(popup, popup.tabId);
  return {
    ok: false,
    timedOut: true,
    state,
    attempts,
    elapsedMs: Date.now() - started,
    lastError,
    popupOpen: {
      ok: true,
      attempts: popup.openAttempts || 0,
      errors: popup.openErrors || [],
      preclosedTargets: popup.preclosedTargets || 0,
    },
  };
}

function popupWaitDetails(wait, extra = {}) {
  const state = (wait && wait.state) || {};
  const lastError = (wait && wait.lastError) || { seen: false, reason: 'missing_probe', value: null, status: 'not_run' };
  return {
    stable: !!(wait && wait.ok),
    timedOut: !!(wait && wait.timedOut),
    attempts: wait ? wait.attempts : 0,
    elapsedMs: wait ? wait.elapsedMs : null,
    selectValue: state.value === undefined ? null : state.value,
    optionsCount: state.optionsCount === undefined ? 0 : state.optionsCount,
    options: Array.isArray(state.options) ? state.options : [],
    policyHint: state.hint === undefined ? null : state.hint,
    selectDisabled: state.disabled === undefined ? null : state.disabled,
    readyState: state.readyState || null,
    readError: state.readError || null,
    runtimeLastErrorSeen: !!(lastError && lastError.seen),
    runtimeLastError: lastError && lastError.value !== undefined ? lastError.value : null,
    runtimeLastErrorProbe: {
      status: lastError && lastError.status ? lastError.status : 'unknown',
      reason: lastError && lastError.reason ? lastError.reason : null,
    },
    popupOpenAttempts: wait && wait.popupOpen ? wait.popupOpen.attempts : null,
    popupOpenErrors: wait && wait.popupOpen ? wait.popupOpen.errors : [],
    preclosedPopupTargets: wait && wait.popupOpen ? wait.popupOpen.preclosedTargets : null,
    ...extra,
  };
}

async function openActionPopup(ctx, options = {}) {
  const maxAttempts = Math.max(1, Math.min(3, Number(options.maxAttempts) || 3));
  const errors = [];
  let preclosedTargets = 0;
  let lastInfo = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    preclosedTargets += await closeAnyActionPopupTargets(ctx);
    // openPopup 依赖活动浏览器窗口；重试前把当前标签页与窗口重新聚焦。
    await ctlEval(ctx, `(async () => {
      try {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        const tab = tabs && tabs[0];
        if (tab && Number.isInteger(tab.windowId)) await chrome.windows.update(tab.windowId, { focused: true });
        if (tab && Number.isInteger(tab.id)) await chrome.tabs.update(tab.id, { active: true });
      } catch { /* 保持原窗口状态继续尝试 */ }
      await new Promise((resolve) => setTimeout(resolve, 120));
      return true;
    })()`).catch(() => {});
    const opened = await ctlEval(ctx,
      `chrome.action.openPopup().then(() => true).catch((e) => String((e && e.message) || e))`);
    if (opened !== true) {
      errors.push({ attempt, stage: 'openPopup', error: 'openPopup: ' + opened });
      await sleep(350);
      continue;
    }
    lastInfo = await waitForTarget(ctx.port,
      (t) => t.type === 'page' && /\/popup\.html$/.test(t.url || ''), 5000);
    if (!lastInfo) {
      errors.push({ attempt, stage: 'target', error: 'popup target not found' });
      await closeAnyActionPopupTargets(ctx);
      await sleep(350);
      continue;
    }
    let cdp = null;
    try {
      cdp = await CDP.connect(lastInfo.webSocketDebuggerUrl, 'popup-2.8.4');
      await cdp.send('Runtime.enable');
    } catch (error) {
      errors.push({ attempt, stage: 'cdp', error: String(error) });
      try { if (cdp) cdp.close(); } catch { /* ignore */ }
      await closeAnyActionPopupTargets(ctx);
      await sleep(350);
      continue;
    }
    const ready = await waitUntil(async () => {
      try {
        return (await cdp.eval(
          `document.readyState === 'complete' && !!document.getElementById('consent-page-policy')`)) === true;
      } catch { return false; }
    }, 5000, 150);
    if (ready === true) {
      return {
        ok: true,
        info: lastInfo,
        cdp,
        tabId: Number.isInteger(options.tabId) ? options.tabId : null,
        openAttempts: attempt,
        openErrors: errors,
        preclosedTargets,
        error: null,
      };
    }
    errors.push({ attempt, stage: 'ready', error: 'popup page not ready' });
    try { cdp.close(); } catch { /* ignore */ }
    await closeAnyActionPopupTargets(ctx);
    await sleep(350);
  }
  return {
    ok: false,
    info: lastInfo,
    cdp: null,
    tabId: Number.isInteger(options.tabId) ? options.tabId : null,
    openAttempts: maxAttempts,
    openErrors: errors,
    preclosedTargets,
    error: 'popup failed after ' + maxAttempts + ' attempts: ' + JSON.stringify(errors),
  };
}

async function closeActionPopup(ctx, popup) {
  try { if (popup && popup.cdp) popup.cdp.close(); } catch { /* ignore */ }
  try {
    if (popup && popup.info) {
      await ctx.browser.send('Target.closeTarget', { targetId: popup.info.id });
    }
  } catch { /* 目标可能已关闭 */ }
  await closeAnyActionPopupTargets(ctx);
  await sleep(150);
}

async function readConsentPolicies(ctx) {
  const v = await ctlEval(ctx, 'chrome.storage.local.get({ consentSitePolicies: [] })');
  return Array.isArray(v.consentSitePolicies) ? v.consentSitePolicies : [];
}

async function writeConsentPolicies(ctx, list) {
  await ctlEval(ctx, `chrome.storage.local.set(${JSON.stringify({ consentSitePolicies: list })})`);
  await sleep(350);
  return readConsentPolicies(ctx);
}

async function testConsentPolicyUi(ctx) {
  await resetAll(ctx);
  await setStorage(ctx, {
    mode: 'record',
    privacyIntelligenceEnabled: false,
    consentGuardEnabled: true,
    consentGuardDefaultMode: 'ask',
    consentSitePolicies: [],
    consentHistory: [],
  });
  let page = null;
  let popup = null;
  const extraTabs = [];
  try {
    // 让 page.test 成为当前窗口的活动标签页：真实 action popup 通过
    // chrome.tabs.query({active:true,currentWindow:true}) 才能拿到它。
    page = await openScenarioPage(ctx.browser, ctx.port, 'baseline');
    await waitPageDone(page, 25000);
    const tabId = await findTabIdByUrl(ctx, 'page.test');
    if (!Number.isInteger(tabId)) throw new Error('page.test tab not found');
    try {
      const ti = await ctlEval(ctx, `chrome.tabs.get(${tabId})`);
      if (ti && Number.isInteger(ti.windowId)) {
        await ctlEval(ctx, `chrome.windows.update(${ti.windowId}, { focused: true })`);
      }
    } catch { /* ignore */ }
    await ctlEval(ctx, `chrome.tabs.update(${tabId}, { active: true })`);
    await sleep(500);

    // ---------- P1：弹窗出现"本页策略"行，默认"继承默认" ----------
    popup = await openActionPopup(ctx, { tabId });
    const p1Wait = await waitForPopupPolicyState(popup, (state) =>
      state.selectFound === true &&
      state.disabled === false &&
      state.value === '' &&
      state.optionsCount >= 5 &&
      ['', 'ask', 'observe', 'quarantine', 'allow'].every((v) => state.options.includes(v)) &&
      /继承默认/.test(state.hint || ''),
      { timeoutMs: 5000, intervalMs: 100 });
    record('P1', 'V1：弹窗出现"本页策略"下拉，默认"继承默认"、可操作、含 4 个档位',
      p1Wait.ok,
      popupWaitDetails(p1Wait, {
        popupOpen: {
          ok: popup.ok === true,
          error: popup.error || null,
          attempts: popup.openAttempts || 0,
          errors: popup.openErrors || [],
        },
      }));
    // ---------- P2：弹窗改本站档位 -> 立即写入 storage.local ----------
    const p2 = popup.ok ? await popup.cdp.eval(`(() => {
      const sel = document.getElementById('consent-page-policy');
      if (!sel) return null;
      sel.value = 'observe';
      sel.dispatchEvent(new Event('change'));
      return sel.value;
    })()`) : null;
    const entryP2 = await waitUntil(async () => {
      const list = await readConsentPolicies(ctx);
      const hit = list.find((p) => p && p.host === 'page.test');
      return hit && hit.mode === 'observe' ? hit : false;
    }, 8000);
    record('P2', 'V1：弹窗改"纯观察"后 chrome.storage.local 立即出现 page.test 条目且 mode 正确',
      !!(entryP2 && entryP2.host === 'page.test' && entryP2.mode === 'observe'),
      { selectValue: p2, entry: entryP2 });

    // ---------- P3：关掉重开弹窗仍是该值 ----------
    // 弹窗的 refreshConsentPolicy() 是异步的：openPopup 成功只代表页面加载完，
    // 下拉值/提示文案还要等 consent-policy-current 返回。这里必须等稳定态再断言。
    await closeActionPopup(ctx, popup);
    popup = await openActionPopup(ctx, { tabId });
    const p3Wait = await waitForPopupPolicyState(popup, (state) =>
      state.selectFound === true &&
      state.disabled === false &&
      state.value === 'observe' &&
      /本站自定义/.test(state.hint || ''),
      { timeoutMs: 5000, intervalMs: 100 });
    record('P3', 'V1：关掉重开弹窗仍回显本站档位（本站自定义）',
      p3Wait.ok,
      popupWaitDetails(p3Wait, {
        popupOpen: {
          ok: popup.ok === true,
          error: popup.error || null,
          attempts: popup.openAttempts || 0,
          errors: popup.openErrors || [],
        },
      }));
    await closeActionPopup(ctx, popup);
    popup = null;
    // ---------- P4：V2 不采信消息里自称的 host ----------
    const spoof = await ctlMessage(ctx, {
      type: 'consent-policy-set', tabId, host: 'victim.test', mode: 'allow',
    });
    const spoofState = await waitUntil(async () => {
      const list = await readConsentPolicies(ctx);
      const hit = list.find((p) => p && p.host === 'page.test');
      return hit && hit.mode === 'allow' ? list : false;
    }, 8000);
    record('P4', 'V2：消息里塞 host=victim.test 无效，只改真实 host（page.test）',
      !!(spoof && spoof.ok === true && spoof.host === 'page.test' && spoofState &&
        !spoofState.some((p) => p.host === 'victim.test') &&
        spoofState.some((p) => p.host === 'page.test' && p.mode === 'allow')),
      { spoof, list: spoofState });

    // ---------- P5 / P6：非 http(s) 标签页 -> bad_page 且不写策略 ----------
    const chromeTab = await ctlEval(ctx, `chrome.tabs.create({ url: 'chrome://version/' })`);
    let chromeTabId = null;
    if (chromeTab && Number.isInteger(chromeTab.id)) {
      chromeTabId = chromeTab.id;
      extraTabs.push(chromeTab.id);
    }
    const chromeUrl = chromeTabId == null ? false : await waitUntil(async () => {
      try {
        const tb = await ctlEval(ctx, `chrome.tabs.get(${chromeTabId})`);
        return tb && typeof tb.url === 'string' && tb.url.startsWith('chrome://') ? tb.url : false;
      } catch { return false; }
    }, 8000);
    const bytesBefore = stableJson(await readConsentPolicies(ctx));
    const badSet = chromeTabId == null
      ? { ok: false, error: 'no_chrome_tab' }
      : await ctlMessage(ctx, { type: 'consent-policy-set', tabId: chromeTabId, mode: 'observe' });
    const badCur = chromeTabId == null
      ? { ok: false, error: 'no_chrome_tab' }
      : await ctlMessage(ctx, { type: 'consent-policy-current', tabId: chromeTabId });
    const bytesAfter = stableJson(await readConsentPolicies(ctx));
    record('P5', 'V2：chrome:// 标签页返回 {ok:false,error:"bad_page"} 且不写策略（存储逐字节不变）',
      !!(badSet && badSet.ok === false && badSet.error === 'bad_page' &&
        bytesBefore === bytesAfter && chromeUrl),
      { chromeUrl, badSet, unchanged: bytesBefore === bytesAfter });
    record('P6', 'V2：consent-policy-current 对 chrome:// 同样返回 bad_page',
      !!(badCur && badCur.ok === false && badCur.error === 'bad_page'),
      { chromeUrl, badCur });

    // ---------- P7：V3 导出对象结构 ----------
    // 设置页的 consentPoliciesState 靠 storage.onChanged 异步同步，先等它对齐。
    const synced = await waitUntil(async () => {
      const n = await ctlEval(ctx, 'window.__dfBuildConsentPolicyExport().policies.length');
      const list = await readConsentPolicies(ctx);
      return n === list.length ? list.length : false;
    }, 8000);
    const exportPayload = await ctlEval(ctx, 'window.__dfBuildConsentPolicyExport()');
    const exportedAtOk = !!(exportPayload && typeof exportPayload.exportedAt === 'string' &&
      !Number.isNaN(Date.parse(exportPayload.exportedAt)));
    record('P7', 'V3：导出含 schemaVersion / exportedAt / policies，条目数与当前策略数一致',
      !!(exportPayload && exportPayload.schemaVersion === 1 && exportedAtOk &&
        Array.isArray(exportPayload.policies) &&
        exportPayload.policies.length === synced &&
        exportPayload.policies.every((p) => typeof p.host === 'string' &&
          typeof p.mode === 'string' && typeof p.includeSubdomains === 'boolean')),
      { schemaVersion: exportPayload && exportPayload.schemaVersion, exportedAt: exportPayload && exportPayload.exportedAt, count: exportPayload && exportPayload.policies && exportPayload.policies.length, synced });

    // ---------- P8：V4 导入 3 条（2 合法 1 非法） ----------
    const base = await writeConsentPolicies(ctx, [{
      host: 'keep.test', mode: 'ask', includeSubdomains: false, ttlMs: 300000, updatedAt: Date.now(),
    }]);
    const importDoc = {
      schemaVersion: 1,
      exportedAt: new Date().toISOString(),
      policies: [
        { host: 'newone.test', mode: 'observe', includeSubdomains: false, ttlMs: 600000, updatedAt: Date.now() },
        { host: 'newtwo.test', mode: 'quarantine', includeSubdomains: true, ttlMs: 1800000, updatedAt: Date.now() },
        { host: 'not a host!/x', mode: 'allow', ttlMs: 300000 },
      ],
    };
    await ctlEval(ctx, `(() => {
      const panel = document.getElementById('consent-import-panel');
      if (panel) panel.hidden = false;
      document.getElementById('consent-import-text').value = ${JSON.stringify(JSON.stringify(importDoc, null, 2))};
      document.getElementById('consent-import-apply').click();
      return true;
    })()`);
    const afterImport = await waitUntil(async () => {
      const list = await readConsentPolicies(ctx);
      return (list.some((p) => p.host === 'newone.test') && list.some((p) => p.host === 'newtwo.test'))
        ? list : false;
    }, 10000);
    const ioMsg = await ctlEval(ctx, `document.getElementById('consent-io-msg').textContent`);
    record('P8', 'V4：导入 3 条（2 合法 1 非法）后策略数 +2，非法项未入表，提示条数',
      !!(afterImport && afterImport.length === base.length + 2 &&
        !afterImport.some((p) => String(p.host).toLowerCase().includes('not a host')) &&
        afterImport.some((p) => p.host === 'keep.test') &&
        /2 条已导入/.test(ioMsg || '') && /1 条被拒/.test(ioMsg || '')),
      { baseCount: base.length, afterCount: afterImport && afterImport.length, hosts: afterImport && afterImport.map((p) => p.host), ioMsg });

    // ---------- P9：V4 导入 >200 条被整体拒绝 ----------
    const tooMany = {
      schemaVersion: 1, exportedAt: new Date().toISOString(),
      policies: Array.from({ length: 201 }, (_, i) => ({ host: `bulk${i}.test`, mode: 'ask', ttlMs: 300000 })),
    };
    const beforeOver = stableJson(await readConsentPolicies(ctx));
    const overRes = await ctlEval(ctx, `window.__dfImportConsentPolicies(${JSON.stringify(JSON.stringify(tooMany))})`);
    const afterOver = stableJson(await readConsentPolicies(ctx));
    record('P9', 'V4：导入 201 条被整体拒绝，存储逐字节不变',
      !!(overRes && overRes.ok === false && overRes.error === 'too_many' && beforeOver === afterOver),
      { overRes, count: tooMany.policies.length, unchanged: beforeOver === afterOver });

    // ---------- P10：V5 导出 -> 清空 -> 导入 回环一致 ----------
    await writeConsentPolicies(ctx, [
      { host: 'rt2.test', mode: 'quarantine', includeSubdomains: true, ttlMs: 600000, updatedAt: 1700000000002 },
      { host: 'rt1.test', mode: 'observe', includeSubdomains: false, ttlMs: 300000, updatedAt: 1700000000001 },
      { host: 'rt3.test', mode: 'ask', includeSubdomains: false, ttlMs: 1800000, updatedAt: 1700000000003 },
    ]);
    const roundIn = await waitUntil(async () => {
      const n = await ctlEval(ctx, 'window.__dfBuildConsentPolicyExport().policies.length');
      return n === 3 ? await ctlEval(ctx, 'window.__dfBuildConsentPolicyExport()') : false;
    }, 8000);
    await writeConsentPolicies(ctx, []);
    const cleared = await readConsentPolicies(ctx);
    const backRes = await ctlEval(ctx, `window.__dfImportConsentPolicies(${JSON.stringify(JSON.stringify(roundIn))})`);
    const roundOut = await waitUntil(async () => {
      const n = await ctlEval(ctx, 'window.__dfBuildConsentPolicyExport().policies.length');
      return n === 3 ? await ctlEval(ctx, 'window.__dfBuildConsentPolicyExport()') : false;
    }, 8000);
    const inPolicies = roundIn && Array.isArray(roundIn.policies) ? roundIn.policies : [];
    const outPolicies = roundOut && Array.isArray(roundOut.policies) ? roundOut.policies : [];
    record('P10', 'V5：导出清空导入 回环，host 集合与 mode 完全一致、stableJson 相等',
      !!(cleared.length === 0 && backRes && backRes.ok === true &&
        inPolicies.length === 3 && outPolicies.length === 3 &&
        stableJson(inPolicies) === stableJson(outPolicies)),
      {
        cleared: cleared.length, backRes,
        inJson: stableJson(inPolicies).slice(0, 700),
        outJson: stableJson(outPolicies).slice(0, 700),
        same: stableJson(inPolicies) === stableJson(outPolicies),
      });

    // ---------- P11：未知 mode 被拒且不写存储 ----------
    const beforeBadMode = stableJson(await readConsentPolicies(ctx));
    const badMode = await ctlMessage(ctx, { type: 'consent-policy-set', tabId, mode: 'nuke' });
    const afterBadMode = stableJson(await readConsentPolicies(ctx));
    record('P11', 'V2：mode 不在 ask/observe/quarantine/allow 时拒绝且不写存储',
      !!(badMode && badMode.ok === false && beforeBadMode === afterBadMode),
      { badMode, unchanged: beforeBadMode === afterBadMode });

    // ---------- P12：缺少 tabId 的请求被拒（无法凭空设策略） ----------
    const beforeNoTab = stableJson(await readConsentPolicies(ctx));
    const noTab = await ctlMessage(ctx, { type: 'consent-policy-set', mode: 'allow' });
    const afterNoTab = stableJson(await readConsentPolicies(ctx));
    record('P12', 'V2：不带 tabId 的 consent-policy-set 被拒且不写存储',
      !!(noTab && noTab.ok === false && beforeNoTab === afterNoTab),
      { noTab, unchanged: beforeNoTab === afterNoTab });

    // ---------- P13：弹窗选"继承默认"删除本站条目 ----------
    // P5 建的 chrome:// 标签页可能已抢到活动位，先把 page.test 切回活动标签页，
    // 否则真实 action popup 会把"当前页"解析成 chrome://（那正是 P5 断言 bad_page 的行为）。
    try {
      const ti2 = await ctlEval(ctx, `chrome.tabs.get(${tabId})`);
      if (ti2 && Number.isInteger(ti2.windowId)) {
        await ctlEval(ctx, `chrome.windows.update(${ti2.windowId}, { focused: true })`);
      }
    } catch { /* ignore */ }
    await ctlEval(ctx, `chrome.tabs.update(${tabId}, { active: true })`);
    await sleep(500);
    await writeConsentPolicies(ctx, [{
      host: 'page.test', mode: 'quarantine', includeSubdomains: false, ttlMs: 300000, updatedAt: Date.now(),
    }]);
    popup = await openActionPopup(ctx, { tabId });
    // 打开弹窗后先等异步回填完成，再读取/操作下拉；否则读到初始 '' 会让 P13 误判。
    const p13preWait = await waitForPopupPolicyState(popup, (state) =>
      state.selectFound === true &&
      state.disabled === false &&
      state.value === 'quarantine' &&
      /本站自定义/.test(state.hint || ''),
      { timeoutMs: 5000, intervalMs: 100 });
    if (p13preWait.ok) {
      await popup.cdp.eval(`(() => {
        const sel = document.getElementById('consent-page-policy');
        if (!sel) return false;
        sel.value = '';
        sel.dispatchEvent(new Event('change'));
        return true;
      })()`);
    }
    const p13gone = await waitUntil(async () => {
      const list = await readConsentPolicies(ctx);
      return list.some((p) => p.host === 'page.test') ? false : list;
    }, 8000);
    // onchange 的 finally 会异步 refreshConsentPolicy，继续等下拉回到稳定态。
    const p13afterWait = await waitForPopupPolicyState(popup, (state) =>
      state.selectFound === true &&
      state.disabled === false &&
      state.value === '' &&
      /继承默认/.test(state.hint || ''),
      { timeoutMs: 5000, intervalMs: 100 });
    record('P13', 'V1：弹窗选"继承默认"后删除本站条目，下拉回到继承默认、提示回落默认策略',
      p13preWait.ok && p13gone && p13afterWait.ok,
      {
        pre: popupWaitDetails(p13preWait),
        after: popupWaitDetails(p13afterWait),
        list: p13gone,
        popupOpen: {
          ok: popup.ok === true,
          error: popup.error || null,
          attempts: popup.openAttempts || 0,
          errors: popup.openErrors || [],
        },
      });
    await closeActionPopup(ctx, popup);
    popup = null;
    // ---------- P14：真实的 <input type=file> 导入路径 ----------
    await writeConsentPolicies(ctx, []);
    const fixture = path.join(ROOT, '.dsh-dev', 'consent-import-fixture-2.8.4.json');
    fs.writeFileSync(fixture, JSON.stringify({
      schemaVersion: 1,
      exportedAt: new Date().toISOString(),
      policies: [{ host: 'file.test', mode: 'observe', includeSubdomains: false, ttlMs: 600000 }],
    }, null, 2), 'utf8');
    let fileDriveOk = false;
    let fileDriveError = null;
    try {
      // 正常使用时 input 是 hidden 的；headless 里先去掉 hidden 再交给 CDP 设文件，
      // 走的仍然是真实的 onchange -> importConsentPoliciesFile 路径。
      await ctlEval(ctx, `(() => {
        const el = document.getElementById('consent-import-file');
        el.hidden = false;
        const panel = document.getElementById('consent-import-panel');
        if (panel) panel.hidden = false;
        return true;
      })()`);
      await ctx.control.cdp.send('DOM.enable');
      const doc = await ctx.control.cdp.send('DOM.getDocument', { depth: -1 });
      const node = await ctx.control.cdp.send('DOM.querySelector', {
        nodeId: doc.root.nodeId, selector: '#consent-import-file',
      });
      await ctx.control.cdp.send('DOM.setFileInputFiles', { files: [fixture], nodeId: node.nodeId });
      fileDriveOk = true;
    } catch (e) { fileDriveError = String(e); }
    const fromFile = await waitUntil(async () => {
      const list = await readConsentPolicies(ctx);
      return list.find((p) => p.host === 'file.test') || false;
    }, 10000);
    record('P14', 'V4：真实 <input type=file> 选文件导入生效（走 onchange 真实路径）',
      !!(fileDriveOk && fromFile && fromFile.mode === 'observe'),
      { fileDriveOk, fileDriveError, fromFile });
    try { fs.rmSync(fixture, { force: true }); } catch { /* ignore */ }

    // ---------- P15：消息形状回归（2.8.4 回归修复） ----------
    // media-hints 的 hosts 缺省 / 空数组必须放行，交给 handler 走 count:0 / ignored:true；
    // 只有真的带了 hosts 才校验形状。同时确认老消息（security-policy 等）不会被要求带 tabId。
    const hintsNoHosts = await ctlMessage(ctx, { type: 'media-hints' });
    const hintsEmpty = await ctlMessage(ctx, { type: 'media-hints', hosts: [] });
    const hintsBad = await ctlMessage(ctx, { type: 'media-hints', hosts: 'not-an-array' });
    record('P15', 'media-hints：hosts 缺省/空数组放行（不再 bad_message），坏形状仍拒绝',
      !!(hintsNoHosts && hintsNoHosts.ok === true &&
        hintsEmpty && hintsEmpty.ok === true &&
        hintsBad && hintsBad.ok === false && hintsBad.error === 'bad_message' &&
        hintsBad.reason === 'hosts'),
      { hintsNoHosts, hintsEmpty, hintsBad });

    // ---------- P16：老消息不要求 tabId（回归修复） ----------
    const legacyNoTabId = await Promise.all([
      ctlMessage(ctx, { type: 'security-policy' }),
      ctlMessage(ctx, { type: 'picker-list' }),
      ctlMessage(ctx, { type: 'budget-snapshot' }),
      ctlMessage(ctx, { type: 'custom-list' }),
      ctlMessage(ctx, { type: 'validate-storage' }),
      ctlMessage(ctx, { type: 'media-grants-list' }),
    ]);
    const legacyOk = legacyNoTabId.every((r) => r && r.ok !== false);
    record('P16', '老消息（security-policy / picker-list / budget-snapshot / custom-list / validate-storage / media-grants-list）不带 tabId 仍正常',
      legacyOk,
      { responses: legacyNoTabId.map((r) => (r && r.ok === false ? { ok: r.ok, error: r.error, reason: r.reason } : { ok: r && r.ok })) });
  } finally {
    try { await closeActionPopup(ctx, popup); } catch { /* ignore */ }
    for (const id of extraTabs) {
      try { await ctlEval(ctx, `chrome.tabs.remove(${id})`); } catch { /* ignore */ }
    }
    if (page) { try { await closePage(ctx.browser, page); } catch { /* ignore */ } }
    try {
      await setStorage(ctx, { mode: 'block', whitelist: [], consentGuardEnabled: false, consentSitePolicies: [] });
    } catch { /* ignore */ }
    await sleep(300);
  }
}

async function testPriority(ctx) {
  await resetAll(ctx);
  try {
    await ctlEval(ctx, `chrome.declarativeNetRequest.updateEnabledRulesets(${JSON.stringify({
      disableRulesetIds: ['easylist', 'adguard-base'],
    })})`);
    const rules = [
      { id: 1950011, priority: 1, action: { type: 'block' }, condition: { urlFilter: '|http://cdn-p.test:' + PORT + '/e1/x.ts', resourceTypes: ['xmlhttprequest'] } },
      { id: 1950001, priority: 2, action: { type: 'allow' }, condition: { urlFilter: '|http://cdn-p.test:' + PORT + '/e1/x.ts', resourceTypes: ['xmlhttprequest'] } },
      { id: 1950012, priority: 2, action: { type: 'block' }, condition: { urlFilter: '|http://cdn-p.test:' + PORT + '/e2/x.ts', resourceTypes: ['xmlhttprequest'] } },
      { id: 1950002, priority: 2, action: { type: 'allow' }, condition: { urlFilter: '|http://cdn-p.test:' + PORT + '/e2/x.ts', resourceTypes: ['xmlhttprequest'] } },
      { id: 1950013, priority: 101, action: { type: 'block' }, condition: { urlFilter: '|http://cdn-p.test:' + PORT + '/e3/x.ts', resourceTypes: ['xmlhttprequest'] } },
      { id: 1950003, priority: 2, action: { type: 'allow' }, condition: { urlFilter: '|http://cdn-p.test:' + PORT + '/e3/x.ts', resourceTypes: ['xmlhttprequest'] } },
    ];
    await ctlEval(ctx, `chrome.declarativeNetRequest.updateDynamicRules(${JSON.stringify({ addRules: rules })})`);
    const page = await openScenarioPage(ctx.browser, ctx.port, 'priority');
    try {
      const t = await waitPageDone(page);
      const r = t && t.results ? t.results : {};
      record('E1', 'allow p2 vs block p1：allow 生效', !!(r.e1 && r.e1.ok && r.e1.status === 200 && r.e1.bytes > 0), { e1: r.e1 });
      record('E2', 'allow p2 vs block p2：记录同优先级实际赢家', !!r.e2, { e2: r.e2, winner: r.e2 && r.e2.ok ? 'allow' : 'block' });
      record('E3', 'allow p2 vs block p101：block 生效', !!(r.e3 && r.e3.ok === false), { e3: r.e3 });
      const expDir = path.join(ROOT, '.dsh-dev', 'experiments');
      fs.mkdirSync(expDir, { recursive: true });
      const winner = r.e2 && r.e2.ok ? 'allow' : 'block';
      const md = [
        '# DNR 优先级实验（2026-12-04，Chrome 158.0.8127.107）',
        '',
        '同一套 `tests/browser` server + CDP；临时禁用 easylist / adguard，直接添加动态规则后从 page.test 发起 fetch。',
        '',
        '| 用例 | allow | block | 结果 |',
        '|---|---|---|---|',
        `| E1 | priority 2 | priority 1 | ${r.e1 && r.e1.ok ? 'allow 成功（HTTP 200）' : 'block 生效'} |`,
        `| E2 | priority 2 | priority 2 | ${winner === 'allow' ? 'allow 成功（同优先级 allow 赢）' : 'block 生效（同优先级 block 赢）'} |`,
        `| E3 | priority 2 | priority 101 | ${r.e3 && r.e3.ok ? 'allow 成功' : 'block 生效'} |`,
        '',
        '## 结论',
        '',
        winner === 'allow'
          ? '- 生产放行优先级可以保持 2：同优先级 allow 赢；与 CORE(1) 不同级、与 101 不同级，设计不依赖同优先级。'
          : '- 同优先级 block 赢。按计划把生产放行优先级从 2 调整为 3（仍 < 101，只多覆盖 easylist 的 priority=3 规则），并更新文档。',
        '',
      ].join('\n');
      fs.writeFileSync(path.join(expDir, 'dnr-priority.md'), md, 'utf8');
    } finally {
      await closePage(ctx.browser, page);
    }
  } finally {
    try {
      await ctlEval(ctx, 'chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: [1950001,1950002,1950003,1950011,1950012,1950013] })');
    } catch { /* ignore */ }
    try { await ctlEval(ctx, `chrome.declarativeNetRequest.updateEnabledRulesets(${JSON.stringify({ enableRulesetIds: ['easylist'] })})`); } catch { /* ignore */ }
  }
}

async function runBuilds() {
  // 本机验收环境对 stdio 管道有限制（spawnSync + pipe 会 EPERM）；按计划统一用 stdio:'ignore'，
  // 只看退出码。构建脚本自己的输出已在本轮开发时单独人工核对过。
  const run = (target) => {
    const r = spawnSync(process.execPath, ['scripts/build-dist.mjs', '--target', target], {
      cwd: ROOT,
      stdio: 'ignore',
      timeout: 120000,
    });
    return { target, status: r.status, signal: r.signal || null, error: r.error ? String(r.error) : null };
  };
  const chrome = run('chrome');
  const firefox = run('firefox');
  record('A8.build', 'node scripts/build-dist.mjs --target chrome 与 --target firefox 均通过',
    chrome.status === 0 && firefox.status === 0, { chrome, firefox });
}

// ============ A9：页面不能靠伪造"播放"开关放行 ============
async function testA9(ctx) {
  await resetAll(ctx);
  const FAKE = 'cdn-fake.test';
  const page = await openScenarioPage(ctx.browser, ctx.port, 'baseline');
  const contexts = [];
  page.cdp.on((m) => { if (m.method === 'Runtime.executionContextCreated') contexts.push(m.params.context); });
  try {
    await page.cdp.send('Runtime.enable');
    await sleep(500);

    // ---- A9.1 合成事件（isTrusted=false）不得建立会话/放行
    const syn = await page.cdp.eval(`(() => {
      const v = document.createElement('video');
      v.muted = true; v.style.cssText = 'width:2px;height:2px';
      document.body.appendChild(v);
      const ev = new Event('play', { bubbles: true });
      const dispatched = v.dispatchEvent(ev);
      return { dispatched: !!dispatched, isTrusted: ev.isTrusted, paused: v.paused, readyState: v.readyState };
    })()`);
    await sleep(1500);
    const sessRaw1 = await ctlEval(ctx, 'chrome.storage.session.get({ mediaSessions: {} })');
    const sess1 = (sessRaw1 && sessRaw1.mediaSessions) || {};
    // 合成事件之后再去取一条该域的清单：仍应被拦（若会话被误建，这里就会放行）
    const attempt1 = await page.cdp.eval(
      `fetch('http://${FAKE}:${PORT}/media/fake.m3u8').then(r => ({ ok: r.ok, status: r.status })).catch(e => ({ ok: false, error: String(e) }))`
    );
    await sleep(1200);
    const rules1 = await getRules(ctx);
    const grants1 = await getGrants(ctx);
    const allowFake = rules1.filter((r) => r.action && r.action.type === 'allow' &&
      r.condition && Array.isArray(r.condition.requestDomains) && r.condition.requestDomains.includes(FAKE));
    const grantFake = grants1.filter((g) => g.host === FAKE);
    record('A9.1', '合成 play 事件（isTrusted=false）不建立会话、不放行', 
      !!syn && syn.isTrusted === false && Object.keys(sess1).length === 0 && allowFake.length === 0 && grantFake.length === 0,
      { syn, sessions: sess1, attempt: attempt1, allowFake, grantFake });

    // ---- A9.2 只发 media-hints（没有真实播放）不得建立会话
    //  ① 静态：后台 handleMediaHintsMessage 必须在“没有该标签页会话”时直接忽略（不许新建会话）
    //  ② 运行：从扩展页发 media-hints（没有 tab 上下文）→ 必须被拒（no_tab），且不产生会话/放行
    let hintsGuard = false;
    try {
      const bgSrc = fs.readFileSync(path.join(ROOT, 'background.js'), 'utf8');
      const at = bgSrc.indexOf('async function handleMediaHintsMessage');
      const body = at >= 0 ? bgSrc.slice(at, at + 2000) : '';
      hintsGuard = /if \(!mediaSessions\.has\(tabId\)\)\s*return\s*\{\s*ok:\s*true,\s*ignored:\s*true\s*\}/.test(body);
    } catch { hintsGuard = false; }
    let hintsResult = null;
    let hintsError = null;
    try {
      hintsResult = await ctlMessage(ctx, { type: 'media-hints', hosts: [FAKE] });
    } catch (e) { hintsError = String(e); }
    await sleep(1200);
    const sessRaw2 = await ctlEval(ctx, 'chrome.storage.session.get({ mediaSessions: {} })');
    const sess2 = (sessRaw2 && sessRaw2.mediaSessions) || {};
    const rules2 = await getRules(ctx);
    const grants2 = await getGrants(ctx);
    const allowFake2 = rules2.filter((r) => r.action && r.action.type === 'allow' &&
      r.condition && Array.isArray(r.condition.requestDomains) && r.condition.requestDomains.includes(FAKE));
    // 扩展页在标签页里运行，因此 sender.tab 存在；此时应命中“没有该标签页会话 → 直接忽略”分支。
    const rejected = !!hintsResult && (
      hintsResult.ignored === true || hintsResult.error === 'no_tab' || hintsResult.ok === false
    );
    record('A9.2', '只有 media-hints（无真实播放）不建立会话、不放行',
      hintsGuard && !hintsError && rejected && Object.keys(sess2).length === 0 &&
      allowFake2.length === 0 && !grants2.some((g) => g.host === FAKE),
      { staticGuardInBackground: hintsGuard, hintsResult, hintsError, sessions: sess2, allowFake: allowFake2,
        isolatedWorldsSeen: contexts.filter((c) => typeof c.origin === 'string' && c.origin.startsWith('chrome-extension://')).length });
  } finally {
    await closePage(ctx.browser, page);
    await sleep(800);
  }

  // ---- A9.3 真实播放仍然生效（防止把功能改死）
  await resetAll(ctx);
  const page2 = await openScenarioPage(ctx.browser, ctx.port, 'playlist');
  try {
    const t = await waitPageDone(page2);
    await waitUntil(async () => {
      const rules = await getRules(ctx);
      return rules.some((r) => r.action && r.action.type === 'allow' &&
        r.condition && Array.isArray(r.condition.requestDomains) && r.condition.requestDomains.includes('cdn-a.test'));
    }, 8000, 250);
    const rules3 = await getRules(ctx);
    const allow = rules3.find((r) => r.action && r.action.type === 'allow' &&
      r.condition && Array.isArray(r.condition.requestDomains) && r.condition.requestDomains.includes('cdn-a.test'));
    const seg = t && t.results ? t.results.segment : null;
    record('A9.3', '真实播放仍然生效：会话建立、allow 规则出现、分片 200',
      !!allow && !!(seg && seg.ok && seg.status === 200),
      { allow: allow || null, segment: seg });
  } finally {
    await closePage(ctx.browser, page2);
    await sleep(800);
  }

  // ---- A9.4 静音 <audio> 不得借用标签页级激活
  // 顶层已发生真实点击，但静音音频在跨域 iframe 内；iframe 自己没有互动。
  // 视频允许标签页级激活兜底，音频必须仍有声或本框互动，因此这里应全程拒绝。
  await resetAll(ctx);
  let page3 = null;
  try {
    await ctlEval(ctx, 'chrome.storage.session.set({ tabActivation: {} })');
    await setStorage(ctx, { whitelist: ['frame.test'] });
    await waitUntil(async () => {
      const rules = await getRules(ctx);
      const core = rules.find((r) => r.id === 1);
      return !!(core && core.condition && Array.isArray(core.condition.excludedRequestDomains) &&
        core.condition.excludedRequestDomains.includes('frame.test'));
    }, 6000, 200);
    page3 = await openScenarioPage(ctx.browser, ctx.port, 'iframeaudio');
    await sleep(100);
    await realClick(page3.cdp, 20, 700);
    const activation = await waitUntil(async () => {
      const v = await ctlEval(ctx, 'chrome.storage.session.get({ tabActivation: {} })');
      const m = v && v.tabActivation;
      return m && typeof m === 'object' && Object.keys(m).length > 0 ? m : false;
    }, 5000, 200);
    const frameMsg = await waitUntil(async () => {
      try {
        const msgs = await page3.cdp.eval('window.__dfTest && window.__dfTest.iframeMessages || []');
        return Array.isArray(msgs) ? msgs.find((m) => m && m.scenario === 'silentaudio') || false : false;
      } catch { return false; }
    }, 15000, 200);
    // 给 onErrorOccurred -> 媒体队列一次机会；如果静音音频被误当成可信，此时应能看到会话/规则。
    await sleep(1800);
    const sessRaw = await ctlEval(ctx, 'chrome.storage.session.get({ mediaSessions: {} })');
    const sessions = (sessRaw && sessRaw.mediaSessions) || {};
    const rules = await getRules(ctx);
    const allow = rules.filter((r) => r.action && r.action.type === 'allow' &&
      r.condition && Array.isArray(r.condition.requestDomains) &&
      r.condition.requestDomains.includes('cdn-audio.test'));
    const grants = await getGrants(ctx);
    const grant = grants.filter((g) => g.host === 'cdn-audio.test');
    const fails = failuresByUrl(page3.events, 'cdn-audio.test:' + PORT + '/media/playlist.m3u8');
    const inner = frameMsg && frameMsg.results ? frameMsg.results.silent_playlist : null;
    record('A9.4', '静音 <audio> 在仅标签页激活的跨域 frame 中不建会话、不放行',
      !!activation && !!frameMsg && frameMsg.userActivation &&
      frameMsg.userActivation.hasBeenActive === false && !!inner && inner.ok === false &&
      Object.keys(sessions).length === 0 && allow.length === 0 && grant.length === 0 &&
      (hasBlocked(fails) || !!inner.error), {
        activation, frameMessage: frameMsg, sessions, allow, grant,
        failures: fails.map((f) => f.errorText),
      });
  } finally {
    await closePage(ctx.browser, page3);
    await sleep(800);
  }
}

// ============ 2.8 S1–S6：安全策略 / 审计 / 信任边界 ============
async function clearTtlOverride(ctx) {
  await ctlEval(ctx, "chrome.storage.local.remove('mediaGrantTtlMs')");
  await sleep(250);
}

async function getAudit(ctx) {
  const v = await ctlEval(ctx, 'chrome.storage.local.get({ auditEvents: [] })');
  return Array.isArray(v.auditEvents) ? v.auditEvents : [];
}

async function getOffers(ctx) {
  try {
    const res = await ctlMessage(ctx, { type: 'media-grants-list' });
    const out = {};
    if (res && Array.isArray(res.offers)) {
      for (const o of res.offers) {
        if (o && Number.isInteger(o.tabId)) out[String(o.tabId)] = o;
      }
    }
    if (Object.keys(out).length) return out;
    // 后台尚未就绪时回退到 storage.session
    const v = await ctlEval(ctx, 'chrome.storage.session.get({ mediaOffers: {} })');
    const raw = v && v.mediaOffers;
    return raw && typeof raw === 'object' ? raw : {};
  } catch { return {}; }
}

async function findTabIdByUrl(ctx, urlPart) {
  const tabs = await ctlEval(ctx, 'chrome.tabs.query({})');
  const hit = (Array.isArray(tabs) ? tabs : []).find(t => typeof t.url === 'string' && t.url.includes(urlPart));
  return hit && Number.isInteger(hit.id) ? hit.id : null;
}

async function testS1Tiers(ctx) {
  const policy = await getPolicy(ctx);
  const table = policy && policy.ok && policy.table ? policy.table : null;
  const expected = {
    lenient: { maxHosts: 8, ttl: 600000, types: ['media', 'xmlhttprequest', 'other'], auto: true },
    standard: { maxHosts: 5, ttl: 300000, types: ['media', 'xmlhttprequest'], auto: true },
    strict: { maxHosts: 2, ttl: 120000, types: ['media'], auto: true },
    closed: { maxHosts: 1, ttl: 60000, types: ['media'], auto: false },
  };
  const tableOk = !!table && Object.keys(expected).every(k => {
    const p = table[k];
    const exp = expected[k];
    return !!p && p.maxHostsPerTab === exp.maxHosts && p.ttlMs === exp.ttl &&
      JSON.stringify([...p.resourceTypes].sort()) === JSON.stringify([...exp.types].sort()) &&
      p.autoGrant === exp.auto;
  });
  record('S1.table', '四档策略表数值与设计定稿一致（上限 / TTL / 类型 / 是否自动）', tableOk, { table, policy });
  if (!tableOk) return;

  for (const level of Object.keys(expected)) {
    await resetAll(ctx);
    await clearTtlOverride(ctx);
    await setSecurity(ctx, { securityLevel: level });
    const exp = expected[level];
    const page = await openScenarioPage(ctx.browser, ctx.port, 'hostlimitmedia');
    try {
      const done = await waitPageDone(page, 40000);
      const results = (done && done.results) || {};
      const grants = await getGrants(ctx);
      const active = grants.filter(g => g && g.state === 'active' &&
        (g.reasonCode === 'playlist_blocked' || g.reasonCode === 'direct_media'));
      const hosts = [...new Set(active.map(g => g.host))];
      const limitGrants = grants.filter(g => g && g.reasonCode === 'limit_reached');
      const rules = await getRules(ctx);
      const allow = rules.find(r => r.action && r.action.type === 'allow' && r.condition &&
        Array.isArray(r.condition.requestDomains) && r.condition.requestDomains.includes('cdn-limit1.test'));

      let firstOk = true;
      let nextBlocked = true;
      if (exp.auto) {
        for (let i = 1; i <= exp.maxHosts; i++) {
          if (!hosts.includes('cdn-limit' + i + '.test')) firstOk = false;
        }
        const nextIdx = exp.maxHosts + 1;
        const nextHost = 'cdn-limit' + nextIdx + '.test';
        nextBlocked = nextIdx > 9 || (!hosts.includes(nextHost) &&
          limitGrants.some(g => g && g.host === nextHost));
      } else {
        // 封闭档位：不允许出现任何 active 自动放行
        firstOk = active.length === 0;
        nextBlocked = !hosts.includes('cdn-limit1.test');
      }
      const countOk = exp.auto ? hosts.length === exp.maxHosts : active.length === 0;
      const typesOk = exp.auto
        ? !!(allow && JSON.stringify([...allow.condition.resourceTypes].sort()) === JSON.stringify([...exp.types].sort()))
        : !allow;
      const ttlOk = exp.auto
        ? active.some(g => Math.abs((Number(g.expiresAt) - Number(g.createdAt)) - exp.ttl) < 5000)
        : true;
      const limitRecorded = exp.auto && exp.maxHosts < 9 ? limitGrants.length >= 1 : true;

      let offerOk = true;
      let manualOk = true;
      let manualInfo = null;
      if (!exp.auto) {
        const offers = await getOffers(ctx);
        const offerList = Object.values(offers);
        offerOk = offerList.length >= 1 && offerList.some(o => o && o.host && o.reason === 'manual_required');
        const tabId = await findTabIdByUrl(ctx, 'scenario=hostlimitmedia');
        const offer = offerList.find(o => o && o.host);
        if (tabId && offer) {
          const res = await ctlMessage(ctx, { type: 'manual-grant', tabId, host: offer.host });
          const afterRules = await getRules(ctx);
          const manualAllow = afterRules.find(r => r.action && r.action.type === 'allow' && r.condition &&
            Array.isArray(r.condition.requestDomains) && r.condition.requestDomains.includes(offer.host));
          const afterGrants = await getGrants(ctx);
          const mg = afterGrants.find(g => g && g.kind === 'manual' && g.state === 'active');
          manualOk = !!(res && res.ok) && !!manualAllow && !!mg &&
            JSON.stringify([...manualAllow.condition.resourceTypes].sort()) === JSON.stringify([...exp.types].sort()) &&
            Math.abs((Number(mg.expiresAt) - Number(mg.createdAt)) - 60000) < 5000;
          manualInfo = { res, manualGrant: mg || null, manualAllow: manualAllow || null };
        } else {
          manualOk = false;
          manualInfo = { tabId, offer: offer || null };
        }
      }

      record('S1.' + level, `档位 ${level}：规则类型 / 域名上限 / TTL / 手动入口与策略表一致`,
        !!(done && firstOk && nextBlocked && countOk && typesOk && ttlOk && limitRecorded && offerOk && manualOk),
        {
          level, expected: exp, firstOk, nextBlocked, countOk, typesOk, ttlOk, limitRecorded,
          offerOk, manualOk, manualInfo, activeHosts: hosts, activeCount: active.length,
          limitGrants: limitGrants.length, allow: allow || null, results,
        });
    } finally {
      await closePage(ctx.browser, page);
      await sleep(500);
    }
  }
}

async function testS2SecurityOff(ctx) {
  await resetAll(ctx);
  await clearTtlOverride(ctx);
  await setSecurity(ctx, { securityLevel: 'lenient' });
  let page = null;
  try {
    page = await openScenarioPage(ctx.browser, ctx.port, 'switchoff');
    const done = await waitPageDone(page);
    const grant = (await getGrants(ctx)).find(g => g && g.host === 'cdn-a5.test' && g.state === 'active');
    await setStorage(ctx, { securityEnabled: false });
    const cleared = await waitUntil(async () => {
      const rules = await getRules(ctx);
      const allow = rules.filter(r => r.action && r.action.type === 'allow' && r.condition &&
        Array.isArray(r.condition.requestDomains) && r.condition.requestDomains.length);
      const gs = await getGrants(ctx);
      return allow.length === 0 && gs.every(g => g.state !== 'active');
    }, 2000, 100);

    const mark = page.events.length;
    await page.cdp.send('Page.navigate', { url: `http://page.test:${PORT}/?scenario=switchoff&run=2` });
    await waitUntil(async () => {
      try {
        return (await page.cdp.eval('location.search.includes("run=2")')) === true &&
          (await page.cdp.eval('window.__dfTest && window.__dfTest.done === true')) === true;
      } catch { return false; }
    }, 20000);
    const t2 = await page.cdp.eval('window.__dfTest || null').catch(() => null);
    const fails = failuresByUrl(page.events.slice(mark), 'cdn-a5.test:' + PORT + '/media/playlist.m3u8');
    const gs2 = await getGrants(ctx);
    const offers = await getOffers(ctx);
    const audit = await getAudit(ctx);
    const policyAudit = audit.some(e => e.category === 'policy' && e.action === 'security_config' &&
      e.detail && e.detail.to && e.detail.to.enabled === false);

    record('S2', '总开关关掉：2 秒内清空且不再新增自动放行；重载后媒体请求仍被拦',
      !!grant && !!done && cleared && hasBlocked(fails) &&
      !!(t2 && t2.results && t2.results.playlist && t2.results.playlist.ok === false &&
         t2.results.playlist_retry && t2.results.playlist_retry.ok === false) &&
      gs2.every(g => g.state !== 'active') && Object.keys(offers).length === 0 && policyAudit,
      { grant: grant || null, cleared, failures: fails.map(f => f.errorText), results: t2 && t2.results,
        activeAfter: gs2.filter(g => g.state === 'active'), offers, policyAudit });
  } finally {
    await setStorage(ctx, { securityEnabled: true });
    if (page) await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testS3StrictPause(ctx) {
  await resetAll(ctx);
  await clearTtlOverride(ctx);
  await setSecurity(ctx, { securityLevel: 'strict' });
  let page = null;
  try {
    page = await openScenarioPage(ctx.browser, ctx.port, 'tabclose');
    await waitPageDone(page);
    const grant = await waitUntil(async () => {
      const gs = await getGrants(ctx);
      return gs.find(g => g && g.host === 'cdn-a4.test' && g.state === 'active' && Number.isInteger(g.ruleId)) || false;
    }, 10000, 250);
    let paused = false;
    try {
      paused = await page.cdp.eval('(function(){ const a = document.getElementById("tone"); a.pause(); return a.paused; })()');
    } catch { paused = false; }
    const gone = grant
      ? await waitUntil(async () => {
        const rules = await getRules(ctx);
        return !rules.some(r => r.id === grant.ruleId);
      }, 10000, 200)
      : false;
    const after = grant ? (await getGrants(ctx)).find(g => g.id === grant.id) : null;
    const audit = await getAudit(ctx);
    const pauseAudit = audit.some(e => e.category === 'grant' && e.action === 'media_revoke' && e.reason === 'pause');

    record('S3', '严格档位：播放暂停后 10 秒内自动收回媒体规则（审计 reason=pause）',
      !!grant && paused === true && !!gone && !!after && after.state === 'revoked' && pauseAudit,
      { grant: grant || null, paused, gone, audit: after || null, pauseAudit });
  } finally {
    if (page) await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testS4AuditExport(ctx) {
  await resetAll(ctx);
  await clearTtlOverride(ctx);
  await setSecurity(ctx, { securityLevel: 'lenient' });
  let page = null;
  try {
    // policy（上面的 setSecurity）+ grant + boundary + maintenance
    page = await openScenarioPage(ctx.browser, ctx.port, 'playlist');
    await waitPageDone(page);
    const bad = await ctlMessage(ctx, { type: 'media-hints', hosts: 'not-an-array' });
    await ctlEval(ctx, `chrome.declarativeNetRequest.updateDynamicRules(${JSON.stringify({
      addRules: [{
        id: 3000123, priority: 2, action: { type: 'allow' },
        condition: { initiatorDomains: ['page.test'], requestDomains: ['orphan-audit.test'], resourceTypes: ['media'] },
      }],
    })})`);
    const rec = await ctlMessage(ctx, { type: 'reconcile-now' });
    await waitUntil(async () => !(await getRules(ctx)).some(r => r.id === 3000123), 8000, 200);
    await sleep(600);

    const audit = await getAudit(ctx);
    const cats = new Set(audit.map(e => e.category));
    const four = ['policy', 'grant', 'boundary', 'maintenance'].every(c => cats.has(c));
    const reconcileAudit = audit.some(e => e.category === 'maintenance' && e.action === 'reconcile' &&
      e.detail && Number(e.detail.orphanTransient) >= 1);
    const html = await ctlEval(ctx, 'window.__dfBuildAuditHtml ? window.__dfBuildAuditHtml() : ""');
    const htmlOk = typeof html === 'string' && html.length > 3000 &&
      html.startsWith('<!doctype html') && html.includes('<style>') && !html.includes('<script') &&
      html.includes('audit-detail') && html.includes('table-wrap') &&
      ['安全策略表', '事件表', '策略变更', '放行与收回', '信任边界', '自动对账'].every(s => html.includes(s));
    let file = null;
    if (htmlOk) {
      const outDir = path.join(ROOT, '.dsh-dev', 'qa');
      fs.mkdirSync(outDir, { recursive: true });
      const f = path.join(outDir, 'audit-report-2.8.html');
      fs.writeFileSync(f, html, 'utf8');
      file = { path: f, size: fs.statSync(f).size };
    }
    const noUrls = !JSON.stringify(audit).includes('http://') && !JSON.stringify(audit).includes('https://');
    const ui = await ctlEval(ctx, `({
      securityCards: document.querySelectorAll('#security-levels .policy-item').length,
      hasSecurityToggle: !!document.getElementById('security-enabled'),
      auditRows: (document.getElementById('audit-body') && document.getElementById('audit-body').innerText) || '',
      auditHeading: (document.body && document.body.innerText || '').includes('审计报告')
    })`);
    const detailStyle = await ctlEval(ctx, `(() => {
      const el = document.querySelector('#audit-body .audit-detail');
      if (!el) return null;
      const s = getComputedStyle(el);
      const t = el.closest('table');
      const w = el.closest('.table-wrap');
      const th = t && t.querySelector('thead th');
      const allTablesFixed = [...document.querySelectorAll('.table-wrap table')]
        .every((x) => getComputedStyle(x).tableLayout === 'fixed');
      return {
        maxHeight: s.maxHeight, overflowY: s.overflowY,
        tableLayout: t ? getComputedStyle(t).tableLayout : null,
        wrapMaxHeight: w ? getComputedStyle(w).maxHeight : null,
        wrapOverflowY: w ? getComputedStyle(w).overflowY : null,
        thPosition: th ? getComputedStyle(th).position : null,
        allTablesFixed,
      };
    })()`);
    const wrapMaxPx = detailStyle ? Number.parseFloat(detailStyle.wrapMaxHeight) : NaN;
    const styleOk = !!detailStyle && detailStyle.maxHeight !== 'none' &&
      detailStyle.overflowY === 'auto' && detailStyle.tableLayout === 'fixed' &&
      detailStyle.wrapMaxHeight !== 'none' && detailStyle.wrapOverflowY === 'auto' &&
      Number.isFinite(wrapMaxPx) && wrapMaxPx <= 420 &&
      detailStyle.thPosition === 'sticky' && detailStyle.allTablesFixed;
    const uiOk = ui && ui.securityCards === 4 && ui.hasSecurityToggle === true &&
      ui.auditHeading && /策略变更|放行与收回|信任边界|自动对账/.test(ui.auditRows) && styleOk;

    record('S4', '审计四类事件齐全，且设置页审计区 / 导出单文件 HTML 可读（策略表 / 事件表 / 四类标签）',
      four && reconcileAudit && !!bad && bad.ok === false && bad.error === 'bad_message' &&
      !!(rec && rec.ok) && htmlOk && !!file && file.size > 3000 && noUrls && uiOk,
      {
        categories: [...cats], auditCount: audit.length, reconcileAudit, badResponse: bad, reconcile: rec,
        htmlLength: typeof html === 'string' ? html.length : 0, htmlOk, file, noUrls, ui, uiOk, detailStyle,
        sample: audit.slice(-4).map(e => ({ category: e.category, action: e.action, reason: e.reason })),
      });
  } finally {
    if (page) await closePage(ctx.browser, page);
    await sleep(500);
  }
}

async function testS5TrustBoundary(ctx) {
  await resetAll(ctx);
  const snapshotKeys = ['mode', 'whitelist', 'pickerRules', 'customRules', 'customBatches',
    'mediaGrants', 'enabledRulesets', 'securityEnabled', 'securityLevel', 'streamingGateEnabled', 'logs'];
  const snap = async () => {
    const storage = await ctlEval(ctx, `chrome.storage.local.get(${JSON.stringify(snapshotKeys)})`);
    const rules = (await getRules(ctx)).map(r => stableJson(r)).sort();
    return { storage: stableJson(storage), rules };
  };
  const before = await snap();

  const malformed = [
    { type: 'media-hints', hosts: 'not-an-array' },
    { type: 'picker-remove', id: 123 },
    { type: 'media-grants-revoke' },
    { type: 'custom-add', text: 123 },
    { type: 'manual-grant', host: 'ok.test', tabId: -1 },
    { type: 'picker-toggle', id: 'x', active: 'yes' },
  ];
  const responses = [];
  for (const m of malformed) {
    try { responses.push(await ctlMessage(ctx, m)); }
    catch (e) { responses.push({ error: 'throw:' + String(e) }); }
  }
  await sleep(700);
  const after = await snap();
  const allRejected = responses.every(r => r && r.ok === false && r.error === 'bad_message' && typeof r.reason === 'string');
  const noSideEffects = stableJson(before) === stableJson(after);

  // 孤儿规则：一条 allow（请求域名形态）+ 一条 block（urlFilter 形态）
  await ctlEval(ctx, `chrome.declarativeNetRequest.updateDynamicRules(${JSON.stringify({
    addRules: [
      { id: 3000131, priority: 2, action: { type: 'allow' },
        condition: { initiatorDomains: ['page.test'], requestDomains: ['orphan-s5.test'], resourceTypes: ['media'] } },
      { id: 3000132, priority: 5000, action: { type: 'block' },
        condition: { urlFilter: '|http://orphan-s5.test/', resourceTypes: ['script'] } },
    ],
  })})`);
  const reconcile = await ctlMessage(ctx, { type: 'reconcile-now' });
  const gone1 = await confirmRuleGone(ctx, 3000131, 8000);
  const gone2 = await confirmRuleGone(ctx, 3000132, 8000);
  await sleep(400);
  const auditAfterReconcile = await getAudit(ctx);
  const reconcileAudit = auditAfterReconcile.some(e => e.category === 'maintenance' && e.action === 'reconcile' &&
    e.detail && Number(e.detail.releasedTransient) >= 2);

  // 存储形状修复
  await setStorage(ctx, {
    whitelist: ['ok.test', 'ok.test', 'bad host', 42],
    pickerRules: [
      { id: 'bad1', hostname: 'bad..host', selector: '', active: true },
      { id: 'good1', hostname: 'valid.test', selector: '.ad', url: 'not-a-url', dnrRuleIds: [1, 'x'], createdAt: 1, active: true },
    ],
    securityLevel: 'bogus',
    mediaGrantTtlMs: 'not-a-number',
    customRules: 'oops',
  });
  const validateRes = await ctlMessage(ctx, { type: 'validate-storage' });
  await sleep(800);
  const cleaned = await ctlEval(ctx, `chrome.storage.local.get({ whitelist: [], pickerRules: [], customRules: [], securityLevel: '', mediaGrantTtlMs: null })`);
  const whitelistOk = JSON.stringify(cleaned.whitelist) === JSON.stringify(['ok.test']);
  const pickerOk = Array.isArray(cleaned.pickerRules) && cleaned.pickerRules.length === 1 &&
    cleaned.pickerRules[0].hostname === 'valid.test' && cleaned.pickerRules[0].url === null;
  const levelOk = cleaned.securityLevel === 'standard';
  const ttlRemoved = cleaned.mediaGrantTtlMs === null;
  const customOk = Array.isArray(cleaned.customRules) && cleaned.customRules.length === 0;
  const auditAfterValidate = await getAudit(ctx);
  const repairedAudit = auditAfterValidate.some(e => e.category === 'boundary' && e.action === 'storage_repaired');

  record('S5', '非法消息被拒且无副作用；孤儿规则清理记账；坏 storage 被修回安全形状',
    allRejected && noSideEffects && !!reconcile && reconcile.ok === true && gone1 && gone2 &&
    reconcileAudit && whitelistOk && pickerOk && levelOk && ttlRemoved && customOk && repairedAudit,
    {
      responses, noSideEffects, reconcile, gone1, gone2, reconcileAudit,
      validateRes, cleaned, whitelistOk, pickerOk, levelOk, ttlRemoved, customOk, repairedAudit,
    });

  await resetAll(ctx);
}

async function testS6TierSmoke(ctx) {
  const expected = {
    lenient: { playRetry: true, segment: true, xhr: true, direct: true },
    standard: { playRetry: true, segment: true, xhr: true, direct: true },
    strict: { playRetry: false, segment: false, xhr: false, direct: true },
    closed: { playRetry: false, segment: false, xhr: false, direct: false },
  };
  for (const level of Object.keys(expected)) {
    await resetAll(ctx);
    await clearTtlOverride(ctx);
    await setSecurity(ctx, { securityLevel: level });
    const exp = expected[level];
    let page = null;
    try {
      page = await openScenarioPage(ctx.browser, ctx.port, 'tiercheck');
      const done = await waitPageDone(page, 30000);
      const results = (done && done.results) || {};
      const firstBlocked = !!(results.playlist && results.playlist.ok === false);
      const playRetry = !!(results.playlist_retry && results.playlist_retry.ok);
      const segment = !!(results.segment && results.segment.ok && results.segment.status === 200);
      const xhr = !!(results.xhr_js && results.xhr_js.ok && results.xhr_js.status === 200);
      const scriptBlocked = !!(results.script_during_grant && results.script_during_grant.blocked === true);
      // 假 MP4 不一定能解码，所以“直接媒体放行”以 CDP 看到 HTTP 200 响应为准，而不是 loadeddata。
      const directResp = responsesByUrl(page.events, 'cdn-tier2.test:' + PORT + '/media/direct.mp4')
        .filter(r => r.response && r.response.status === 200);
      const direct = directResp.length > 0;
      const rules = await getRules(ctx);
      const allowHosts = rules
        .filter(r => r.action && r.action.type === 'allow' && r.condition)
        .flatMap(r => Array.isArray(r.condition.requestDomains) ? r.condition.requestDomains : [])
        .filter(h => typeof h === 'string' && h.includes('cdn-tier'));
      const allow = allowHosts.length ? allowHosts : null;
      await closePage(ctx.browser, page);
      page = null;
      const gone = exp.direct
        ? await waitUntil(async () => {
          const rs = await getRules(ctx);
          return !rs.some(r => r.action && r.action.type === 'allow' && r.condition &&
            Array.isArray(r.condition.requestDomains) &&
            r.condition.requestDomains.some(h => typeof h === 'string' && h.includes('cdn-tier')));
        }, 10000, 200)
        : true;

      record('S6.' + level, `档位冒烟 ${level}：清单 / 分片 / 脚本 / XHR / 直接媒体 / 关页收回`,
        firstBlocked && playRetry === exp.playRetry && segment === exp.segment &&
        xhr === exp.xhr && scriptBlocked && direct === exp.direct &&
        (exp.direct ? !!allow : !allow) && !!gone,
        { level, expected: exp, firstBlocked, playRetry, segment, xhr, scriptBlocked, direct, allow, gone, results });
    } finally {
      if (page) await closePage(ctx.browser, page);
      await sleep(400);
    }
  }
}


async function testCoreRuleStatus(ctx) {
  const RETRY_TITLE_RE = /^拦截规则写入失败，正在重试（第 (\d+)\/5 次）$/;
  const EXHAUSTED_TITLE = '拦截规则未能生效，请重建规则';
  const readStatus = async () => {
    const r = await ctlEval(ctx, 'chrome.storage.session.get({ coreRuleStatus: null })');
    return r && r.coreRuleStatus ? r.coreRuleStatus : null;
  };
  const readAction = async () => {
    const badge = await ctlEval(ctx, 'chrome.action.getBadgeText({})');
    const title = await ctlEval(ctx, 'chrome.action.getTitle({})');
    return { badge, title };
  };
  const readUi = async () => ctlEval(ctx,
    "(document.getElementById('core-rule-status')||{}).textContent || ''");
  let originalSaved = false;
  try {
    await resetAll(ctx);
    await ctx.swCdp.eval('globalThis.__dfOrigUpdateDynamicRules = chrome.declarativeNetRequest.updateDynamicRules; true');
    originalSaved = true;
    await ctx.swCdp.eval("Object.defineProperty(chrome.declarativeNetRequest, 'updateDynamicRules', { configurable: true, writable: true, value: async () => { throw new Error('__df_core_status_test__'); } }); true");

    await setStorage(ctx, { whitelist: ['df-status-1.test'] });
    const first = await waitUntil(async () => {
      const s = await readStatus();
      return s && s.attempts >= 1 ? s : false;
    }, 10000, 200);
    const action1 = await readAction();
    const ui1 = await waitUntil(async () => (await readUi()) || false, 5000, 200);
    record('CORE.1', '核心规则首次失败：角标 !，title 与设置页均为「正在重试（第 1/5 次）」',
      !!first && first.state === 'retrying' && first.attempts === 1 &&
      action1.badge === '!' && RETRY_TITLE_RE.test(action1.title) && ui1 === action1.title,
      { status: first, action: action1, uiText: ui1 });

    for (let i = 2; i <= 5; i++) {
      await setStorage(ctx, { whitelist: ['df-status-' + i + '.test'] });
      const ok = await waitUntil(async () => {
        const s = await readStatus();
        return s && s.attempts >= i ? s : false;
      }, 10000, 200);
      if (!ok) throw new Error('core status attempts did not reach ' + i);
    }
    const exhausted = await waitUntil(async () => {
      const s = await readStatus();
      return s && s.state === 'exhausted' ? s : false;
    }, 5000, 200);
    const action5 = await readAction();
    const ui5 = await readUi();
    const shot = await ctx.control.cdp.send('Page.captureScreenshot', { format: 'png' });
    const shotPath = path.join(ROOT, '.dsh-dev', 'qa', 'core-status-exhausted-2.8.3.png');
    fs.mkdirSync(path.dirname(shotPath), { recursive: true });
    fs.writeFileSync(shotPath, Buffer.from(shot.data, 'base64'));
    record('CORE.2', '核心规则重试用尽：角标 ×，title 与设置页均为「未能生效，请重建规则」，并留存截图',
      !!exhausted && exhausted.attempts === 5 && action5.badge === '\u00d7' &&
      action5.title === EXHAUSTED_TITLE && ui5 === EXHAUSTED_TITLE && fs.existsSync(shotPath),
      { status: exhausted, action: action5, uiText: ui5, screenshot: shotPath });

    await ctx.swCdp.eval('Object.defineProperty(chrome.declarativeNetRequest, \'updateDynamicRules\', { configurable: true, writable: true, value: globalThis.__dfOrigUpdateDynamicRules }); delete globalThis.__dfOrigUpdateDynamicRules; true');
    originalSaved = false;
    await setStorage(ctx, { whitelist: [] });
    const cleared = await waitUntil(async () => {
      const s = await readStatus();
      const a = await readAction();
      const ui = await readUi();
      return (!s && a.badge === '' && a.title === '' && ui === '') ? { status: s, action: a, uiText: ui } : false;
    }, 12000, 200);
    record('CORE.3', '恢复写入后角标 / title / 设置页状态全部清空', !!cleared, { cleared: cleared || null });
  } finally {
    if (originalSaved) {
      try { await ctx.swCdp.eval('if (globalThis.__dfOrigUpdateDynamicRules) { Object.defineProperty(chrome.declarativeNetRequest, \'updateDynamicRules\', { configurable: true, writable: true, value: globalThis.__dfOrigUpdateDynamicRules }); delete globalThis.__dfOrigUpdateDynamicRules; } true'); } catch { /* ignore */ }
    }
    await resetAll(ctx);
  }
}

async function testXss(ctx) {
  // 把真实攻击串写入五个设置页可见面：拾取选择器、自定义规则文本、日志 URL、
  // 白名单条目、Consent rejectEvidence；另加一条审计 detail。写 storage 而不是只走
  // 消息，是为了模拟持久化数据已损坏/被导入恶意值的最坏情况消息层仍会拒绝
  // 非法 selector/域名，renderer 不能因此假定 storage 永远干净。
  const P = Object.freeze({
    picker: '<img src=x onerror=__xssHit=1 data-x=1>',
    custom: '<script>__xssHit=2</script><i data-x=2></i>',
    log: '"><svg onload=__xssHit=3 data-x=3>',
    whitelist: '<img src=x onerror=__xssHit=4 data-x=4>',
    consent: '"><svg onload=__xssHit=5 data-x=5>',
    audit: '<script data-x=6>__xssHit=6</script>',
  });
  const attacks = Object.values(P);
  const now = Date.now();
  await resetAll(ctx);
  await setStorage(ctx, {
    pickerRules: [{
      id: 'xss-picker', hostname: 'xss.test', selector: P.picker, url: null,
      dnrRuleIds: [], expiresAt: null, dnrExpired: false, createdAt: now, active: true,
    }],
    customRules: [{
      id: 'xss-custom', batchId: '', text: P.custom, dnrRuleIds: [],
      createdAt: now, active: true, stale: false,
    }],
    customBatches: [],
    whitelist: [P.whitelist],
    logs: [{
      timestamp: now, method: 'GET', type: 'xmlhttprequest', statusCode: 200, url: P.log,
    }],
    auditEvents: [{
      id: 'aud_xss_probe', at: now, category: 'boundary', action: 'message_rejected', result: 'rejected',
      site: 'xss.test', reason: P.audit, detail: { probe: P.audit },
    }],
    consentHistory: [{
      id: 'xss-consent', pageHost: 'xss.test', mode: 'observe', status: 'ended',
      startedAt: now - 1000, endedAt: now, endReason: 'ended',
      rejectState: 'unconfirmed', rejectEvidence: P.consent, attemptCount: 1, findings: [],
    }],
  });
  await sleep(500);

  // hooks 必须在 options.js 之前运行；addScriptToEvaluateOnNewDocument + reload 才能覆盖
  // 首次渲染路径，而不是只测后续 storage 变化。
  await ctx.control.cdp.send('Page.enable');
  const hook = `(() => {
    window.__xssHit = false;
    window.__xssMeta = { errors: [], alerts: 0, eventAttrs: [] };
    window.alert = function (message) {
      window.__xssHit = true;
      window.__xssMeta.alerts += 1;
    };
    const priorOnError = window.onerror;
    window.onerror = function (message, source, line, column, error) {
      window.__xssHit = true;
      window.__xssMeta.errors.push(String(message || error || 'error'));
      return typeof priorOnError === 'function'
        ? priorOnError.call(this, message, source, line, column, error)
        : false;
    };
    const originalSetAttribute = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (name, value) {
      if (/^on/i.test(String(name)) || /__xssHit/.test(String(value))) {
        window.__xssHit = true;
        window.__xssMeta.eventAttrs.push([String(name), String(value).slice(0, 160)]);
      }
      return originalSetAttribute.apply(this, arguments);
    };
  })();`;
  await ctx.control.cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: hook });
  await ctx.control.cdp.send('Page.reload', { ignoreCache: true });
  await waitUntil(async () => {
    try { return (await ctlEval(ctx, 'document.readyState')) === 'complete'; } catch { return false; }
  }, 15000);

  const probeExpr = `(() => {
    const text = document.body ? (document.body.innerText || '') : '';
    const injected = Array.from(document.querySelectorAll('[data-x]')).map((el) => ({
      tag: el.tagName, marker: el.getAttribute('data-x'),
    }));
    const consentTitles = Array.from(document.querySelectorAll('#consent-session-body [title]'))
      .map((el) => el.getAttribute('title'));
    return {
      xssHit: window.__xssHit === true,
      meta: window.__xssMeta || null,
      injected,
      consentTitles,
      text,
    };
  })()`;
  const probe = await waitUntil(async () => {
    try {
      const v = await ctlEval(ctx, probeExpr);
      return attacks.every((p) => v.text.includes(p)) ? v : false;
    } catch { return false; }
  }, 15000, 200);
  const got = probe || await ctlEval(ctx, probeExpr).catch(() => ({
    xssHit: null, meta: null, injected: [], consentTitles: [], text: '',
  }));
  const text = typeof got.text === 'string' ? got.text : '';
  const injectedMarkers = Array.isArray(got.injected) ? got.injected.map((x) => String(x.marker)) : [];
  const visible = (p) => text.includes(p);
  const clean = (marker) => got.xssHit === false && !injectedMarkers.includes(marker);
  const evidence = (payload, marker) => ({
    payload, textVisible: visible(payload), executionHit: got.xssHit,
    injectedMarkers, hookMeta: got.meta,
  });

  record('XSS.1', '元素拾取选择器攻击串以文本呈现，且无脚本执行/DOM 注入',
    clean('1') && visible(P.picker), evidence(P.picker, '1'));
  record('XSS.2', '自定义规则文本攻击串以文本呈现，且无脚本执行/DOM 注入',
    clean('2') && visible(P.custom), evidence(P.custom, '2'));
  record('XSS.3', '日志 URL 攻击串以文本呈现，且无脚本执行/DOM 注入',
    clean('3') && visible(P.log), evidence(P.log, '3'));
  record('XSS.4', '白名单条目攻击串以文本呈现，且无脚本执行/DOM 注入',
    clean('4') && visible(P.whitelist), evidence(P.whitelist, '4'));
  record('XSS.5', 'Consent rejectEvidence 攻击串以文本呈现，title 属性完整且无执行',
    clean('5') && visible(P.consent) &&
      Array.isArray(got.consentTitles) && got.consentTitles.includes(P.consent),
    { ...evidence(P.consent, '5'), consentTitles: got.consentTitles });
  record('XSS.6', '审计 detail 攻击串以文本呈现，且无脚本执行/DOM 注入',
    clean('6') && visible(P.audit), evidence(P.audit, '6'));

  const classes = {
    img: { payloads: [P.picker, P.whitelist], allVisible: visible(P.picker) && visible(P.whitelist) },
    script: { payloads: [P.custom, P.audit], allVisible: visible(P.custom) && visible(P.audit) },
    svg: { payloads: [P.log, P.consent], allVisible: visible(P.log) && visible(P.consent) },
  };
  record('XSS.7', '三类攻击串（img / script / svg）均可见且全局 __xssHit=false',
    got.xssHit === false && injectedMarkers.length === 0 &&
      Object.values(classes).every((c) => c.allVisible),
    { classes, executionHit: got.xssHit, injectedMarkers, hookMeta: got.meta });
}

async function main() {
  const startedAt = new Date().toISOString();
  let server = null;
  let chromeCtx = null;
  let control = null;
  let fatalError = null;
  try {
    if (PHASE === 'all') await runBuilds();
    server = await startServer(PORT);
    log(`[run] server on 127.0.0.1:${PORT}`);
    chromeCtx = await launchChrome();
    log(`[run] chrome devtools port ${chromeCtx.port}${chromeCtx.external ? ' (external browser)' : ', profile ' + chromeCtx.profileDir}`);
    const browser = await connectBrowser(chromeCtx.port);
    // Chrome 158 的 --load-extension 命令行开关在当前环境不生效；使用 CDP 的
    // Extensions.loadUnpacked 加载同一个解压扩展，语义等价且可拿到扩展 ID。
    // Chrome 刚启动时静态规则集可能还在解析；Extensions.loadUnpacked 偶尔会返回
    // Internal error while parsing rules。重试几次，避免把启动竞态当成扩展坏了。
    let loaded = null;
    let loadError = null;
    for (let attempt = 1; attempt <= 5; attempt++) {
      try {
        loaded = await browser.send('Extensions.loadUnpacked', { path: EXT });
        if (loaded && loaded.id) break;
        loadError = new Error('Extensions.loadUnpacked returned no id');
      } catch (e) {
        loadError = e;
      }
      await sleep(1000);
    }
    if (!loaded || !loaded.id) {
      throw new Error('Extensions.loadUnpacked failed: ' + (loadError ? String(loadError) : 'unknown'));
    }
    const extensionId = loaded.id;
    const sw = await waitForTarget(chromeCtx.port, (t) =>
      t.type === 'service_worker' && (t.url || '').includes('chrome-extension://' + extensionId) &&
      /\/background\.js$/.test(t.url || ''), 15000);
    if (!sw) {
      record('SMOKE', '扩展 service worker 出现在 /json/list', false, {
        extensionId,
        targets: (await fetchJson(`http://127.0.0.1:${chromeCtx.port}/json/list`).catch(() => [])).map((t) => ({ type: t.type, url: t.url })),
      });
      throw new Error('extension service worker not found');
    }
    const swCdp = await CDP.connect(sw.webSocketDebuggerUrl, 'sw');
    await swCdp.send('Runtime.enable');
    // 目标刚出现时 execution context 可能尚未就绪（chrome 还是 undefined），重试到就绪。
    const manifestVersion = await waitUntil(async () => {
      try {
        const v = await swCdp.eval('typeof chrome !== "undefined" && chrome.runtime ? chrome.runtime.getManifest().version : ""');
        return v === EXPECTED_VERSION ? v : false;
      } catch { return false; }
    }, 10000, 200);
    record('SMOKE', '扩展 service worker 出现在 /json/list', !!manifestVersion, {
      url: sw.url, extensionId, manifestVersion: manifestVersion || null,
    });
    if (!manifestVersion) throw new Error('unexpected extension manifest version: ' + manifestVersion);

    control = await openControlPage(browser, chromeCtx.port, swCdp);
    const ctx = { browser, port: chromeCtx.port, control, extensionId, swCdp, swTargetId: sw.id };
    await waitCoreRule(ctx, true, 10000);

    if (PHASE === 'privacy') {
      await testPrivacy(ctx);
    } else if (PHASE === 'consent0') {
      await testConsent0(ctx);
    } else if (PHASE === 'consent1') {
      await testConsent1(ctx);
      // 2.8.4：弹窗本页策略 + 站点策略导入/导出（单独一组，异常不吞掉已有结果）
      try {
        await testConsentPolicyUi(ctx);
      } catch (e) {
        record('P.crash', '本页策略/导入导出场景异常', false, { error: String(e), stack: e && e.stack }, e);
      }
    } else if (PHASE === 'consent2') {
      await testConsentPolicyUi(ctx);
    } else if (PHASE === 'priority') {
      await testPriority(ctx);
    } else if (PHASE === 'f4') {
      await testF4MessageSource(ctx);
    } else if (PHASE === 'corestatus') {
      await testCoreRuleStatus(ctx);
    } else if (PHASE === 'sec') {
      for (const [group, fn] of [
        ['S1', testS1Tiers],
        ['S2', testS2SecurityOff],
        ['S3', testS3StrictPause],
        ['S4', testS4AuditExport],
        ['S5', testS5TrustBoundary],
        ['S6', testS6TierSmoke],
      ]) {
        try {
          await fn(ctx);
        } catch (e) {
          record(group + '.crash', group + ' 场景异常', false, { error: String(e), stack: e && e.stack }, e);
        }
      }
    } else if (PHASE === 'xss') {
      await testXss(ctx);
    } else if (PHASE === 'all') {
      const tests = [
        ['A1', testA1],
        ['A2/A3', testA2A3],
        ['A4.1', testA4a],
        ['A4.2', testA4b],
        ['A4.3', testA4c],
        ['A4.4', testA4d],
        ['A4.5', testA4e],
        ['A4.6', testA4f],
        ['A5', testA5],
        ['A6', testA6],
        ['A7.1', testA7a],
        ['A7.2/3', testA7b],
        ['F2-2', testF22HostLimit],
        ['A8.1', testA8a],
        ['A8.2', testA8b],
        ['A8.3', testA8c],
        ['A8.4', testA8d],
        ['A8.5', testA8e],
        ['A8.6', testA8f],
        ['A9', testA9],
        ['F4.source', testF4MessageSource],
        ['F4.repeat', testF4Repeat],
        ['S1', testS1Tiers],
        ['S2', testS2SecurityOff],
        ['S3', testS3StrictPause],
        ['S4', testS4AuditExport],
        ['S5', testS5TrustBoundary],
        ['S6', testS6TierSmoke],
      ];
      for (const [group, fn] of tests) {
        try {
          await fn(ctx);
        } catch (e) {
          record(group + '.crash', group + ' 场景异常', false, { error: String(e), stack: e && e.stack }, e);
        }
      }
    } else {
      throw new Error('unknown --phase: ' + PHASE);
    }
  } catch (e) {
    fatalError = e;
    record('FATAL', '验收装置 fatal error', false, { error: String(e), stack: e && e.stack }, e);
  } finally {
    try { if (control) control.cdp.close(); } catch { /* ignore */ }
    killChrome(chromeCtx);
    await sleep(1200);
    if (chromeCtx && chromeCtx.profileDir) {
      try { fs.rmSync(chromeCtx.profileDir, { recursive: true, force: true }); }
      catch (e) { log('[run] profile cleanup warning: ' + e.message); }
    }
    if (server) {
      try { await server.close(); } catch { /* ignore */ }
    }
  }

  const ok = results.length > 0 && results.every((r) => r.ok);
  const out = {
    phase: PHASE,
    extension: EXT,
    repeat: REPEAT,
    startedAt,
    finishedAt: new Date().toISOString(),
    ok,
    fatalError: fatalError ? String(fatalError) : null,
    results,
  };
  fs.writeFileSync(path.join(HERE, 'last-run.json'), JSON.stringify(out, null, 2), 'utf8');
  log('');
  log('==================== SUMMARY ====================');
  const passed = results.filter((r) => r.ok).length;
  const failed = results.filter((r) => !r.ok);
  log(`PASS ${passed} / ${results.length}`);
  if (failed.length) {
    log('FAILED:');
    for (const f of failed) log('  - ' + f.id + ' ' + f.name);
  }
  log('last-run.json: ' + path.join(HERE, 'last-run.json'));
  log(ok ? 'DEVRESULT=OK' : 'DEVRESULT=FAIL');
  // 用 exit 而不是只设 exitCode：外接浏览器 / CDP / HTTP server 的残留句柄不应把验收进程挂住。
  process.exit(ok ? 0 : 1);
}

main();