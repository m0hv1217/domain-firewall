// 【队列纪律】严禁在 dnrQueue 任务内部调用 releaseTransientIds / releaseIdsFromPool / applyPickerDnrRule / sweepExpiredTransientRules / scheduleRulesUpdate / applyMode（详见下方流媒体临时放行一节的说明）。
// ============ 依赖 ============
// psl.js 不再用于防火墙的“是否第三方”（改由 DNR 的 domainType 判断），
// 但仍由 popup.html 加载做白名单输入校验，并在 background 顶层加载，
// 让 Privacy Intelligence 的“同站”与防火墙一样按 eTLD+1 判断。
// 跨浏览器：Chromium（Chrome / Edge / Opera）的 service worker 用 importScripts 加载依赖；
// Firefox 的 event page 没有 importScripts，改由 manifest 的 background.scripts 按顺序预先加载
// （见 manifest.firefox.json，budget-manager.js 与转换器必须排在 background.js 之前）。
// 两种环境下得到的全局变量完全一样。
const CAN_IMPORT_SCRIPTS = typeof importScripts === 'function';
try { if (CAN_IMPORT_SCRIPTS) importScripts('budget-manager.js'); }
catch (e) { console.error('[Domain Firewall] 基础依赖加载失败', e); }
try { if (CAN_IMPORT_SCRIPTS) importScripts('dnr-converter.bundle.js'); }
catch (e) { console.warn('[Domain Firewall] 转换器未加载（运行 npm run build:converter）', e); }
try { if (CAN_IMPORT_SCRIPTS) importScripts('psl.js'); }
catch (e) { console.warn('[Domain Firewall] psl.js 未加载，隐私同站判断退回主机名比较', e); }
try { if (CAN_IMPORT_SCRIPTS) importScripts('privacy-engine.js'); }
catch (e) { console.warn('[Domain Firewall] 隐私分析器未加载', e); }
try { if (CAN_IMPORT_SCRIPTS) importScripts('consent-policies.js'); }
catch (e) { console.warn('[Domain Firewall] 同意策略未加载', e); }
try { if (CAN_IMPORT_SCRIPTS) importScripts('consent-session.js'); }
catch (e) { console.warn('[Domain Firewall] 同意会话未加载', e); }
if (typeof BudgetLedger === 'undefined') {
  console.error('[Domain Firewall] budget-manager.js 未加载：Firefox 需要把它列在 manifest 的 background.scripts 里，并排在 background.js 之前');
}

// 内容脚本跑在任意网页里：只要它能读写 storage.local，就能绕过消息闸门直接改白名单 / 模式 / 安全档位。
// 这里把 storage 限制为只有扩展自己的页面和后台可访问（Chromium 102+）；
// Firefox 没有这个方法时静默跳过。内容脚本已不再读取 storage（改为通过消息取配置）。
try {
  if (chrome.storage && chrome.storage.local && typeof chrome.storage.local.setAccessLevel === 'function') {
    const p = chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
    if (p && typeof p.catch === 'function') p.catch((e) => console.warn('[Domain Firewall] 限制 storage 访问级别失败', e));
  }
} catch (e) { console.warn('[Domain Firewall] 限制 storage 访问级别失败', e); }

// ============ 常量 ============
const RULE_ID = 1; // CORE：唯一的防火墙拦截规则
const MAX_LOGS = 800;
const MAX_BODY_CHARS = 8000;
// 每次 flush 都是“读出全部日志 → 追加 → 整体写回”（最多 MAX_LOGS 条），所以不能太频繁；
// onSuspend 会再 flush 一次，SW 被回收前不会丢。
const LOG_FLUSH_DELAY_MS = 1000;
const LOG_FLUSH_MAX = 200;

const SWEEP_ALARM_NAME = 'df-transient-sweep';
const SWEEP_INTERVAL_MIN = 5;
const SWEEP_INITIAL_DELAY_MIN = 1;
const TRANSIENT_DEFAULT_TTL_MS = 24 * 60 * 60 * 1000;
const TRANSIENT_TTL_MIN_MS = 60 * 1000;
const TRANSIENT_TTL_MAX_MS = 30 * 24 * 60 * 60 * 1000;

const BATCH_MAX_LINES = 500;
const BATCH_PROGRESS_KEY = 'batch-progress';
const BATCH_PROGRESS_SAVE_INTERVAL = 1000;

// 以 manifest 实际声明的静态规则集为准；Firefox 包因 AMO 单文件解析上限只带 easylist。
const RULESET_IDS = (() => {
  const declared = ((chrome.runtime.getManifest().declarative_net_request || {}).rule_resources || [])
    .map((r) => r && r.id)
    .filter(Boolean);
  return declared.length ? declared : ['easylist', 'adguard-base'];
})();

const pendingRequests = new Map();

// ============ 安全策略（2.7-C）：两个正交控件 ============
// 总开关 securityEnabled：关掉 = 回到"只认白名单"，不自动放行、也不手动放行。
// 严格度 securityLevel：四档。每档的类型集合 / 域名上限 / 放行时长 / 暂停是否即收
// 全部由下面这张策略表驱动，媒体放行引擎只读表，不再写死特例。
const SECURITY_ENABLED_KEY = 'securityEnabled';
const SECURITY_LEVEL_KEY = 'securityLevel';
const SECURITY_LEVELS = Object.freeze(['lenient', 'standard', 'strict', 'closed']);
const DEFAULT_SECURITY_LEVEL = 'standard';
const SECURITY_MEDIA_TTL_OVERRIDE_KEY = 'mediaGrantTtlMs';
const SECURITY_MIGRATION_FLAG = 'mediaPolicyMigrationPending';
const SCHEMA_VERSION_KEY = 'dfSchemaVersion';
const SCHEMA_VERSION = '2.7';
const MEDIA_TTL_OVERRIDE_MIN_MS = 10 * 1000;
const MEDIA_TTL_OVERRIDE_MAX_MS = 24 * 60 * 60 * 1000;

// ============ Privacy Intelligence（2.8，审计只读） ============
// 只在 record 模式观察；不写 DNR、不覆盖白名单。数据文件随扩展打包，运行时不联网。
const PRIVACY_ENABLED_KEY = 'privacyIntelligenceEnabled';
const PRIVACY_SENSITIVITY_KEY = 'privacySensitivity';
const PRIVACY_FINDINGS_KEY = 'privacyFindings';
const PRIVACY_MAX_FINDINGS = 300;
const PRIVACY_FLUSH_DELAY_MS = 250;
const PRIVACY_DATA_FILES = ['privacy/tracker-domains.json', 'privacy/vendor-domains.json'];
const CONSENT_POLICIES_KEY = 'consentSitePolicies';
const CONSENT_GUARD_ENABLED_KEY = 'consentGuardEnabled';
const CONSENT_DEFAULT_MODE_KEY = 'consentGuardDefaultMode';
const CONSENT_HISTORY_KEY = 'consentHistory';
const CONSENT_HISTORY_MAX = 50;
const CONSENT_ACTIVE_KEY = 'consentActiveSessions';
let consentGuardEnabled = false;
let consentDefaultMode = 'ask';
let consentPolicies = [];
let consentPoliciesReady = null;
const consentSessions = new Map();
const consentObservers = new Map();
const consentQuarantineRules = new Map();
const consentConfirmTimers = new Map();
const CONSENT_CONFIRM_TIMEOUT_MS = 4000;
let consentHistoryQueue = Promise.resolve();
let consentPersistTimer = null;
let consentRestoreReady = null;

const CONSENT_RULE_BASE = 1900200;
const CONSENT_RULE_COUNT = 10000;
// 2.8.4：弹窗"本页策略"可写的档位（与 ConsentPolicies.MODES 同集合）。
// 空串 '' 是"继承默认"的哨兵值，含义是删除本站条目，不写进存储。
const CONSENT_SETTABLE_MODES = Object.freeze(['ask', 'observe', 'quarantine', 'allow']);

function consentQuarantineRuleId(tabId) {
  return CONSENT_RULE_BASE + (Math.abs(Number(tabId) || 0) % CONSENT_RULE_COUNT);
}

function clearConsentConfirmTimer(sessionId) {
  const timer = consentConfirmTimers.get(sessionId);
  if (timer) clearTimeout(timer);
  consentConfirmTimers.delete(sessionId);
}

// 内容脚本会主动上报 confirmed/unconfirmed；这个定时器只兜底“脚本没回报/被回收”的情况。
// 它只改确认状态，不会因此额外创建或撤销隔离规则。
function scheduleConsentConfirmTimer(session) {
  if (!session || !session.id) return;
  clearConsentConfirmTimer(session.id);
  const deadline = Number(session.verificationDeadline) || (Date.now() + CONSENT_CONFIRM_TIMEOUT_MS);
  const delay = Math.max(0, deadline - Date.now());
  const timer = setTimeout(() => {
    consentConfirmTimers.delete(session.id);
    const current = consentSessions.get(session.id);
    if (!current) return;
    if (current.rejectState === 'attempted' || current.rejectState === 'verifying') {
      current.rejectState = 'unconfirmed';
      current.rejectEvidence = 'timeout';
      scheduleConsentPersist();
    }
  }, delay);
  consentConfirmTimers.set(session.id, timer);
}

// 规则 ID 以 tabId 为起点，但冲突时在 1900200–1910199 内找空位；
// SW 重启后如果已有本 tab 的隔离规则，直接复用，避免重复建规则/孤儿规则。
async function pickConsentRuleId(session) {
  let existing = [];
  try { existing = await chrome.declarativeNetRequest.getSessionRules(); } catch { /* ignore */ }
  const inRange = (existing || []).filter((r) => r && r.id >= CONSENT_RULE_BASE &&
    r.id < CONSENT_RULE_BASE + CONSENT_RULE_COUNT);
  const own = inRange.find((r) => r.action && r.action.type === 'block' &&
    r.condition && Array.isArray(r.condition.tabIds) &&
    r.condition.tabIds.includes(session.tabId));
  if (own) return own.id;
  const used = new Set(inRange.map((r) => r.id));
  for (const id of consentQuarantineRules.values()) used.add(id);
  const start = consentQuarantineRuleId(session.tabId) - CONSENT_RULE_BASE;
  for (let i = 0; i < CONSENT_RULE_COUNT; i++) {
    const id = CONSENT_RULE_BASE + ((start + i) % CONSENT_RULE_COUNT);
    if (!used.has(id)) return id;
  }
  return null;
}

async function removeConsentQuarantineRuleForTab(tabId) {
  const ids = [consentQuarantineRuleId(tabId)];
  try {
    const existing = await chrome.declarativeNetRequest.getSessionRules();
    for (const r of (existing || [])) {
      if (r && r.id >= CONSENT_RULE_BASE && r.id < CONSENT_RULE_BASE + CONSENT_RULE_COUNT &&
          r.condition && Array.isArray(r.condition.tabIds) && r.condition.tabIds.includes(tabId)) {
        ids.push(r.id);
      }
    }
  } catch { /* ignore */ }
  try {
    await chrome.declarativeNetRequest.updateSessionRules({
      removeRuleIds: [...new Set(ids)],
    });
  } catch { /* ignore */ }
}

async function applyConsentQuarantine(session) {
  if (!session || session.mode !== 'quarantine') return;
  const ruleId = await pickConsentRuleId(session);
  if (!ruleId) {
    session.quarantineError = 'rule_id_exhausted';
    return;
  }
  try {
    await chrome.declarativeNetRequest.updateSessionRules({
      removeRuleIds: [ruleId],
      addRules: [{
        id: ruleId,
        priority: 100,
        action: { type: 'block' },
        condition: {
          tabIds: [session.tabId],
          domainType: 'thirdParty',
          resourceTypes: ['sub_frame', 'stylesheet', 'script', 'image', 'font', 'object', 'xmlhttprequest', 'ping', 'media', 'websocket', 'other'],
        },
      }],
    });
    session.ruleId = ruleId;
    consentQuarantineRules.set(session.id, ruleId);
  } catch (e) {
    session.quarantineError = String(e).slice(0, 200);
    console.warn('[Domain Firewall] 同意隔离规则创建失败', e);
  }
}

async function clearConsentQuarantine(sessionId) {
  const ruleId = consentQuarantineRules.get(sessionId);
  if (!ruleId) return;
  consentQuarantineRules.delete(sessionId);
  try { await chrome.declarativeNetRequest.updateSessionRules({ removeRuleIds: [ruleId] }); }
  catch (e) { console.warn('[Domain Firewall] 同意隔离规则清理失败', e); }
}

// 结束的会话写入本机环形历史（最多 50 条），供设置页观察报告使用。
// 只保留 host / 资源类型 / 布尔标记，不保存 URL、请求体或 Cookie 值。
function persistConsentHistory(session, reason, now = Date.now()) {
  if (!session || typeof ConsentSession === 'undefined') return Promise.resolve();
  const ended = ConsentSession.endSession(session, reason, now);
  const record = {
    id: ended.id,
    pageHost: ended.pageHost,
    mode: ended.mode,
    status: ended.status,
    startedAt: ended.startedAt,
    endedAt: ended.endedAt,
    endReason: reason,
    quarantineError: typeof ended.quarantineError === 'string' ? ended.quarantineError : null,
    rejectState: ended.rejectState || 'unconfirmed',
    rejectEvidence: typeof ended.rejectEvidence === 'string' ? ended.rejectEvidence : null,
    attemptCount: Number.isInteger(ended.attemptCount) ? ended.attemptCount : 0,
    confirmedAt: Number.isFinite(ended.confirmedAt) ? ended.confirmedAt : null,
    findings: Array.isArray(ended.findings) ? ended.findings.slice(-100) : [],
  };
  consentHistoryQueue = consentHistoryQueue.then(async () => {
    const v = await chrome.storage.local.get({ [CONSENT_HISTORY_KEY]: [] });
    const list = Array.isArray(v[CONSENT_HISTORY_KEY]) ? v[CONSENT_HISTORY_KEY] : [];
    list.push(record);
    await chrome.storage.local.set({ [CONSENT_HISTORY_KEY]: list.slice(-CONSENT_HISTORY_MAX) });
  }).catch(e => console.warn('[Domain Firewall] 保存同意会话历史失败', e));
  return consentHistoryQueue;
}

// 进行中的会话写入 storage.session：service worker 被回收后仍能在下次唤醒时恢复观察器/隔离规则。
function consentSessionSnapshot() {
  return [...consentSessions.values()].map((s) => ({
    id: s.id, tabId: s.tabId, pageHost: s.pageHost, mode: s.mode,
    startedAt: s.startedAt, expiresAt: s.expiresAt, status: s.status,
    rejectState: s.rejectState || 'attempted',
    rejectEvidence: typeof s.rejectEvidence === 'string' ? s.rejectEvidence : null,
    attemptCount: Number.isInteger(s.attemptCount) ? s.attemptCount : 0,
    lastAttemptAt: Number.isFinite(s.lastAttemptAt) ? s.lastAttemptAt : 0,
    confirmedAt: Number.isFinite(s.confirmedAt) ? s.confirmedAt : null,
    verificationDeadline: Number.isFinite(s.verificationDeadline) ? s.verificationDeadline : 0,
    blockedCount: s.blockedCount,
    findings: Array.isArray(s.findings) ? s.findings.slice(-100) : [],
  }));
}

function scheduleConsentPersist() {
  if (consentPersistTimer) return;
  consentPersistTimer = setTimeout(() => {
    consentPersistTimer = null;
    persistConsentSessionsNow().catch(() => {});
  }, 500);
}

async function persistConsentSessionsNow() {
  if (consentPersistTimer) { clearTimeout(consentPersistTimer); consentPersistTimer = null; }
  try {
    await chrome.storage.session.set({ [CONSENT_ACTIVE_KEY]: consentSessionSnapshot() });
  } catch (e) {
    console.warn('[Domain Firewall] 保存同意会话状态失败', e);
  }
  scheduleExpiryAlarm();
}

async function restoreConsentSessions() {
  let list = [];
  try {
    const v = await chrome.storage.session.get({ [CONSENT_ACTIVE_KEY]: [] });
    list = Array.isArray(v[CONSENT_ACTIVE_KEY]) ? v[CONSENT_ACTIVE_KEY] : [];
  } catch { return; }
  let changed = false;
  for (const raw of list) {
    if (!raw || typeof raw !== 'object' || typeof raw.id !== 'string' ||
        !Number.isInteger(raw.tabId) || raw.tabId <= 0 ||
        !['observe', 'quarantine'].includes(raw.mode) ||
        !Number.isFinite(raw.expiresAt)) {
      if (Number.isInteger(raw.tabId) && raw.tabId > 0) {
        await removeConsentQuarantineRuleForTab(raw.tabId);
      }
      changed = true;
      continue;
    }
    let rejectState = typeof ConsentSession !== 'undefined'
      ? ConsentSession.sanitizeRejectState(raw.rejectState, 'unconfirmed')
      : 'unconfirmed';
    let rejectEvidence = typeof raw.rejectEvidence === 'string' ? raw.rejectEvidence.slice(0, 40) : null;
    // SW 重启后无法再向页面确认；残留的 attempted/verifying 一律视为未确认。
    if (rejectState === 'attempted' || rejectState === 'verifying') {
      rejectState = 'unconfirmed';
      rejectEvidence = 'restored';
    }
    const session = {
      id: raw.id, tabId: raw.tabId,
      pageHost: typeof raw.pageHost === 'string' ? raw.pageHost : '',
      mode: raw.mode, startedAt: Number(raw.startedAt) || 0,
      expiresAt: raw.expiresAt, status: 'active',
      rejectState, rejectEvidence,
      attemptCount: Number.isInteger(raw.attemptCount) ? Math.max(0, raw.attemptCount) : 0,
      lastAttemptAt: Number.isFinite(raw.lastAttemptAt) ? raw.lastAttemptAt : 0,
      confirmedAt: Number.isFinite(raw.confirmedAt) ? raw.confirmedAt : null,
      verificationDeadline: 0,
      blockedCount: Number(raw.blockedCount) || 0,
      findings: (Array.isArray(raw.findings) ? raw.findings : [])
        .map((f) => (typeof ConsentSession !== 'undefined' ? ConsentSession.sanitizeFinding(f) : null))
        .filter(Boolean).slice(-100),
    };
    if (typeof ConsentSession !== 'undefined' && ConsentSession.isExpired(session)) {
      await removeConsentQuarantineRuleForTab(session.tabId);
      await persistConsentHistory(session, 'expired');
      changed = true;
      continue;
    }
    let tab = null;
    try { tab = await chrome.tabs.get(session.tabId); } catch { tab = null; }
    if (!tab) {
      await removeConsentQuarantineRuleForTab(session.tabId);
      await persistConsentHistory(session, 'tab_closed');
      changed = true;
      continue;
    }
    consentSessions.set(session.id, session);
    startConsentObserver(session);
    if (session.mode === 'quarantine') await applyConsentQuarantine(session);
  }
  if (changed) await persistConsentSessionsNow();
}

function ensureConsentSessionsRestored() {
  if (!consentRestoreReady) {
    consentRestoreReady = restoreConsentSessions().catch((e) => {
      console.warn('[Domain Firewall] 恢复同意会话失败', e);
    });
  }
  return consentRestoreReady;
}

async function finishConsentSession(sessionId, reason = 'ended') {
  const session = consentSessions.get(sessionId);
  if (!session) return null;
  consentSessions.delete(sessionId);
  clearConsentConfirmTimer(sessionId);
  stopConsentObserver(sessionId);
  await clearConsentQuarantine(sessionId);
  await persistConsentHistory(session, reason);
  await persistConsentSessionsNow();
  return session;
}

// Chromium 72+：Cookie / Referer 等请求头和 Set-Cookie 响应头，只有在 extraInfoSpec 里带上
// 'extraHeaders' 才会出现在 webRequest 事件里。Firefox 没有这个枚举，按特性检测，缺失就不加。
// 记录日志时 Cookie / Set-Cookie 的值仍由 redactHeaders 遮蔽；同意观察器只取头名称。
function withExtraHeaders(base, optionsName) {
  const spec = base.slice();
  try {
    const opts = chrome.webRequest && chrome.webRequest[optionsName];
    if (opts && opts.EXTRA_HEADERS) spec.push(opts.EXTRA_HEADERS);
  } catch { /* ignore */ }
  return spec;
}

function stopConsentObserver(sessionId) {
  const handler = consentObservers.get(sessionId);
  if (!handler) return;
  try { chrome.webRequest.onBeforeSendHeaders.removeListener(handler); } catch { /* ignore */ }
  consentObservers.delete(sessionId);
}

function startConsentObserver(session) {
  if (!session || consentObservers.has(session.id)) return;
  const handler = (details) => {
    if (!details || details.tabId !== session.tabId) return;
    let requestHost = '';
    try { requestHost = new URL(details.url).hostname; } catch { return; }
    const headers = Array.isArray(details.requestHeaders) ? details.requestHeaders : [];
    const names = new Set(headers.map((h) => String(h.name || '').toLowerCase()));
    const finding = typeof ConsentSession !== 'undefined'
      ? ConsentSession.sanitizeFinding({
        requestHost,
        resourceType: details.type,
        cookieHeaderPresent: names.has('cookie'),
        authHeaderPresent: names.has('authorization') || names.has('proxy-authorization'),
        at: details.timeStamp,
      })
      : null;
    if (finding && session.findings.length < 100) {
      session.findings.push(finding);
      scheduleConsentPersist();
    }
  };
  try {
    chrome.webRequest.onBeforeSendHeaders.addListener(
      handler,
      { urls: ['<all_urls>'], tabId: session.tabId },
      withExtraHeaders(['requestHeaders'], 'OnBeforeSendHeadersOptions'),
    );
    consentObservers.set(session.id, handler);
  } catch (e) {
    console.warn('[Domain Firewall] 同意会话观察器注册失败', e);
  }
}

async function sweepConsentSessions(now = Date.now()) {
  const expired = [];
  let pendingChanged = false;
  for (const [id, s] of consentSessions) {
    if ((s.rejectState === 'attempted' || s.rejectState === 'verifying') &&
        Number(s.verificationDeadline) > 0 && s.verificationDeadline <= now) {
      s.rejectState = 'unconfirmed';
      s.rejectEvidence = 'timeout';
      pendingChanged = true;
    }
    if (typeof ConsentSession !== 'undefined' && ConsentSession.isExpired(s, now)) expired.push(id);
  }
  if (pendingChanged) scheduleConsentPersist();
  for (const id of expired) await finishConsentSession(id, 'expired');
  return expired.length;
}
let privacyConfig = { enabled: false, sensitivity: 'L2' };
let privacyConfigReady = null;
let privacyIndex = null;
let privacyDataReady = null;
let privacyFindings = null;
let privacyFindingsReady = null;
let privacyFlushTimer = null;

const SECURITY_POLICY_TABLE = Object.freeze({
  lenient: Object.freeze({
    level: 'lenient', label: '宽松',
    summary: '自动放行 8 个域名 / 10 分钟；媒体 + XHR + 其它',
    autoGrant: true, maxHostsPerTab: 8, ttlMs: 10 * 60 * 1000,
    resourceTypes: Object.freeze(['media', 'xmlhttprequest', 'other']),
    requireMediaExtension: false, pauseRevokes: false,
    manualAllowed: true, manualTtlMs: 60 * 1000,
  }),
  standard: Object.freeze({
    level: 'standard', label: '标准',
    summary: '自动放行 5 个域名 / 5 分钟；媒体 + XHR（限媒体扩展）',
    autoGrant: true, maxHostsPerTab: 5, ttlMs: 5 * 60 * 1000,
    resourceTypes: Object.freeze(['media', 'xmlhttprequest']),
    requireMediaExtension: true, pauseRevokes: false,
    manualAllowed: true, manualTtlMs: 60 * 1000,
  }),
  strict: Object.freeze({
    level: 'strict', label: '严格',
    summary: '自动放行 2 个域名 / 2 分钟；仅媒体，暂停即收回',
    autoGrant: true, maxHostsPerTab: 2, ttlMs: 2 * 60 * 1000,
    resourceTypes: Object.freeze(['media']),
    requireMediaExtension: true, pauseRevokes: true,
    manualAllowed: true, manualTtlMs: 60 * 1000,
  }),
  closed: Object.freeze({
    level: 'closed', label: '封闭',
    summary: '不自动放行；只能手动放行单个域名 1 分钟（单次）',
    autoGrant: false, maxHostsPerTab: 1, ttlMs: 60 * 1000,
    resourceTypes: Object.freeze(['media']),
    requireMediaExtension: true, pauseRevokes: true,
    manualAllowed: true, manualTtlMs: 60 * 1000,
  }),
});

let securityEnabled = true;
let securityLevel = DEFAULT_SECURITY_LEVEL;
let securityPolicy = SECURITY_POLICY_TABLE[securityLevel];
let mediaTtlOverrideMs = null;

function normalizeSecurityLevel(raw) {
  return SECURITY_LEVELS.includes(raw) ? raw : DEFAULT_SECURITY_LEVEL;
}

function applySecurityState(enabled, level) {
  securityEnabled = enabled !== false;
  securityLevel = normalizeSecurityLevel(level);
  securityPolicy = SECURITY_POLICY_TABLE[securityLevel];
}

function effectiveMediaTtlMs() {
  return mediaTtlOverrideMs != null ? mediaTtlOverrideMs : securityPolicy.ttlMs;
}

function clampMediaTtlOverride(raw) {
  // 没有覆盖值时必须返回 null（使用档位表里的 TTL）。Number(null) 是 0、是有限数，
  // 不先排除的话会被夹到 10 秒下限，所有档位的空闲 TTL 都会被悄悄改成 10 秒。
  if (raw == null || raw === '') return null;
  const n = Number(raw);
  if (!Number.isFinite(n)) return null;
  return Math.max(MEDIA_TTL_OVERRIDE_MIN_MS, Math.min(MEDIA_TTL_OVERRIDE_MAX_MS, n));
}

function securityPolicySnapshot() {
  const p = securityPolicy;
  return {
    level: securityLevel,
    label: p.label,
    enabled: securityEnabled,
    autoGrant: p.autoGrant,
    maxHostsPerTab: p.maxHostsPerTab,
    ttlMs: p.ttlMs,
    effectiveTtlMs: effectiveMediaTtlMs(),
    resourceTypes: [...p.resourceTypes],
    requireMediaExtension: p.requireMediaExtension,
    pauseRevokes: p.pauseRevokes,
    manualAllowed: p.manualAllowed && securityEnabled,
    manualTtlMs: p.manualTtlMs,
  };
}

function securityPolicyTableView() {
  const table = {};
  for (const level of SECURITY_LEVELS) {
    const p = SECURITY_POLICY_TABLE[level];
    table[level] = {
      level, label: p.label, summary: p.summary,
      autoGrant: p.autoGrant, maxHostsPerTab: p.maxHostsPerTab,
      ttlMs: p.ttlMs, resourceTypes: [...p.resourceTypes],
      requireMediaExtension: p.requireMediaExtension,
      pauseRevokes: p.pauseRevokes,
      manualAllowed: p.manualAllowed, manualTtlMs: p.manualTtlMs,
    };
  }
  return table;
}

// ============ 内部写入标记 & 稳定序列化 ============
// 后台自己写 storage 时会触发 onChanged；用"期望值"把它们和用户/页面的外部写入区分开，
// 避免审计/校验把自己的写入当成一次用户操作（也避免校验→写入→再校验的循环）。
function stableValue(v) {
  if (Array.isArray(v)) return '[' + v.map(stableValue).join(',') + ']';
  if (v && typeof v === 'object') {
    return '{' + Object.keys(v).sort()
      .map(k => JSON.stringify(k) + ':' + stableValue(v[k])).join(',') + '}';
  }
  return JSON.stringify(v === undefined ? null : v);
}

// storage key -> 最近 5 秒内内部写入过的稳定值集合。
// 以前每个 key 只记最近一次：连续两次快速写入时，第一次的 onChanged 事件对不上号，
// 会被当成外部写入，用旧快照覆盖内存缓存（丢掉两次写入之间的修改）；旧的 5 秒定时器还会误删新标记。
const internalWrites = new Map();
function markInternalWrite(key, value) {
  const sv = stableValue(value);
  let marks = internalWrites.get(key);
  if (!marks) { marks = new Set(); internalWrites.set(key, marks); }
  marks.add(sv);
  setTimeout(() => {
    const cur = internalWrites.get(key);
    if (!cur) return;
    cur.delete(sv);
    if (!cur.size) internalWrites.delete(key);
  }, 5000);
}
async function setInternal(obj) {
  for (const [k, v] of Object.entries(obj)) markInternalWrite(k, v);
  await chrome.storage.local.set(obj);
}
async function removeInternal(keys) {
  for (const k of keys) markInternalWrite(k, undefined);
  await chrome.storage.local.remove(keys);
}

// ============ 审计事件（2.7-A） ============
// 四类：policy / grant / boundary / maintenance。落 storage.local.auditEvents（环形 500 条），
// 设置页可筛选、可导出自带样式的单文件 HTML（不新增任何权限）。
const AUDIT_KEY = 'auditEvents';
const AUDIT_MAX_EVENTS = 500;
const AUDIT_FLUSH_DELAY_MS = 80;
const AUDIT_CATEGORIES = Object.freeze(['policy', 'grant', 'boundary', 'maintenance']);
const AUDIT_CATEGORY_LABELS = Object.freeze({
  policy: '策略变更', grant: '放行与收回', boundary: '信任边界', maintenance: '自动对账',
});

let auditCache = null;
let auditReady = null;
let auditDirty = false;
let auditSaveTimer = null;
const auditPending = [];
let auditProcessing = false;

function isAuditEvent(v) {
  return !!v && typeof v === 'object' && typeof v.id === 'string' &&
    AUDIT_CATEGORIES.includes(v.category) && typeof v.action === 'string' &&
    Number.isFinite(Number(v.at));
}

function ensureAuditReady() {
  if (!auditReady) {
    auditReady = chrome.storage.local.get({ [AUDIT_KEY]: [] }).then(v => {
      auditCache = Array.isArray(v[AUDIT_KEY])
        ? v[AUDIT_KEY].filter(isAuditEvent).slice(-AUDIT_MAX_EVENTS)
        : [];
      return auditCache;
    }).catch(e => {
      console.warn('[Domain Firewall] 读取审计事件失败，按空处理', e);
      auditCache = [];
      return auditCache;
    });
  }
  return auditReady;
}

function auditText(v, max = 300) {
  return String(v == null ? '' : v).replace(/[\u0000-\u001f]/g, ' ').slice(0, max);
}

function sanitizeAuditDetail(detail, depth = 0) {
  if (detail == null) return null;
  if (depth > 3) return '[depth]';
  if (typeof detail === 'string') return auditText(detail, 300);
  if (typeof detail === 'number') return Number.isFinite(detail) ? detail : null;
  if (typeof detail === 'boolean') return detail;
  if (Array.isArray(detail)) return detail.slice(0, 20).map(x => sanitizeAuditDetail(x, depth + 1));
  if (typeof detail === 'object') {
    const out = {};
    for (const k of Object.keys(detail).slice(0, 30)) {
      if (!/^[A-Za-z0-9_.-]{1,40}$/.test(k)) continue;
      out[k] = sanitizeAuditDetail(detail[k], depth + 1);
    }
    return out;
  }
  return null;
}

function auditEvent(ev) {
  auditPending.push(ev);
  processAuditQueue();
}

async function processAuditQueue() {
  if (auditProcessing) return;
  auditProcessing = true;
  try {
    await ensureAuditReady();
    while (auditPending.length) {
      const ev = auditPending.shift();
      const at = Number.isFinite(Number(ev.at)) ? Number(ev.at) : Date.now();
      const event = {
        id: 'aud_' + at + '_' + Math.random().toString(36).slice(2, 8),
        at,
        category: AUDIT_CATEGORIES.includes(ev.category) ? ev.category : 'maintenance',
        action: auditText(ev.action, 80) || 'unknown',
        actor: auditText(ev.actor || 'system', 40),
        result: auditText(ev.result || 'ok', 20),
        site: auditText(ev.site || '', 253),
        host: auditText(ev.host || '', 253),
        reason: auditText(ev.reason || '', 120),
        detail: sanitizeAuditDetail(ev.detail),
        ruleIds: Array.isArray(ev.ruleIds)
          ? ev.ruleIds.filter(n => Number.isInteger(n) && n > 0).slice(0, 20)
          : [],
        policy: { enabled: securityEnabled, level: securityLevel },
      };
      if (!auditCache) auditCache = [];
      auditCache.push(event);
      if (auditCache.length > AUDIT_MAX_EVENTS) {
        auditCache.splice(0, auditCache.length - AUDIT_MAX_EVENTS);
      }
      auditDirty = true;
    }
    if (auditDirty) scheduleAuditFlush();
  } catch (e) {
    console.warn('[Domain Firewall] 记录审计事件失败', e);
  } finally {
    auditProcessing = false;
    if (auditPending.length) processAuditQueue();
  }
}

function scheduleAuditFlush() {
  if (auditSaveTimer) return;
  auditSaveTimer = setTimeout(() => {
    auditSaveTimer = null;
    flushAudit();
  }, AUDIT_FLUSH_DELAY_MS);
}

async function flushAudit() {
  if (auditSaveTimer) {
    clearTimeout(auditSaveTimer);
    auditSaveTimer = null;
  }
  if (!auditCache || !auditDirty) return;
  auditDirty = false;
  const data = auditCache.slice(-AUDIT_MAX_EVENTS);
  try {
    await setInternal({ [AUDIT_KEY]: data });
  } catch (e) {
    auditDirty = true;
    console.warn('[Domain Firewall] 保存审计事件失败', e);
  }
}

// ============ 安全配置初始化 / 2.6 → 2.7 迁移 ============
let securityReady = null;

async function bootstrapSecurity() {
  await ensureAuditReady();
  let v;
  try {
    v = await chrome.storage.local.get({
      [SCHEMA_VERSION_KEY]: '',
      [SECURITY_ENABLED_KEY]: true,
      [SECURITY_LEVEL_KEY]: DEFAULT_SECURITY_LEVEL,
      [SECURITY_MEDIA_TTL_OVERRIDE_KEY]: null,
      [SECURITY_MIGRATION_FLAG]: false,
    });
  } catch (e) {
    applySecurityState(true, DEFAULT_SECURITY_LEVEL);
    return;
  }
  applySecurityState(v[SECURITY_ENABLED_KEY], v[SECURITY_LEVEL_KEY]);

  if (!v[SCHEMA_VERSION_KEY]) {
    // 2.6 及更早：自定义 TTL 曾直接驱动放行时长。2.7 起改由策略表决定，
    // 旧值删掉，并请 initMediaState 清掉旧规则（类型/时长都可能与新档位不一致）。
    try { await removeInternal([SECURITY_MEDIA_TTL_OVERRIDE_KEY]); } catch { /* ignore */ }
    mediaTtlOverrideMs = null;
    try {
      await setInternal({
        [SCHEMA_VERSION_KEY]: SCHEMA_VERSION,
        [SECURITY_MIGRATION_FLAG]: true,
      });
    } catch (e) {
      console.warn('[Domain Firewall] 写入 2.7 迁移标记失败', e);
    }
    auditEvent({
      category: 'maintenance',
      action: 'policy_migrated',
      detail: { to: SCHEMA_VERSION, level: securityLevel, ttlOverrideRemoved: true },
    });
  } else {
    mediaTtlOverrideMs = clampMediaTtlOverride(v[SECURITY_MEDIA_TTL_OVERRIDE_KEY]);
  }
}

function ensureSecurityConfig() {
  if (!securityReady) {
    securityReady = bootstrapSecurity().catch(e => {
      securityReady = null;
      throw e;
    });
  }
  return securityReady;
}

// ---- 记录模式的隐私开关（storage 键；保存前始终做脱敏）----
// recordRequestBody：是否保存请求体。默认关闭；README 的隐私声明依赖这个默认值，
// 要改成默认开启，必须同步修改两份 README 的隐私一节。
// redactUrl：是否遮掉 URL 查询参数里的敏感值（token / code / key ...），默认开启。
const RECORD_BODY_DEFAULT = false;
let recordBodyEnabled = null; // null = 尚未读到，按"不保存"处理（失败关闭）
let redactUrlEnabled = true;  // 未读到时按"遮"处理（失败关闭）

let recordConfigReady = null;
function ensureRecordConfig() {
  if (!recordConfigReady) {
    recordConfigReady = chrome.storage.local
      .get({ recordRequestBody: RECORD_BODY_DEFAULT, redactUrl: true })
      .then(v => {
        recordBodyEnabled = !!v.recordRequestBody;
        redactUrlEnabled = v.redactUrl !== false;
      })
      .catch(() => { recordBodyEnabled = false; redactUrlEnabled = true; });
  }
  return recordConfigReady;
}

// ============ 状态 ============
async function getState() {
  return chrome.storage.local.get({ mode: 'block', whitelist: [] });
}

async function getTransientTtlMs() {
  const { transientTtlMs = TRANSIENT_DEFAULT_TTL_MS } = await chrome.storage.local.get({
    transientTtlMs: TRANSIENT_DEFAULT_TTL_MS
  });
  const v = Number(transientTtlMs);
  if (!Number.isFinite(v)) return TRANSIENT_DEFAULT_TTL_MS;
  return Math.max(TRANSIENT_TTL_MIN_MS, Math.min(TRANSIENT_TTL_MAX_MS, v));
}

/**
 * 白名单条目 → DNR excludedRequestDomains 可用的形式。
 * 保持用户输入的粒度（cdn.example.com 只放行 cdn.example.com 及其子域，
 * 不再升格为 example.com）。非法输入返回 null 并被忽略。
 * DNR 要求：小写、ASCII（IDN 需转 punycode）、无末尾点；IPv6 不支持。
 */
function normalizeWhitelistEntry(raw) {
  let s = String(raw == null ? '' : raw).trim().toLowerCase().replace(/\.+$/, '');
  if (!s) return null;
  if (/[\/?#@:\\\s]/.test(s)) return null;           // 路径、端口、用户信息、IPv6、空白
  if (/[^\x00-\x7f]/.test(s)) {                       // IDN → punycode
    try { s = new URL('http://' + s + '/').hostname; } catch { return null; }
  }
  if (!s || s.length > 253) return null;
  for (const label of s.split('.')) {                 // 标签 1–63 字符，首尾必须是字母或数字
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return null;
  }
  return s;
}

/**
 * 白名单专用校验，比 normalizeWhitelistEntry 更严。
 * 白名单条目会进 DNR 的 excludedRequestDomains，含义是“不拦这个域名及其全部子域名”，
 * 所以单标签（com）和公共后缀（co.uk、github.io）必须拒绝，否则等于放行整个后缀。
 * 页面主机名、媒体域名等场景仍用 normalizeWhitelistEntry（localhost 之类的单标签主机在那里是合法的）。
 * psl.js 没加载时只做“至少含一个点”的检查，不去清空用户已有的白名单。
 */
function normalizeWhitelistDomain(raw) {
  const s = normalizeWhitelistEntry(raw);
  if (!s || !s.includes('.')) return null;
  if (typeof getRootDomain === 'function') {
    let root = null;
    try { root = getRootDomain(s); } catch { root = null; }
    if (root === null) return null;
  }
  return s;
}

function hostMatches(ruleHost, pageHost) {
  if (!ruleHost || !pageHost) return false;
  const r = String(ruleHost).toLowerCase();
  const p = String(pageHost).toLowerCase();
  return p === r || p.endsWith('.' + r);
}

// 从消息的实际来源推导站点主机名（不采信消息内容里自称的 hostname）。
// 顺序必须是 sender.origin → sender.url → sender.tab.url：iframe 里 sender.tab.url 是父页地址，
// 先取它会把子 frame 的规则算到父页头上。取不到 http(s) 主机就返回 null（失败关闭，不回退消息内容）。
function hostFromSender(sender) {
  if (!sender) return null;
  // 严格按 sender.origin -> sender.url -> sender.tab.url 的顺序取第一个存在的来源。
  // 只要这个来源不是 http(s)（扩展页的 chrome-extension://、sandbox iframe 的 null 等）就失败返回，
  // 不继续往后看否则 sandbox iframe 会退化到 sender.tab.url（父页地址），把子 frame 的规则算到父页头上。
  // 也绝不回退到消息内容里自称的 hostname。
  const raw = sender.origin || sender.url || (sender.tab && sender.tab.url) || '';
  if (!raw) return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return normalizeWhitelistEntry(u.hostname);
  } catch { return null; }
}

// ============ 发送方分级（2.8-H） ============
// 内容脚本跑在任意网页里，它的 sender.id 同样是本扩展，所以只校验 sender.id 区分不开。
// 这里再按 sender.url 是否落在扩展自己的 origin 下分级：
//   - 扩展页（popup / options）：可以发全部消息类型；
//   - 内容脚本：只允许下面这几种“页面侧本来就要发”的消息，其余（清审计、导入规则、手动放行等）一律拒绝。
const EXTENSION_URL_PREFIX = (() => {
  try { return chrome.runtime.getURL(''); } catch { return ''; }
})();
const CONTENT_SCRIPT_MESSAGE_TYPES = new Set([
  'cosmetic-get', 'picker-add', 'picker-config',
  'media-session', 'media-hints',
  'media-tab-interaction', 'media-tab-activated',
  'consent-policy-get', 'consent-session-start', 'consent-session-verify',
]);

function isExtensionPageSender(sender) {
  if (!sender || !EXTENSION_URL_PREFIX) return false;
  return typeof sender.url === 'string' && sender.url.startsWith(EXTENSION_URL_PREFIX);
}

// 非法来源审计按「消息类型 + 站点」限流：同一类型/站点 60 秒一条；
// 键表最多 50 个，超出按最早插入淘汰，防止被大量伪造来源刷爆内存。
// <audit-limiter-helper>
function createMinuteKeyLimiter({ maxKeys = 50, windowMs = 60 * 1000 } = {}) {
  const lastAt = new Map();
  return {
    shouldRecord(key, now = Date.now()) {
      const k = String(key || 'unknown');
      const prev = lastAt.get(k);
      if (prev !== undefined) {
        if (now - prev < windowMs) return false;
        lastAt.set(k, now);
        return true;
      }
      if (lastAt.size >= maxKeys) {
        const oldest = lastAt.keys().next().value;
        if (oldest !== undefined) lastAt.delete(oldest);
      }
      lastAt.set(k, now);
      return true;
    },
    size() { return lastAt.size; },
  };
}
function makeForbiddenAuditKey(type, site) {
  return String(type || 'unknown') + '|' + (site || 'unknown');
}
// </audit-limiter-helper>
const forbiddenAudit = createMinuteKeyLimiter({ maxKeys: 50, windowMs: 60 * 1000 });
function auditForbiddenSender(type, sender) {
  const site = hostFromSender(sender) || 'unknown';
  const key = makeForbiddenAuditKey(type, site);
  if (!forbiddenAudit.shouldRecord(key)) return;
  auditEvent({
    category: 'boundary', action: 'message_rejected', result: 'rejected',
    site: site === 'unknown' ? '' : site, reason: 'forbidden_sender',
    detail: { type: auditText(type, 60), senderKind: sender && sender.tab ? 'tab' : 'extension' },
  });
}

// ============ 队列 ============
function makeQueue() {
  let chain = Promise.resolve();
  return (fn) => {
    const run = chain.then(fn, fn);
    chain = run.then(() => {}, () => {});
    return run;
  };
}
const dnrQueue = makeQueue();
const applyQueue = makeQueue();

let pendingRulesUpdate = null;
function scheduleRulesUpdate() {
  if (pendingRulesUpdate) return pendingRulesUpdate;
  pendingRulesUpdate = dnrQueue(async () => {
    pendingRulesUpdate = null;
    await updateFirewallRulesInternal();
  });
  return pendingRulesUpdate;
}

// ============ CORE ============
// 拦截判定完全交给浏览器：
//   - domainType: 'thirdParty'：请求域名与「发起请求的页面」的可注册域名（eTLD+1）不同才命中。
//     不再依赖活动标签页，因此没有"跨域跳转 / 切标签时规则滞后"的竞态，后台标签页也不会被误拦，
//     而且用的是 Chrome 自带的 PSL，不再受 psl.js 覆盖范围限制。
//   - excludedRequestDomains：全局白名单，按用户输入的粒度匹配（该域名及其所有子域名）。
// 规则只随 mode / whitelist 变化，所以不再监听 tabs 事件。
const FIREWALL_RESOURCE_TYPES = [
  'sub_frame', 'stylesheet', 'script',
  'image', 'font', 'object', 'xmlhttprequest',
  'ping', 'csp_report', 'media', 'websocket', 'other'
]; // 不含 main_frame：顶层导航放行

async function buildFirewallRulesPayload() {
  const { mode, whitelist } = await getState();
  if (mode !== 'block') return { addRules: [], removeRuleIds: [RULE_ID] };

  const allowed = new Set();
  for (const w of Array.isArray(whitelist) ? whitelist : []) {
    const d = normalizeWhitelistDomain(w);   // 写规则前再校验一次：存储可能在修复之前就被直接写入
    if (d) allowed.add(d);
  }

  const condition = {
    domainType: 'thirdParty',
    resourceTypes: FIREWALL_RESOURCE_TYPES.slice()
  };
  // excludedRequestDomains 不能是空数组，白名单为空时整个字段省略
  if (allowed.size) condition.excludedRequestDomains = [...allowed];

  return {
    removeRuleIds: [RULE_ID],
    addRules: [{
      id: RULE_ID,
      priority: 1,
      action: { type: 'block' },
      condition
    }]
  };
}

async function getExistingFirewallRules() {
  try {
    // 有的浏览器可能忽略 ruleIds 过滤并返回全部规则，所以结果再按 id 过滤一次
    const rules = await chrome.declarativeNetRequest.getDynamicRules({ ruleIds: [RULE_ID] });
    return rules.filter(r => r.id === RULE_ID);
  } catch (e) {
    const all = await chrome.declarativeNetRequest.getDynamicRules();
    return all.filter(r => r.id === RULE_ID);
  }
}

// 只比较我们自己写入的字段：即使 Chrome 以后在返回的规则里补默认字段，
// 也不会让"规则没变就不写"的优化失效。给 CORE 规则新增字段时，记得同步这里。
function ruleKey(r) {
  const c = r.condition || {};
  return JSON.stringify({
    id: r.id,
    priority: r.priority,
    action: r.action && r.action.type,
    condition: {
      domainType: c.domainType || null,
      excludedRequestDomains: [...(c.excludedRequestDomains || [])].sort(),
      resourceTypes: [...(c.resourceTypes || [])].sort(),
    },
  });
}

function sameRules(a, b) {
  if (a.length !== b.length) return false;
  const ka = a.map(ruleKey).sort();
  const kb = b.map(ruleKey).sort();
  return ka.every((x, i) => x === kb[i]);
}

// ============ CORE 规则状态（2.8-H） ============
// 防火墙规则没写进去，等于实际上没在拦截；以前失败只打 console，用户完全看不出来。
// 现在：记审计、图标角标显示 "!"、状态放进 storage.session 供弹窗显示，并安排有限次重试。
// 注意：这些函数会在 dnrQueue 任务内部被调用，所以只能做轻量的状态记录，
// 不能调用 scheduleRulesUpdate / applyMode（重试交给 alarm，在队列外触发）。
const CORE_STATUS_KEY = 'coreRuleStatus';
const CORE_RETRY_ALARM = 'df-core-retry';
const CORE_RETRY_MAX = 5;
let coreFailureCount = 0;
let coreFailureLastReason = '';
let coreStatusSynced = false;   // 本次 SW 唤醒后是否已经把“正常”状态同步给角标 / session

function coreRuleStatusText(attempts) {
  return attempts >= CORE_RETRY_MAX
    ? '拦截规则未能生效，请重建规则'
    : `拦截规则写入失败，正在重试（第 ${attempts}/${CORE_RETRY_MAX} 次）`;
}

function setActionBadge(text) {
  try {
    const action = chrome.action || chrome.browserAction;
    if (!action) return;
    Promise.resolve(action.setBadgeText({ text })).catch(() => {});
    if (text) Promise.resolve(action.setBadgeBackgroundColor({ color: '#C62828' })).catch(() => {});
  } catch { /* ignore */ }
}

function setActionTitle(title) {
  try {
    const action = chrome.action || chrome.browserAction;
    if (!action || typeof action.setTitle !== 'function') return;
    Promise.resolve(action.setTitle({ title })).catch(() => {});
  } catch { /* ignore */ }
}

function reportCoreRuleFailure(reason) {
  coreFailureCount = Math.min(CORE_RETRY_MAX, coreFailureCount + 1);
  coreStatusSynced = true;
  const text = String(reason || 'unknown').slice(0, 160);
  const changed = text !== coreFailureLastReason;
  coreFailureLastReason = text;
  const exhausted = coreFailureCount >= CORE_RETRY_MAX;
  const state = exhausted ? 'exhausted' : 'retrying';
  const statusText = coreRuleStatusText(coreFailureCount);
  setActionBadge(exhausted ? '\u00d7' : '!');
  setActionTitle(statusText);
  try {
    Promise.resolve(chrome.storage.session.set({
      [CORE_STATUS_KEY]: {
        ok: false, state, at: Date.now(), reason: text,
        attempts: coreFailureCount, maxAttempts: CORE_RETRY_MAX,
      },
    })).catch(() => {});
  } catch { /* ignore */ }
  if (coreFailureCount === 1 || changed || (exhausted && coreFailureCount === CORE_RETRY_MAX)) {
    auditEvent({
      category: 'maintenance', action: 'core_rule_failed', result: 'failed',
      reason: text.slice(0, 120), detail: { attempts: coreFailureCount, state },
    });
  }
  if (!exhausted) {
    try { Promise.resolve(chrome.alarms.create(CORE_RETRY_ALARM, { delayInMinutes: 1 })).catch(() => {}); } catch { /* ignore */ }
  } else {
    try { Promise.resolve(chrome.alarms.clear(CORE_RETRY_ALARM)).catch(() => {}); } catch { /* ignore */ }
  }
}

function reportCoreRuleOk() {
  if (coreStatusSynced && coreFailureCount === 0) return;
  const recovered = coreFailureCount > 0;
  coreFailureCount = 0;
  coreFailureLastReason = '';
  coreStatusSynced = true;
  setActionBadge('');
  setActionTitle('');
  try { Promise.resolve(chrome.storage.session.remove(CORE_STATUS_KEY)).catch(() => {}); } catch { /* ignore */ }
  try { Promise.resolve(chrome.alarms.clear(CORE_RETRY_ALARM)).catch(() => {}); } catch { /* ignore */ }
  if (recovered) auditEvent({ category: 'maintenance', action: 'core_rule_recovered', result: 'ok' });
}

async function updateFirewallRulesInternal() {
  try {
    await ensureBudgetReady();
    const payload = await buildFirewallRulesPayload();

    // 规则没变就不写：每次 updateDynamicRules 浏览器都会重建整个动态规则集
    // （CUSTOM 规则多时很重），而 SW 每次唤醒都会走到这里。
    const existing = await getExistingFirewallRules();
    if (sameRules(existing, payload.addRules)) { reportCoreRuleOk(); return; }

    const res = await admitAndApplyInternal('CORE', payload);
    if (!res.ok) {
      console.warn('[Domain Firewall] CORE 规则被预算拒绝:', res.reason);
      reportCoreRuleFailure('budget_rejected: ' + res.reason);
      return;
    }
    reportCoreRuleOk();
    const rule = payload.addRules[0];
    if (rule) {
      const wl = rule.condition.excludedRequestDomains || [];
      console.log('[Domain Firewall] 拦截规则已更新，白名单:', wl.join(', ') || '（空）');
    } else {
      console.log('[Domain Firewall] 拦截规则已移除（非拦截模式）');
    }
  } catch (e) {
    console.error('[Domain Firewall] 更新规则失败', e);
    reportCoreRuleFailure(e && e.message ? e.message : String(e));
  }
}

// ============ 通用规则释放 ============
// 返回值约定：
//   ok === true  → released 为「已确认不再占用 DNR」的全部 ID（包括本来就不在 DNR 里的）
//   ok === false → released 恒为 []，调用方不得据此更新任何记录
async function releaseIdsFromPool(pool, ids) {
  const uniqueIds = [...new Set(
    (Array.isArray(ids) ? ids : []).filter(id => Number.isInteger(id) && id > 0)
  )];
  if (!uniqueIds.length) return { ok: true, released: [] };
  await ensureBudgetReady();

  // 查询与删除放在同一个队列任务里，中间不会插入其他规则变更。
  // （admitAndApplyInternal 本身不取队列，不会死锁。）
  return dnrQueue(async () => {
    let existing;
    try {
      existing = await chrome.declarativeNetRequest.getDynamicRules();
    } catch (e) {
      // 无法确认当前规则状态时失败关闭：不去"盲删"
      console.error('[Domain Firewall] getDynamicRules 失败，放弃释放', e);
      return { ok: false, released: [], reason: 'get_dynamic_rules_failed' };
    }
    const existingIds = new Set(existing.map(r => r.id));
    const toRemove = uniqueIds.filter(id => existingIds.has(id));
    if (!toRemove.length) return { ok: true, released: uniqueIds };

    const res = await admitAndApplyInternal(pool, { addRules: [], removeRuleIds: toRemove });
    return res.ok
      ? { ok: true, released: uniqueIds }
      : { ok: false, released: [], reason: res.reason };
  });
}

async function releaseTransientIds(ids) {
  return releaseIdsFromPool('TRANSIENT', ids);
}

// ============ TRANSIENT ============
// DNR urlFilter 不是字面量比较：* ^ | 有特殊含义，且不加锚点时是"子串匹配"
// （会命中把该 URL 嵌在查询串里的其他请求）。这里：
//   1. 只接受 http(s)，丢掉 #hash；
//   2. 用起始锚点 "|" 做前缀匹配（?v=2 之类的缓存参数变体仍会命中）；
//   3. URL 里出现 * ^ | 时在该处截断，避免被当成通配语法。
function toPickerUrlFilter(raw) {
  if (typeof raw !== 'string' || raw.length > 4096) return null;
  let u;
  try { u = new URL(raw); } catch { return null; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  u.hash = '';
  const prefix = u.href.split(/[*^|]/)[0];
  if (prefix.length < u.origin.length) return null;
  return '|' + prefix;
}

function buildPickerDnrRule(record, id) {
  const urlFilter = toPickerUrlFilter(record.url);
  if (!urlFilter) throw new Error('URL 无法转换为拦截规则');
  return {
    id,
    priority: 5000,
    action: { type: 'block' },
    condition: {
      urlFilter,
      resourceTypes: [
        'sub_frame', 'stylesheet', 'script', 'image', 'font', 'object',
        'xmlhttprequest', 'ping', 'media', 'websocket', 'other'
      ]
    }
  };
}

async function applyPickerDnrRule(record) {
  if (!toPickerUrlFilter(record.url)) throw new Error('URL 无法转换为拦截规则');  // 先校验，避免白白占用 ID
  await ensureBudgetReady();
  return dnrQueue(async () => {
    const ledger = getBudgetLedger();
    const id = ledger.allocateRuleId('TRANSIENT');
    const rule = buildPickerDnrRule(record, id);
    const res = await admitAndApplyInternal('TRANSIENT', { addRules: [rule], removeRuleIds: [] });
    if (!res.ok) throw new Error('预算拒绝: ' + res.reason);
    return id;
  });
}

// ============ 记录模式 ============
// 发起者：Chromium 提供 details.initiator（源）；Firefox 没有，改用 originUrl / documentUrl 取其源。
function getInitiator(details) {
  if (details.initiator) return details.initiator;
  const u = details.originUrl || details.documentUrl;
  if (!u) return null;
  try { return new URL(u).origin; } catch { return null; }
}

// ============ Privacy Intelligence（2.8） ============
// 只在 record 模式由 onBeforeRequest 调用；只读磁盘数据、只写 privacyFindings。
// 不碰 DNR / 白名单 / budget-manager。
function privacyEngineReady() {
  return typeof PrivacyEngine !== 'undefined' && PrivacyEngine &&
    typeof PrivacyEngine.classify === 'function' &&
    typeof PrivacyEngine.createIndex === 'function';
}

async function ensureConsentPolicies() {
  if (!consentPoliciesReady) {
    consentPoliciesReady = chrome.storage.local.get({
      [CONSENT_GUARD_ENABLED_KEY]: false,
      [CONSENT_DEFAULT_MODE_KEY]: 'ask',
      [CONSENT_POLICIES_KEY]: [],
    }).then(v => {
      consentGuardEnabled = v[CONSENT_GUARD_ENABLED_KEY] === true;
      consentDefaultMode = typeof ConsentPolicies !== 'undefined'
        ? ConsentPolicies.normalizeMode(v[CONSENT_DEFAULT_MODE_KEY])
        : 'ask';
      const result = typeof ConsentPolicies !== 'undefined'
        ? ConsentPolicies.validatePolicies(v[CONSENT_POLICIES_KEY])
        : { policies: [] };
      consentPolicies = Array.isArray(result.policies) ? result.policies : [];
      return consentPolicies;
    }).catch(e => {
      console.warn('[Domain Firewall] 读取同意策略失败，按空处理', e);
      consentPolicies = [];
      return consentPolicies;
    });
  }
  return consentPoliciesReady;
}

// 页面每次询问/建会话时重读一次，避免 service worker 错过 storage 变更后沿用旧策略。
async function refreshConsentPolicies() {
  try {
    const v = await chrome.storage.local.get({
      [CONSENT_GUARD_ENABLED_KEY]: false,
      [CONSENT_DEFAULT_MODE_KEY]: 'ask',
      [CONSENT_POLICIES_KEY]: [],
    });
    consentGuardEnabled = v[CONSENT_GUARD_ENABLED_KEY] === true;
    consentDefaultMode = typeof ConsentPolicies !== 'undefined'
      ? ConsentPolicies.normalizeMode(v[CONSENT_DEFAULT_MODE_KEY])
      : 'ask';
    const result = typeof ConsentPolicies !== 'undefined'
      ? ConsentPolicies.validatePolicies(v[CONSENT_POLICIES_KEY])
      : { policies: [] };
    consentPolicies = Array.isArray(result.policies) ? result.policies : [];
    consentPoliciesReady = Promise.resolve(consentPolicies);
  } catch (e) {
    console.warn('[Domain Firewall] 刷新同意策略失败，沿用当前缓存', e);
  }
  return consentPolicies;
}

function resolveConsentEntry(pageHost) {
  if (!consentGuardEnabled || typeof ConsentPolicies === 'undefined') return null;
  return ConsentPolicies.resolvePolicyEntry(pageHost, consentPolicies);
}

function resolveConsentMode(pageHost) {
  if (!consentGuardEnabled || typeof ConsentPolicies === 'undefined') return 'ask';
  const entry = resolveConsentEntry(pageHost);
  return entry ? ConsentPolicies.normalizeMode(entry.mode) : consentDefaultMode;
}

// ============ 弹窗"本页策略"（2.8.4）============
// 【信任边界】站点归属只按 tabId -> chrome.tabs.get(tabId) -> tab.url 推导。
// 消息里自称的 host / hostname 一律不采信（与 cosmetic-get / picker-add 同一条纪律）。
// 拿不到 http(s) 页面（chrome:// / edge:// / about: / 扩展页 / 无 url）就返回 bad_page 且不写存储。
async function consentHostFromTabId(tabId) {
  const n = Number(tabId);
  if (!Number.isInteger(n) || n < 0) return { ok: false, error: 'bad_tab' };
  let tab = null;
  try { tab = await chrome.tabs.get(n); } catch { return { ok: false, error: 'no_tab' }; }
  const raw = tab && typeof tab.url === 'string' ? tab.url : '';
  if (!raw) return { ok: false, error: 'bad_page' };
  let u = null;
  try { u = new URL(raw); } catch { return { ok: false, error: 'bad_page' }; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return { ok: false, error: 'bad_page' };
  const host = normalizeWhitelistEntry(u.hostname);
  if (!host) return { ok: false, error: 'bad_page' };
  return { ok: true, host, tabId: n };
}

// 生效策略快照。source：
//   site    = 该 host 有自己的条目
//   parent  = 命中了某个"含子域名"的父域条目（语义上仍是继承，不是本站自定义）
//   default = 没有条目，完全继承默认策略
function consentPolicySnapshot(host) {
  const list = Array.isArray(consentPolicies) ? consentPolicies : [];
  const exact = list.find((p) => p && p.host === host) || null;
  const inherited = exact ? null : ConsentPolicies.resolvePolicyEntry(host, list);
  const effective = exact || inherited;
  return {
    host,
    enabled: consentGuardEnabled === true,
    defaultMode: consentDefaultMode,
    source: exact ? 'site' : (inherited ? 'parent' : 'default'),
    mode: effective ? ConsentPolicies.normalizeMode(effective.mode) : consentDefaultMode,
    exactMode: exact ? ConsentPolicies.normalizeMode(exact.mode) : null,
    includeSubdomains: effective ? effective.includeSubdomains === true : false,
    ttlMs: effective ? (Number(effective.ttlMs) || null) : null,
    updatedAt: effective ? (Number(effective.updatedAt) || 0) : 0,
  };
}

async function handleConsentPolicyCurrent(msg) {
  const where = await consentHostFromTabId(msg.tabId);
  if (!where.ok) return { ok: false, error: where.error };
  if (typeof ConsentPolicies === 'undefined') return { ok: false, error: 'no_policy_api' };
  await refreshConsentPolicies();
  return { ok: true, tabId: where.tabId, ...consentPolicySnapshot(where.host) };
}

async function handleConsentPolicySet(msg) {
  const where = await consentHostFromTabId(msg.tabId);
  if (!where.ok) return { ok: false, error: where.error };
  if (typeof ConsentPolicies === 'undefined') return { ok: false, error: 'no_policy_api' };
  const mode = msg.mode;
  const clear = mode === '';
  if (!clear && !CONSENT_SETTABLE_MODES.includes(mode)) return { ok: false, error: 'bad_mode' };
  await refreshConsentPolicies();
  const existing = (consentPolicies || []).find((p) => p && p.host === where.host) || null;
  // "继承默认"且本来就没有本站条目时什么都不做，避免无意义的写入。
  if (clear && !existing) return { ok: true, tabId: where.tabId, ...consentPolicySnapshot(where.host) };
  let next;
  try {
    if (clear) {
      next = ConsentPolicies.removePolicy(consentPolicies, where.host);
    } else {
      // 只改档位：保留已有的"含子域名 / 会话时长"，避免弹窗一键改策略把范围重置掉。
      next = ConsentPolicies.upsertPolicy(consentPolicies, {
        host: where.host,
        mode,
        includeSubdomains: existing ? existing.includeSubdomains === true : false,
        ttlMs: existing ? existing.ttlMs : undefined,
      });
    }
  } catch (e) {
    return { ok: false, error: 'invalid_policy' };
  }
  const validated = ConsentPolicies.validatePolicies(next);
  if (!validated.ok) return { ok: false, error: 'invalid_policy', errors: validated.errors.slice(0, 3) };
  try {
    await chrome.storage.local.set({ [CONSENT_POLICIES_KEY]: validated.policies });
  } catch (e) {
    return { ok: false, error: 'write_failed' };
  }
  // 写穿缓存：不依赖 storage.onChanged 的时序，立即对后续 consent-session-start 生效。
  consentPolicies = validated.policies;
  consentPoliciesReady = Promise.resolve(consentPolicies);
  auditEvent({
    category: 'policy',
    action: 'consent_policy_set',
    result: clear ? 'cleared' : 'updated',
    site: where.host,
    host: where.host,
    reason: clear ? 'inherit_default' : String(mode),
    detail: { source: 'popup', tabId: where.tabId, total: validated.policies.length },
  });
  return { ok: true, tabId: where.tabId, ...consentPolicySnapshot(where.host) };
}

async function ensurePrivacyConfig() {
  if (!privacyConfigReady) {
    privacyConfigReady = chrome.storage.local.get({
      [PRIVACY_ENABLED_KEY]: false,
      [PRIVACY_SENSITIVITY_KEY]: 'L2',
    }).then(v => {
      privacyConfig = {
        enabled: v[PRIVACY_ENABLED_KEY] === true,
        sensitivity: privacyEngineReady()
          ? PrivacyEngine.normalizeSensitivity(v[PRIVACY_SENSITIVITY_KEY])
          : 'L2',
      };
      return privacyConfig;
    }).catch(e => {
      console.warn('[Domain Firewall] 读取隐私设置失败，按关闭处理', e);
      privacyConfig = { enabled: false, sensitivity: 'L2' };
      return privacyConfig;
    });
  }
  return privacyConfigReady;
}

// Privacy 的“同站”必须与防火墙一致（eTLD+1），不能只比主机名后缀。
// psl.js 在 background 顶层加载；Firefox 由 manifest.background.scripts 预载。
// 这里的兜底只应对漏打包 psl.js 的构建，正常构建不会走到。
function ensurePrivacyPsl() {
  if (typeof getRootDomain === 'function') return true;
  if (!CAN_IMPORT_SCRIPTS) return false;
  try { importScripts('psl.js'); } catch (e) {
    console.warn('[Domain Firewall] psl.js 加载失败，隐私同站判断退回主机名比较', e);
  }
  return typeof getRootDomain === 'function';
}

async function ensurePrivacyData() {
  if (!privacyEngineReady()) return null;
  ensurePrivacyPsl();
  if (privacyDataReady) return privacyDataReady;
  privacyDataReady = (async () => {
    try {
      const [tracker, vendor] = await Promise.all(PRIVACY_DATA_FILES.map(async (rel) => {
        const res = await fetch(chrome.runtime.getURL(rel));
        if (!res.ok) throw new Error(`${rel}: HTTP ${res.status}`);
        return res.json();
      }));
      if (!tracker || tracker.schemaVersion !== 1 || !Array.isArray(tracker.domains)) {
        throw new Error('tracker-domains.json schema invalid');
      }
      if (!vendor || vendor.schemaVersion !== 1 || !Array.isArray(vendor.vendors)) {
        throw new Error('vendor-domains.json schema invalid');
      }
      privacyIndex = PrivacyEngine.createIndex({
        trackerDomains: tracker.domains,
        vendors: vendor.vendors,
      });
      return privacyIndex;
    } catch (e) {
      console.warn('[Domain Firewall] 隐私数据加载失败，按空数据运行', e);
      privacyIndex = PrivacyEngine.createIndex({ trackerDomains: [], vendors: [] });
      return privacyIndex;
    }
  })();
  return privacyDataReady;
}

// 统一整理：过滤非法项 → 最新的在前 → 只留最新的 PRIVACY_MAX_FINDINGS 条。
function trimPrivacyFindings(list) {
  return (Array.isArray(list) ? list : [])
    .filter(isValidPrivacyFinding)
    .sort((a, b) => (b.lastSeenAt || 0) - (a.lastSeenAt || 0))
    .slice(0, PRIVACY_MAX_FINDINGS);
}

function isValidPrivacyFinding(f) {
  if (!f || typeof f !== 'object') return false;
  if (!privacyEngineReady()) return false;
  if (!PrivacyEngine.normalizeHost(f.pageHost) || !PrivacyEngine.normalizeHost(f.requestHost)) return false;
  // same_host 是 2.8 早期开发数据的兼容值；新数据统一写 same_site（eTLD+1）。
  if (!['known_tracker', 'declared_vendor', 'unknown_third_party', 'same_site', 'same_host'].includes(f.risk)) return false;
  if (!['high', 'medium', 'low'].includes(f.confidence)) return false;
  if (!Number.isInteger(f.count) || f.count < 1) return false;
  if (!Number.isFinite(f.firstSeenAt) || !Number.isFinite(f.lastSeenAt)) return false;
  if (!Array.isArray(f.signals) || !Array.isArray(f.resourceTypes)) return false;
  return true;
}

async function ensurePrivacyFindings() {
  if (!privacyFindingsReady) {
    privacyFindingsReady = chrome.storage.local.get({ [PRIVACY_FINDINGS_KEY]: [] }).then(v => {
      privacyFindings = trimPrivacyFindings(v[PRIVACY_FINDINGS_KEY]);
      return privacyFindings;
    }).catch(e => {
      console.warn('[Domain Firewall] 读取隐私发现失败，按空处理', e);
      privacyFindings = [];
      return privacyFindings;
    });
  }
  return privacyFindingsReady;
}

async function flushPrivacyFindings() {
  if (privacyFlushTimer) { clearTimeout(privacyFlushTimer); privacyFlushTimer = null; }
  if (!privacyFindings) return;
  try {
    await setInternal({ [PRIVACY_FINDINGS_KEY]: privacyFindings });
  } catch (e) {
    console.warn('[Domain Firewall] 保存隐私发现失败', e);
  }
}

function schedulePrivacyFlush() {
  if (privacyFlushTimer) return;
  privacyFlushTimer = setTimeout(() => {
    privacyFlushTimer = null;
    flushPrivacyFindings();
  }, PRIVACY_FLUSH_DELAY_MS);
}

async function privacyObserve(details) {
  if (!privacyConfig.enabled || !privacyEngineReady()) return;
  if (!details || details.type === 'main_frame' || details.tabId < 0) return;
  if (!/^https?:/i.test(String(details.url || ''))) return;
  const initiator = getInitiator(details);
  if (!initiator) return;
  let pageHost, requestHost;
  try {
    pageHost = new URL(initiator).hostname;
    requestHost = new URL(details.url).hostname;
  } catch { return; }
  const index = await ensurePrivacyData();
  if (!index) return;
  const finding = PrivacyEngine.classify({
    pageHost,
    requestHost,
    resourceType: details.type,
    method: details.method,
    at: details.timeStamp,
  }, index, privacyConfig.sensitivity);
  if (!finding) return;
  await ensurePrivacyFindings();
  if (!privacyFindings) return;
  const key = PrivacyEngine.findingKey(finding);
  const existingIndex = privacyFindings.findIndex(f => PrivacyEngine.findingKey(f) === key);
  if (existingIndex >= 0) {
    privacyFindings[existingIndex] = PrivacyEngine.mergeFinding(privacyFindings[existingIndex], finding);
  } else {
    privacyFindings.push(PrivacyEngine.mergeFinding(null, finding));
  }
  // 先按时间降序排序，再截掉尾部（最旧的）；顺序反过来会把最新的发现删掉。
  privacyFindings.sort((a, b) => (b.lastSeenAt || 0) - (a.lastSeenAt || 0));
  if (privacyFindings.length > PRIVACY_MAX_FINDINGS) privacyFindings.length = PRIVACY_MAX_FINDINGS;
  schedulePrivacyFlush();
}


// ============ 信任边界（2.7-B） ============
// 1) 消息形状白名单：每个 type 只认真实需要的字段/类型，形状不对直接 bad_message（无副作用）；
// 2) 存储形状校验：启动 / 按需把被写坏的 storage 修回安全形状，并记 boundary 审计；
// 3) 规则对账：动态规则与 storage 记录对不上时清孤儿、修记录，并记 maintenance 审计。
function isPlainObject(v) {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}
function isStr(v, min = 0, max = Infinity) {
  return typeof v === 'string' && v.length >= min && v.length <= max;
}
function isHttpUrlString(v) {
  if (!isStr(v, 1, 4096)) return false;
  try {
    const u = new URL(v);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch { return false; }
}
function normalizeRuleIdList(raw) {
  if (!Array.isArray(raw)) return [];
  return [...new Set(raw.filter(n => Number.isInteger(n) && n > 0))].slice(0, 2000);
}

const MEDIA_GRANT_STATES = new Set(['active', 'expired', 'revoked', 'failed']);
const MEDIA_GRANT_REASONS = new Set([
  'playlist_blocked', 'direct_media', 'limit_reached', 'failed', 'manual_grant',
  'manual_required', 'security_disabled', 'policy_changed',
]);

function validateStoredStateInternal(raw) {
  const patch = {};
  const remove = [];
  const repairs = {};
  const note = (key, n = 1) => { repairs[key] = (repairs[key] || 0) + n; };
  const changed = (key) => { note(key); };

  // mode
  if (raw.mode !== undefined && !['block', 'record', 'off'].includes(raw.mode)) {
    patch.mode = 'block'; changed('mode');
  }

  // whitelist：逐条 normalize，去重，丢弃非法项
  if (raw.whitelist !== undefined) {
    if (!Array.isArray(raw.whitelist)) {
      patch.whitelist = []; changed('whitelist');
    } else {
      const out = [];
      const seen = new Set();
      let dropped = 0;
      for (const item of raw.whitelist.slice(0, 5000)) {
        if (typeof item !== 'string') { dropped++; continue; }
        const d = normalizeWhitelistDomain(item);
        if (!d) { dropped++; continue; }
        if (seen.has(d)) { dropped++; continue; }
        seen.add(d); out.push(d);
      }
      if (dropped || stableValue(out) !== stableValue(raw.whitelist)) {
        patch.whitelist = out;
        note('whitelist', Math.max(1, dropped));
      }
    }
  }

  // enabledRulesets：只留已知规则集
  if (raw.enabledRulesets !== undefined) {
    if (!Array.isArray(raw.enabledRulesets)) {
      patch.enabledRulesets = ['easylist']; changed('enabledRulesets');
    } else {
      const out = [...new Set(raw.enabledRulesets.filter(x => typeof x === 'string' && RULESET_IDS.includes(x)))];
      if (stableValue(out) !== stableValue(raw.enabledRulesets)) {
        patch.enabledRulesets = out; changed('enabledRulesets');
      }
    }
  }

  // pickerRules
  if (raw.pickerRules !== undefined) {
    if (!Array.isArray(raw.pickerRules)) {
      patch.pickerRules = []; changed('pickerRules');
    } else {
      const out = [];
      let dropped = 0;
      for (const r of raw.pickerRules.slice(0, 5000)) {
        if (!isPlainObject(r) || !isStr(r.id, 1, 120)) { dropped++; continue; }
        const hostname = normalizeWhitelistEntry(r.hostname);
        if (!hostname || !isSafeSelectorText(r.selector)) { dropped++; continue; }
        const rec = {
          id: r.id,
          hostname,
          selector: r.selector,
          url: isHttpUrlString(r.url) ? r.url : null,
          dnrRuleIds: normalizeRuleIdList(r.dnrRuleIds),
          expiresAt: Number.isFinite(Number(r.expiresAt)) ? Number(r.expiresAt) : null,
          dnrExpired: r.dnrExpired === true,
          createdAt: Number.isFinite(Number(r.createdAt)) ? Number(r.createdAt) : Date.now(),
          active: r.active !== false,
        };
        if (stableValue(rec) !== stableValue(r)) { note('pickerRules'); }
        out.push(rec);
      }
      if (dropped) note('pickerRules', dropped);
      if (stableValue(out) !== stableValue(raw.pickerRules)) patch.pickerRules = out;
    }
  }

  // customRules
  if (raw.customRules !== undefined) {
    if (!Array.isArray(raw.customRules)) {
      patch.customRules = []; changed('customRules');
    } else {
      const out = [];
      let dropped = 0;
      for (const r of raw.customRules.slice(0, 20000)) {
        if (!isPlainObject(r) || !isStr(r.id, 1, 160) || !isStr(r.text, 1, 8192)) { dropped++; continue; }
        const rec = {
          id: r.id,
          batchId: isStr(r.batchId, 0, 160) ? r.batchId : '',
          text: r.text,
          dnrRuleIds: normalizeRuleIdList(r.dnrRuleIds),
          createdAt: Number.isFinite(Number(r.createdAt)) ? Number(r.createdAt) : Date.now(),
          active: r.active !== false,
          stale: r.stale === true,
        };
        if (stableValue(rec) !== stableValue(r)) note('customRules');
        out.push(rec);
      }
      if (dropped) note('customRules', dropped);
      if (stableValue(out) !== stableValue(raw.customRules)) patch.customRules = out;
    }
  }

  // customBatches
  if (raw.customBatches !== undefined) {
    if (!Array.isArray(raw.customBatches)) {
      patch.customBatches = []; changed('customBatches');
    } else {
      const out = [];
      let dropped = 0;
      for (const b of raw.customBatches.slice(0, 2000)) {
        if (!isPlainObject(b) || !isStr(b.id, 1, 160)) { dropped++; continue; }
        const num = (v) => Number.isFinite(Number(v)) ? Math.max(0, Number(v)) : 0;
        const rec = {
          id: b.id,
          createdAt: num(b.createdAt),
          totalLines: num(b.totalLines),
          succeeded: num(b.succeeded),
          conversionFailed: num(b.conversionFailed),
          budgetRejected: num(b.budgetRejected),
          deduped: num(b.deduped),
          atomic: b.atomic === true,
          failures: Array.isArray(b.failures) ? b.failures.slice(0, 500) : [],
          dedupedLines: Array.isArray(b.dedupedLines) ? b.dedupedLines.slice(0, 500) : [],
        };
        if (stableValue(rec) !== stableValue(b)) note('customBatches');
        out.push(rec);
      }
      if (dropped) note('customBatches', dropped);
      if (stableValue(out) !== stableValue(raw.customBatches)) patch.customBatches = out;
    }
  }

  // mediaGrants：非法条目丢弃，active 但没有规则 ID 的置 revoked；按条数上限保留最新
  if (raw.mediaGrants !== undefined) {
    if (!Array.isArray(raw.mediaGrants)) {
      patch.mediaGrants = []; changed('mediaGrants');
    } else {
      const out = [];
      let dropped = 0;
      for (const g of raw.mediaGrants.slice(0, 2000)) {
        if (!isPlainObject(g) || !isStr(g.id, 1, 160)) { dropped++; continue; }
        const host = normalizeWhitelistEntry(g.host);
        if (!host) { dropped++; continue; }
        const state = MEDIA_GRANT_STATES.has(g.state) ? g.state : 'revoked';
        const ruleId = Number.isInteger(g.ruleId) && g.ruleId > 0 ? g.ruleId : null;
        const rec = {
          id: g.id,
          host,
          initiatorHost: normalizeWhitelistEntry(g.initiatorHost) || '',
          reasonCode: MEDIA_GRANT_REASONS.has(g.reasonCode) ? g.reasonCode : 'failed',
          ruleId,
          createdAt: Number.isFinite(Number(g.createdAt)) ? Number(g.createdAt) : Date.now(),
          expiresAt: Number.isFinite(Number(g.expiresAt)) ? Number(g.expiresAt) : 0,
          state: state === 'active' && !ruleId ? 'revoked' : state,
          holders: Array.isArray(g.holders)
            ? [...new Set(g.holders.filter(n => Number.isInteger(n) && n >= 0))].slice(0, 200)
            : [],
          present: ruleId != null && g.present === true,
          kind: g.kind === 'manual' ? 'manual' : 'auto',
          limit: Number.isFinite(Number(g.limit)) ? Number(g.limit) : null,
          policyLevel: SECURITY_LEVELS.includes(g.policyLevel) ? g.policyLevel : null,
          endedAt: Number.isFinite(Number(g.endedAt)) ? Number(g.endedAt) : null,
        };
        if (rec.state !== 'active') { rec.holders = []; rec.present = false; }
        if (stableValue(rec) !== stableValue(g)) note('mediaGrants');
        out.push(rec);
      }
      if (dropped) note('mediaGrants', dropped);
      out.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
      const capped = out.slice(0, 200);
      if (capped.length !== out.length) note('mediaGrants', out.length - capped.length);
      if (stableValue(capped) !== stableValue(raw.mediaGrants)) patch.mediaGrants = capped;
    }
  }

  // logs：只做形状/容量层的修剪（内容校验留给写入端）
  if (raw.logs !== undefined) {
    if (!Array.isArray(raw.logs)) {
      patch.logs = []; changed('logs');
    } else {
      const out = raw.logs.filter(isPlainObject).slice(-MAX_LOGS);
      if (stableValue(out) !== stableValue(raw.logs)) patch.logs = out;
    }
  }

  // 数值/布尔/枚举类设置
  if (raw.transientTtlMs !== undefined) {
    const n = Number(raw.transientTtlMs);
    if (!Number.isFinite(n)) remove.push('transientTtlMs');
    else if (n < TRANSIENT_TTL_MIN_MS || n > TRANSIENT_TTL_MAX_MS) {
      patch.transientTtlMs = Math.max(TRANSIENT_TTL_MIN_MS, Math.min(TRANSIENT_TTL_MAX_MS, n));
      changed('transientTtlMs');
    }
  }
  if (raw.mediaGrantTtlMs !== undefined) {
    const n = clampMediaTtlOverride(raw.mediaGrantTtlMs);
    if (n == null) remove.push('mediaGrantTtlMs');
    else if (n !== Number(raw.mediaGrantTtlMs)) {
      patch.mediaGrantTtlMs = n; changed('mediaGrantTtlMs');
    }
  }
  if (raw.securityLevel !== undefined && !SECURITY_LEVELS.includes(raw.securityLevel)) {
    patch.securityLevel = DEFAULT_SECURITY_LEVEL; changed('securityLevel');
  }
  for (const key of ['securityEnabled', 'streamingGateEnabled', 'advancedMode', 'recordRequestBody', 'redactUrl']) {
    if (raw[key] !== undefined && typeof raw[key] !== 'boolean') remove.push(key);
  }
  if (raw.budgetConfig !== undefined && raw.budgetConfig !== null) {
    if (!isPlainObject(raw.budgetConfig)) remove.push('budgetConfig');
    else {
      const normalized = normalizeBudgetConfig(raw.budgetConfig);
      if (stableValue(normalized) !== stableValue(raw.budgetConfig)) {
        patch.budgetConfig = normalized; changed('budgetConfig');
      }
    }
  }
  if (raw.auditEvents !== undefined) {
    if (!Array.isArray(raw.auditEvents)) {
      patch.auditEvents = []; changed('auditEvents');
    } else {
      const out = raw.auditEvents.filter(isAuditEvent).slice(-AUDIT_MAX_EVENTS);
      if (stableValue(out) !== stableValue(raw.auditEvents)) patch.auditEvents = out;
    }
  }
  if (raw.dfSchemaVersion !== undefined && !isStr(raw.dfSchemaVersion, 0, 40)) {
    remove.push('dfSchemaVersion');
  }

  return { patch, remove, repairs };
}

let storageValidationInFlight = null;
function validateStoredState() {
  if (storageValidationInFlight) return storageValidationInFlight;
  storageValidationInFlight = (async () => {
    try {
      const raw = await chrome.storage.local.get([
        'mode', 'whitelist', 'enabledRulesets', 'pickerRules', 'customRules', 'customBatches',
        'mediaGrants', 'logs', 'transientTtlMs', 'mediaGrantTtlMs', 'securityEnabled', 'securityLevel',
        'streamingGateEnabled', 'advancedMode', 'recordRequestBody', 'redactUrl', 'budgetConfig',
        'auditEvents', 'dfSchemaVersion',
      ]);
      const { patch, remove, repairs } = validateStoredStateInternal(raw);
      if (Object.keys(patch).length) await setInternal(patch);
      // 修复写入属于内部写入，不会触发缓存替换；这里手动同步，免得下一次保存把旧数据写回去。
      if (Array.isArray(patch.mediaGrants)) mediaGrantsCache = patch.mediaGrants;
      if (Array.isArray(patch.auditEvents)) auditCache = patch.auditEvents;
      if (remove.length) {
        try { await removeInternal(remove); } catch (e) {
          console.warn('[Domain Firewall] 移除非法设置失败', e);
        }
      }
      const keys = Object.keys(repairs);
      if (keys.length || remove.length) {
        auditEvent({
          category: 'boundary',
          action: 'storage_repaired',
          result: 'repaired',
          detail: { keys, counts: repairs, removed: remove },
        });
      }
      return { ok: true, repaired: repairs, removed: remove, changed: Object.keys(patch).length };
    } catch (e) {
      console.warn('[Domain Firewall] 存储形状校验失败', e);
      return { ok: false, reason: String(e) };
    } finally {
      storageValidationInFlight = null;
    }
  })();
  return storageValidationInFlight;
}

// ---- 动态规则 ↔ storage 记录对账（清孤儿、修记录）----
let reconcileInFlight = null;
function reconcileRulesAndState(source = 'manual') {
  if (reconcileInFlight) return reconcileInFlight;
  reconcileInFlight = (async () => {
    try {
      await ensureMediaStateLoaded();
    } catch (e) {
      console.warn('[Domain Firewall] 对账前初始化媒体状态失败', e);
    }

    let dyn = [];
    try {
      dyn = await chrome.declarativeNetRequest.getDynamicRules();
    } catch (e) {
      return { ok: false, reason: 'get_dynamic_rules_failed', error: String(e) };
    }
    const dynIds = new Set(dyn.map(r => r.id));

    const pickerRules = await getPickerRules();
    const customRules = await getCustomRules();

    // 记录声明拥有的规则 ID
    const owned = { CORE: new Set([RULE_ID]), CUSTOM: new Set(), TRANSIENT: new Set() };
    for (const r of customRules) {
      for (const id of r.dnrRuleIds || []) if (Number.isInteger(id) && id > 0) owned.CUSTOM.add(id);
    }
    for (const r of pickerRules) {
      for (const id of r.dnrRuleIds || []) if (Number.isInteger(id) && id > 0) owned.TRANSIENT.add(id);
    }
    for (const g of mediaGrantsCache) {
      if (g && Number.isInteger(g.ruleId) && g.ruleId > 0) owned.TRANSIENT.add(g.ruleId);
    }
    for (const e of mediaRules.values()) {
      if (Number.isInteger(e.ruleId) && e.ruleId > 0) owned.TRANSIENT.add(e.ruleId);
    }

    // 记录侧：规则已不在的动态 ID 从记录里摘掉
    let repairedPicker = 0;
    for (const r of pickerRules) {
      const ids = Array.isArray(r.dnrRuleIds) ? r.dnrRuleIds : [];
      const alive = ids.filter(id => dynIds.has(id));
      if (alive.length !== ids.length) {
        r.dnrRuleIds = alive;
        if (!alive.length && r.expiresAt) r.dnrExpired = true;
        repairedPicker++;
      }
    }
    if (repairedPicker) await setPickerRules(pickerRules);

    let repairedCustom = 0;
    for (const r of customRules) {
      const ids = Array.isArray(r.dnrRuleIds) ? r.dnrRuleIds : [];
      const alive = ids.filter(id => dynIds.has(id));
      if (alive.length !== ids.length) {
        r.dnrRuleIds = alive;
        if (!alive.length) r.stale = true;
        repairedCustom++;
      }
    }
    if (repairedCustom) await setCustomRules(customRules);

    // 规则侧：按 ID 分段判断孤儿（CORE / CUSTOM / TRANSIENT；RESERVE 留给后续功能）
    const orphanCustom = [];
    const orphanTransient = [];
    for (const r of dyn) {
      const pool = inferPoolFromId(r.id);
      if (pool === 'CUSTOM' && !owned.CUSTOM.has(r.id)) orphanCustom.push(r.id);
      else if (pool === 'TRANSIENT' && !owned.TRANSIENT.has(r.id)) orphanTransient.push(r.id);
    }

    let releasedCustom = 0;
    let releasedTransient = 0;
    if (orphanCustom.length) {
      const res = await releaseIdsFromPool('CUSTOM', orphanCustom);
      if (res.ok) releasedCustom = orphanCustom.length;
      else console.warn('[Domain Firewall] 清理 CUSTOM 孤儿被拒绝:', res.reason);
    }
    if (orphanTransient.length) {
      const res = await releaseTransientIds(orphanTransient);
      if (res.ok) releasedTransient = orphanTransient.length;
      else console.warn('[Domain Firewall] 清理 TRANSIENT 孤儿被拒绝:', res.reason);
    }

    const result = {
      ok: true,
      dynamicTotal: dyn.length,
      orphanCustom: orphanCustom.length,
      orphanTransient: orphanTransient.length,
      releasedCustom,
      releasedTransient,
      repairedPicker,
      repairedCustom,
    };
    const touched = orphanCustom.length || orphanTransient.length ||
      repairedPicker || repairedCustom || releasedCustom || releasedTransient;
    if (touched || source !== 'startup') {
      auditEvent({
        category: 'maintenance',
        action: 'reconcile',
        result: touched ? 'repaired' : 'ok',
        detail: { source, ...result },
      });
    }
    return result;
  })().finally(() => { reconcileInFlight = null; });
  return reconcileInFlight;
}

// ---- 消息形状白名单 ----
// 选择器会被内容脚本拼进 CSS：含 { } ; 注释符、尖括号或控制字符的值不可能是合法的单个选择器，直接拒绝。
function isSafeSelectorText(s) {
  return isStr(s, 1, 2048) && !/[{};<\u0000-\u001f]|\/\*|\*\//.test(s);
}

function validateMessageShape(type, msg) {
  switch (type) {
    case 'picker-add':
      return isSafeSelectorText(msg.selector) && (msg.url == null || isHttpUrlString(msg.url))
        ? null : 'selector_or_url';
    case 'picker-remove':
      return isStr(msg.id, 1, 200) ? null : 'id';
    case 'picker-toggle':
      return isStr(msg.id, 1, 200) && typeof msg.active === 'boolean' ? null : 'id_or_active';
    case 'consent-session-start':
      if (msg.attempt !== undefined &&
          (!Number.isInteger(msg.attempt) || msg.attempt < 1 || msg.attempt > 10)) return 'attempt';
      return null;
    case 'consent-session-verify':
      if (!isStr(msg.id, 1, 200)) return 'id';
      if (msg.state !== 'confirmed' && msg.state !== 'unconfirmed') return 'state';
      if (msg.evidence !== undefined && !isStr(msg.evidence, 1, 40)) return 'evidence';
      if (msg.attempt !== undefined &&
          (!Number.isInteger(msg.attempt) || msg.attempt < 1 || msg.attempt > 10)) return 'attempt';
      return null;
    case 'consent-policy-current':
    case 'consent-policy-set': {
      if (!Number.isInteger(msg.tabId) || msg.tabId < 0) return 'tabId';
      if (msg.type === 'consent-policy-set' && msg.mode !== '' &&
          !CONSENT_SETTABLE_MODES.includes(msg.mode)) return 'mode';
      return null;
    }
    case 'picker-list':
    case 'picker-config':
    case 'cosmetic-get':
    case 'budget-snapshot':
    case 'sweep-now':
    case 'media-grants-list':
    case 'media-grants-clear':
    case 'custom-list':
    case 'batch-progress-get':
    case 'batch-progress-discard':
    case 'reconcile-now':
    case 'validate-storage':
    case 'security-policy':
    case 'consent-policy-get':
    case 'consent-session-list':
    case 'consent-history-list':
    case 'audit-clear':
      return null;
    case 'media-session':
      return ['start', 'stop', 'heartbeat', 'ended', 'unload'].includes(msg.phase) ? null : 'phase';
    case 'media-hints':
      // 2.8.4 回归修复：hosts 缺省 / 空数组都放行。
      // "必须传数组"会把"没开会话时的 hints"和"不带 hosts 的调用方"判成消息非法，
      // 但正确语义是让 handler 走 count:0 / ignored:true 分支，而不是 bad_message。
      // 只有真的带了 hosts 才校验形状（数组、<=20 项、每项 1..253 字符串）。
      if (msg.hosts === undefined || msg.hosts === null) return null;
      return Array.isArray(msg.hosts) && msg.hosts.length <= 20 &&
        msg.hosts.every(h => isStr(h, 1, 253)) ? null : 'hosts';
    case 'media-tab-interaction':
    case 'media-tab-activated':
      return null;
    case 'media-grants-revoke': {
      const hasAll = msg.all === true;
      const hasGrant = isStr(msg.grantId, 1, 200);
      const tabNum = Number(msg.tabId);
      const hasTab = msg.tabId !== undefined && msg.tabId !== null && msg.tabId !== '' &&
        Number.isInteger(tabNum) && tabNum > 0;
      return (Number(hasAll) + Number(hasGrant) + Number(hasTab) === 1) ? null : 'one_selector';
    }
    case 'media-offer-clear':
      if (msg.tabId === undefined) return null;
      return Number.isInteger(Number(msg.tabId)) && Number(msg.tabId) >= 0 ? null : 'tabId';
    case 'manual-grant': {
      const tabNum = Number(msg.tabId);
      return isStr(msg.host, 1, 253) && Number.isInteger(tabNum) && tabNum > 0 ? null : 'host_or_tab';
    }
    case 'consent-session-end':
      return isStr(msg.id, 1, 200) ? null : 'id';
    case 'custom-add-batch':
    case 'custom-add':
      return isStr(msg.text, 1, 2000000) &&
        (msg.atomic === undefined || typeof msg.atomic === 'boolean') ? null : 'text_or_atomic';
    case 'custom-remove':
      return isStr(msg.id, 1, 200) ? null : 'id';
    case 'custom-remove-batch':
      return isStr(msg.batchId, 1, 200) ? null : 'batchId';
    default:
      return 'unknown_type';
  }
}

// ============ 流媒体临时放行（Streaming Gate MVP） ============
    // 【队列纪律】严禁在 dnrQueue 任务内部调用 releaseTransientIds / releaseIdsFromPool /
    // applyPickerDnrRule / sweepExpiredTransientRules / scheduleRulesUpdate / applyMode。
    // 媒体放行使用独立的 mediaGrantQueue 串行化：
    //   - 纯撤销：mediaGrantQueue 内调用 releaseTransientIds（它在 dnrQueue 外排队）
    //   - 新增规则：mediaGrantQueue 内 await dnrQueue(...)，且内部只调用 admitAndApplyInternal
    const MEDIA_SESSION_KEY = 'mediaSessions';
    const MEDIA_GRANTS_KEY = 'mediaGrants';
    const MEDIA_OFFERS_KEY = 'mediaOffers';
    // 顶层页面真实互动记录：tabId -> Date.now()。只写 storage.session，关闭浏览器即清空。
    const MEDIA_TAB_ACTIVATION_KEY = 'tabActivation';
    const STREAMING_GATE_KEY = 'streamingGateEnabled';
    const MEDIA_GRANT_TTL_KEY = 'mediaGrantTtlMs';   // 仅 QA / 调试覆盖；设置页不再暴露
    const MEDIA_MAX_GRANTS = 200;
    const MEDIA_MAX_OFFERS = 20;
    const MEDIA_OFFER_TTL_MS = 10 * 60 * 1000;
    const MEDIA_OFFERS_SAVE_DELAY_MS = 1000;
    // > CORE(1) 才能生效，< 101 才不会压住高优先级广告规则。
    // 同优先级（2 vs 2）的实测结论见 .dsh-dev/experiments/dnr-priority.md。
    const MEDIA_RULE_PRIORITY = 2;
    const MEDIA_SESSION_SAVE_DELAY_MS = 2000;
    const MEDIA_GRANTS_SAVE_DELAY_MS = 2000;

    const MEDIA_URL_RE = /(\.m3u8|\.mpd|\.ts|\.m4s|\.mp4|\.m4a|\.aac)(\?|#|$)/i;
    const MEDIA_PLAYLIST_RE = /\.(m3u8|mpd)(\?|#|$)/i;
    const MEDIA_REASON_TEXT = Object.freeze({
      playlist_blocked: '播放器要的播放清单被拦住了，已临时放行',
      direct_media: '播放器直接要的媒体文件被拦住了，已临时放行',
      limit_reached: '本标签页已放行到当前档位的域名上限，这个域名没有放行',
      failed: '放行失败：无法确定发起页面或媒体域名',
      manual_required: '封闭档位不自动放行；可在弹窗里手动临时放行 1 分钟',
      manual_grant: '手动临时放行（1 分钟，单次）',
      security_disabled: '安全策略已关闭，不自动放行',
      policy_changed: '安全档位变更，旧放行已收回',
    });

    let streamingGateEnabled = null;   // null = 尚未读取；false 在同步预筛里直接短路
    let mediaGrantsCache = [];
    let mediaStateInitPromise = null;
    let mediaSessionSaveTimer = null;
    let mediaGrantsSaveTimer = null;
    let mediaGrantsDirty = false;

    // tabId -> { frames:Set<number>, grantedHosts:Set<string>, hintHosts:Set<string>, lastActivityAt, createdAt }
    const mediaSessions = new Map();
    // `${initiatorHost}|${requestHost}` -> { ruleId, holders:Set<number>, grantId, createdAt, expiresAt }
    const mediaRules = new Map();
    const mediaGrantQueue = makeQueue();
    // tabId -> { host, initiatorHost, reason, at }：封闭档位/上限被拦时留给弹窗的"手动放行"入口
    const mediaOffers = new Map();
    let mediaOffersSaveTimer = null;
    let mediaOffersDirty = false;

    async function ensureStreamingConfig() {
      await ensureSecurityConfig();
      if (streamingGateEnabled !== null) return;
      try {
        const v = await chrome.storage.local.get({
          [STREAMING_GATE_KEY]: true,
          [MEDIA_GRANT_TTL_KEY]: null,
        });
        streamingGateEnabled = v[STREAMING_GATE_KEY] !== false;
        mediaTtlOverrideMs = clampMediaTtlOverride(v[MEDIA_GRANT_TTL_KEY]);
      } catch (e) {
        // 读取失败按关闭处理（失败关闭）
        streamingGateEnabled = false;
        mediaTtlOverrideMs = null;
      }
    }

    function serializeMediaOffers() {
      const out = {};
      const now = Date.now();
      for (const [tabId, offer] of mediaOffers) {
        if (!offer || now - Number(offer.at || 0) > MEDIA_OFFER_TTL_MS) continue;
        out[String(tabId)] = {
          host: offer.host,
          initiatorHost: offer.initiatorHost || '',
          reason: offer.reason || 'manual_required',
          at: Number(offer.at) || now,
        };
      }
      return out;
    }

    async function persistMediaOffersNow() {
      if (mediaOffersSaveTimer) {
        clearTimeout(mediaOffersSaveTimer);
        mediaOffersSaveTimer = null;
      }
      mediaOffersDirty = false;
      try {
        await chrome.storage.session.set({ [MEDIA_OFFERS_KEY]: serializeMediaOffers() });
      } catch (e) {
        console.warn('[Domain Firewall] 保存 mediaOffers 失败', e);
      }
    }

    function scheduleMediaOffersPersist() {
      mediaOffersDirty = true;
      if (mediaOffersSaveTimer) return;
      mediaOffersSaveTimer = setTimeout(() => {
        mediaOffersSaveTimer = null;
        if (mediaOffersDirty) persistMediaOffersNow();
      }, MEDIA_OFFERS_SAVE_DELAY_MS);
    }

    async function loadMediaOffersFromStorage() {
      let raw = {};
      try {
        const v = await chrome.storage.session.get({ [MEDIA_OFFERS_KEY]: {} });
        raw = v[MEDIA_OFFERS_KEY] || {};
      } catch { raw = {}; }
      const now = Date.now();
      for (const [key, value] of Object.entries(raw)) {
        const tabId = Number(key);
        if (!Number.isInteger(tabId) || tabId < 0 || !value || typeof value !== 'object') continue;
        const host = normalizeWhitelistEntry(value.host);
        const at = Number(value.at);
        if (!host || !Number.isFinite(at) || now - at > MEDIA_OFFER_TTL_MS) continue;
        if (!mediaOffers.has(tabId)) {
          mediaOffers.set(tabId, {
            host,
            initiatorHost: normalizeWhitelistEntry(value.initiatorHost) || '',
            reason: MEDIA_GRANT_REASONS.has(value.reason) ? value.reason : 'manual_required',
            at,
          });
        }
      }
    }

    function recordMediaOffer({ tabId, host, initiatorHost, reason = 'manual_required' }) {
      if (!Number.isInteger(tabId) || tabId < 0) return false;
      const prev = mediaOffers.get(tabId);
      const now = Date.now();
      if (prev && prev.host === host && now - Number(prev.at || 0) < 5000) return true;
      mediaOffers.delete(tabId);
      mediaOffers.set(tabId, {
        host,
        initiatorHost: initiatorHost || '',
        reason: MEDIA_GRANT_REASONS.has(reason) ? reason : 'manual_required',
        at: now,
      });
      while (mediaOffers.size > MEDIA_MAX_OFFERS) {
        const first = mediaOffers.keys().next().value;
        mediaOffers.delete(first);
      }
      scheduleMediaOffersPersist();
      auditEvent({
        category: 'grant',
        action: 'grant_offer',
        site: initiatorHost || '',
        host,
        reason,
        detail: { tabId },
      });
      return true;
    }

    function clearMediaOffer(tabId) {
      const had = mediaOffers.delete(tabId);
      if (had) scheduleMediaOffersPersist();
      return had;
    }

    function hostFromOrigin(raw) {
      if (!raw) return null;
      try {
        const u = new URL(raw);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
        return normalizeWhitelistEntry(u.hostname);
      } catch { return null; }
    }

    function hostFromRequestUrl(raw) {
      try {
        const u = new URL(raw);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
        return normalizeWhitelistEntry(u.hostname);
      } catch { return null; }
    }

    function mediaRuleKey(initiatorHost, requestHost) {
      return initiatorHost + '|' + requestHost;
    }

    function newMediaGrantId() {
      return 'mg_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8);
    }

    async function loadMediaGrantsFromStorage() {
      const v = await chrome.storage.local.get({ [MEDIA_GRANTS_KEY]: [] });
      mediaGrantsCache = Array.isArray(v[MEDIA_GRANTS_KEY]) ? v[MEDIA_GRANTS_KEY] : [];
      return mediaGrantsCache;
    }

    async function persistMediaGrantsNow() {
      if (mediaGrantsSaveTimer) {
        clearTimeout(mediaGrantsSaveTimer);
        mediaGrantsSaveTimer = null;
      }
      mediaGrantsDirty = false;
      await setInternal({ [MEDIA_GRANTS_KEY]: mediaGrantsCache });
      scheduleExpiryAlarm();
    }

    function scheduleMediaGrantsPersist() {
      mediaGrantsDirty = true;
      if (mediaGrantsSaveTimer) return;
      mediaGrantsSaveTimer = setTimeout(() => {
        mediaGrantsSaveTimer = null;
        if (!mediaGrantsDirty) return;
        persistMediaGrantsNow().catch(e => console.warn('[Domain Firewall] 保存 mediaGrants 失败', e));
      }, MEDIA_GRANTS_SAVE_DELAY_MS);
    }

    function serializeMediaSessions() {
      const out = {};
      for (const [tabId, s] of mediaSessions) {
        out[String(tabId)] = {
          frames: [...s.frames],
          grantedHosts: [...s.grantedHosts],
          hintHosts: [...s.hintHosts],
          lastActivityAt: s.lastActivityAt,
          createdAt: s.createdAt,
        };
      }
      return out;
    }

    async function flushMediaSessionsNow() {
      if (mediaSessionSaveTimer) {
        clearTimeout(mediaSessionSaveTimer);
        mediaSessionSaveTimer = null;
      }
      try {
        await chrome.storage.session.set({ [MEDIA_SESSION_KEY]: serializeMediaSessions() });
      } catch (e) {
        console.warn('[Domain Firewall] 保存 mediaSessions 失败', e);
      }
    }

    function scheduleMediaSessionsSave() {
      if (mediaSessionSaveTimer) return;
      mediaSessionSaveTimer = setTimeout(() => {
        mediaSessionSaveTimer = null;
        flushMediaSessionsNow();
      }, MEDIA_SESSION_SAVE_DELAY_MS);
    }

    async function loadMediaSessionsFromStorage() {
      let raw = {};
      try {
        const v = await chrome.storage.session.get({ [MEDIA_SESSION_KEY]: {} });
        raw = v[MEDIA_SESSION_KEY] || {};
      } catch (e) {
        raw = {};
      }
      // 不要 mediaSessions.clear()：initMediaState 可能与刚到达的 media-session / media-hints
      // 并发，内存里更新的会话必须保留；storage 里的旧会话做并集合并。
      for (const [key, value] of Object.entries(raw)) {
        const tabId = Number(key);
        if (!Number.isInteger(tabId) || tabId < 0 || !value || typeof value !== 'object') continue;
        const incoming = {
          frames: new Set(Array.isArray(value.frames) ? value.frames.filter(Number.isInteger) : []),
          grantedHosts: new Set(Array.isArray(value.grantedHosts) ? value.grantedHosts.filter(x => typeof x === 'string') : []),
          hintHosts: new Set(Array.isArray(value.hintHosts) ? value.hintHosts.filter(x => typeof x === 'string') : []),
          lastActivityAt: Number(value.lastActivityAt) || Date.now(),
          createdAt: Number(value.createdAt) || Date.now(),
        };
        const existing = mediaSessions.get(tabId);
        if (!existing) {
          mediaSessions.set(tabId, incoming);
          continue;
        }
        for (const f of incoming.frames) existing.frames.add(f);
        for (const h of incoming.grantedHosts) existing.grantedHosts.add(h);
        for (const h of incoming.hintHosts) existing.hintHosts.add(h);
        existing.lastActivityAt = Math.max(existing.lastActivityAt, incoming.lastActivityAt);
        existing.createdAt = Math.min(existing.createdAt, incoming.createdAt);
      }
    }

    /**
     * 释放一批媒体规则。调用方必须保证不在 dnrQueue 内（本函数会进 dnrQueue）。
     * 成功后才从 mediaRules 删除并把审计置为终态；失败则保留，等 sweep / 启动对账重试。
     */
    async function releaseMediaRuleEntries(entries, terminalState = 'revoked') {
      const list = (entries || []).filter(Boolean);
      const ids = [...new Set(list.map(e => e.ruleId).filter(n => Number.isInteger(n) && n > 0))];
      if (!ids.length) return { ok: true };
      let res;
      try {
        res = await releaseTransientIds(ids);
      } catch (e) {
        return { ok: false, reason: String(e) };
      }
      if (!res || !res.ok) return { ok: false, reason: (res && res.reason) || 'release_failed' };
      for (const entry of list) {
        mediaRules.delete(entry.key);
        const g = mediaGrantsCache.find(x => x && x.id === entry.grantId);
        if (g) {
          g.state = terminalState;
          g.present = false;
          g.holders = [];
          g.endedAt = Date.now();   // 终态记下真实结束时刻，避免 UI 显示"未来的到期时间"
        }
      }
      return { ok: true };
    }

    async function revokeTabFromMediaRulesInternal(tabId, terminalState = 'revoked') {
      const toRelease = [];
      const now = Date.now();
      for (const [key, entry] of [...mediaRules]) {
        if (!entry.holders.has(tabId)) continue;
        entry.holders.delete(tabId);
        const g = mediaGrantsCache.find(x => x && x.id === entry.grantId);
        if (g) {
          g.holders = [...entry.holders].sort((a, b) => a - b);
          g.present = true;
          if (g.state !== 'active') g.state = 'active';
          // 手动放行是"1 分钟单次"：不随其它标签页的触摸/心跳顺延。
          if (g.kind !== 'manual') g.expiresAt = now + effectiveMediaTtlMs();
        }
        if (!entry.holders.size) {
          toRelease.push({ key, ruleId: entry.ruleId, grantId: entry.grantId });
        }
      }
      if (toRelease.length) {
        await releaseMediaRuleEntries(toRelease, terminalState);
      }
      try { await persistMediaGrantsNow(); } catch (e) {
        console.warn('[Domain Firewall] 保存撤销后的 mediaGrants 失败', e);
      }
    }

    async function revokeGrantByIdInternal(grantId) {
      const grant = mediaGrantsCache.find(g => g && g.id === grantId);
      if (!grant) return { ok: false, reason: 'not_found' };
      const entryKey = [...mediaRules.entries()].find(([, e]) => e.grantId === grantId);
      if (entryKey) {
        const [key, entry] = entryKey;
        const res = await releaseMediaRuleEntries([{ key, ...entry }], 'revoked');
        if (!res.ok) return res;
      } else if (Number.isInteger(grant.ruleId)) {
        try {
          const res = await releaseTransientIds([grant.ruleId]);
          if (!res.ok) return { ok: false, reason: res.reason || 'release_failed' };
        } catch (e) {
          return { ok: false, reason: String(e) };
        }
      }
      grant.state = 'revoked';
      grant.present = false;
      grant.holders = [];
      grant.endedAt = Date.now();
      for (const session of mediaSessions.values()) session.grantedHosts.delete(grant.host);
      await persistMediaGrantsNow();
      scheduleMediaSessionsSave();
      return { ok: true };
    }

    async function revokeAllMediaRulesInternal(terminalState = 'revoked') {
      const ids = new Set();
      for (const entry of mediaRules.values()) {
        if (Number.isInteger(entry.ruleId)) ids.add(entry.ruleId);
      }
      for (const g of mediaGrantsCache) {
        if (g && g.state === 'active' && Number.isInteger(g.ruleId)) ids.add(g.ruleId);
      }
      let releaseOk = true;
      if (ids.size) {
        try {
          const res = await releaseTransientIds([...ids]);
          releaseOk = !!(res && res.ok);
          if (!releaseOk) console.warn('[Domain Firewall] 撤销全部媒体规则失败:', res && res.reason);
        } catch (e) {
          releaseOk = false;
          console.warn('[Domain Firewall] 撤销全部媒体规则异常', e);
        }
      }
      mediaRules.clear();
      for (const g of mediaGrantsCache) {
        if (g && g.state === 'active') {
          g.state = terminalState;
          g.present = false;
          g.holders = [];
          g.endedAt = Date.now();
        }
      }
      mediaSessions.clear();
      mediaOffers.clear();
      scheduleMediaOffersPersist();
      await persistMediaGrantsNow().catch(e => console.warn('[Domain Firewall] 保存清场后的 mediaGrants 失败', e));
      await flushMediaSessionsNow();
      return { ok: releaseOk };
    }

    // 手动放行 = 单域名 1 分钟单次：先收掉这个标签页已有的手动规则，再放行被拦的 host。
    async function revokeManualGrantsForTabInternal(tabId) {
      const entries = [];
      for (const [key, entry] of [...mediaRules]) {
        const g = mediaGrantsCache.find(x => x && x.id === entry.grantId);
        if (g && g.kind === 'manual' && entry.holders.has(tabId)) {
          entries.push({ key, ruleId: entry.ruleId, grantId: entry.grantId });
        }
      }
      if (entries.length) await releaseMediaRuleEntries(entries, 'revoked');
    }

    async function handleManualGrant(msg) {
      await ensureStreamingConfig();
      await ensureMediaStateLoaded();
      if (!securityEnabled || !securityPolicy.manualAllowed) {
        return { ok: false, error: 'security_disabled' };
      }
      const tabId = Number(msg.tabId);
      if (!Number.isInteger(tabId) || tabId < 0) return { ok: false, error: 'no_tab' };
      const host = normalizeWhitelistEntry(msg.host);
      if (!host) return { ok: false, error: 'bad_host' };

      let tab = null;
      try { tab = await chrome.tabs.get(tabId); } catch { return { ok: false, error: 'no_tab' }; }
      const initiatorHost = hostFromOrigin(tab && tab.url);
      if (!initiatorHost) return { ok: false, error: 'bad_page' };

      // 只允许放行"后台真的记录过、且被拦下"的域名，避免弹窗被改成任意域名放行器。
      const offer = mediaOffers.get(tabId);
      if (!offer || offer.host !== host) return { ok: false, error: 'no_offer' };

      if (!mediaSessions.has(tabId)) {
        const now = Date.now();
        mediaSessions.set(tabId, {
          frames: new Set([0]), grantedHosts: new Set(), hintHosts: new Set(),
          lastActivityAt: now, createdAt: now,
        });
      }

      let result = { ok: false, reason: 'failed' };
      await mediaGrantQueue(async () => {
        await revokeManualGrantsForTabInternal(tabId);
        result = await grantMediaHostInternal({
          tabId, initiatorHost, requestHost: host,
          reasonCode: 'manual_grant', kind: 'manual',
          ttlMs: securityPolicy.manualTtlMs,
        });
        if (result.ok) {
          clearMediaOffer(tabId);
          await persistMediaGrantsNow().catch(() => {});
          scheduleMediaSessionsSave();
        }
      });
      if (!result.ok) return { ok: false, error: result.reason || 'failed' };
      return { ok: true, grant: result.grant, ttlMs: securityPolicy.manualTtlMs, level: securityLevel };
    }

    function handleMediaOfferClear(msg) {
      const tabId = msg.tabId === undefined ? null : Number(msg.tabId);
      if (tabId == null) return { ok: true, cleared: false };
      const had = clearMediaOffer(tabId);
      if (had) {
        auditEvent({ category: 'grant', action: 'grant_offer_ignored', detail: { tabId } });
      }
      return { ok: true, cleared: had };
    }

    /**
     * 启动 / SW 唤醒后的对账：
     * - storage.session（浏览器重启清空）与 storage.local 审计、DNR 实际规则三者对齐；
     * - 删除没有审计归属的 TRANSIENT allow 规则（孤儿）；
     * - active 但规则已不存在的审计置 revoked；没有存活会话的 holders 剔除。
     */
    async function initMediaState() {
      await ensureStreamingConfig();

      let dyn = [];
      try {
        await loadMediaSessionsFromStorage();
        await loadMediaGrantsFromStorage();
        await loadMediaOffersFromStorage();
        dyn = await chrome.declarativeNetRequest.getDynamicRules();
      } catch (e) {
        console.error('[Domain Firewall] 初始化流媒体状态失败', e);
        return;
      }

      const dynById = new Map(dyn.map(r => [r.id, r]));
      const grantByRuleId = new Map();
      let changed = false;
      mediaRules.clear();

      for (const g of mediaGrantsCache) {
        if (!g || typeof g !== 'object') continue;
        const hasRule = Number.isInteger(g.ruleId) && dynById.has(g.ruleId);
        if (g.present !== hasRule) { g.present = hasRule; changed = true; }
        if (g.state === 'active' && !hasRule) {
          g.state = 'revoked';
          g.present = false;
          g.holders = [];
          changed = true;
        }
        if (g.state !== 'active' || !hasRule) continue;

        const rule = dynById.get(g.ruleId);
        const cond = (rule && rule.condition) || {};
        const initiatorHost = Array.isArray(cond.initiatorDomains) ? cond.initiatorDomains[0] : null;
        const requestHost = Array.isArray(cond.requestDomains) ? cond.requestDomains[0] : null;
        if (!initiatorHost || !requestHost) {
          g.state = 'revoked';
          g.present = false;
          g.holders = [];
          changed = true;
          continue;
        }
        const key = mediaRuleKey(initiatorHost, requestHost);
        if (mediaRules.has(key)) {
          // 同一 (initiator, request) 只允许一条规则；多出来的作为孤儿删掉
          g.state = 'revoked';
          g.holders = [];
          changed = true;
          continue;
        }
        const holders = (Array.isArray(g.holders) ? g.holders : []).filter(tabId =>
          Number.isInteger(tabId) && mediaSessions.has(tabId));
        if (holders.length !== (Array.isArray(g.holders) ? g.holders.length : 0)) {
          g.holders = holders;
          changed = true;
        }
        mediaRules.set(key, {
          ruleId: g.ruleId,
          holders: new Set(holders),
          grantId: g.id,
          createdAt: g.createdAt || Date.now(),
          expiresAt: g.expiresAt || 0,
        });
        grantByRuleId.set(g.ruleId, g);
      }

      // 没有任何存活标签页持有的审计规则：释放
      const zeroHolderEntries = [];
      for (const [key, entry] of [...mediaRules]) {
        if (!entry.holders.size) zeroHolderEntries.push({ key, ...entry });
      }
      if (zeroHolderEntries.length) {
        await releaseMediaRuleEntries(zeroHolderEntries, 'revoked');
        changed = true;
      }

      // 孤儿：TRANSIENT allow + requestDomains，但没有任何 active 审计拥有它
      const activeRuleIds = new Set([...mediaRules.values()].map(e => e.ruleId));
      const orphanIds = [];
      for (const r of dyn) {
        if (inferPoolFromId(r.id) !== 'TRANSIENT') continue;
        if (!r.action || r.action.type !== 'allow') continue;
        if (!r.condition || !Array.isArray(r.condition.requestDomains) || !r.condition.requestDomains.length) continue;
        if (!activeRuleIds.has(r.id)) orphanIds.push(r.id);
      }
      if (orphanIds.length) {
        try {
          const res = await releaseTransientIds([...new Set(orphanIds)]);
          if (res && res.ok) {
            console.log('[Domain Firewall] 已清理', orphanIds.length, '条无审计归属的媒体规则');
          } else {
            console.warn('[Domain Firewall] 清理媒体孤儿规则被拒绝:', res && res.reason);
          }
        } catch (e) {
          console.warn('[Domain Firewall] 清理媒体孤儿规则失败', e);
        }
      }

      if (streamingGateEnabled === false) {
        await revokeAllMediaRulesInternal('revoked');
        changed = true;
      }

      // 2.7：安全策略关闭 / 从 2.6 迁移过来时，旧放行的类型与时长都不再符合策略表，
      // 一律收回；播放器重试会按新档位重新建立（封闭档位则转成手动入口）。
      let migrationPending = false;
      try {
        const v = await chrome.storage.local.get({ [SECURITY_MIGRATION_FLAG]: false });
        migrationPending = v[SECURITY_MIGRATION_FLAG] === true;
      } catch { /* 读不到就不迁移 */ }
      if (!securityEnabled) {
        await revokeAllMediaRulesInternal('revoked');
        mediaOffers.clear();
        scheduleMediaOffersPersist();
        changed = true;
      } else if (migrationPending) {
        await revokeAllMediaRulesInternal('revoked');
        mediaOffers.clear();
        scheduleMediaOffersPersist();
        changed = true;
        auditEvent({
          category: 'maintenance',
          action: 'media_policy_migration_revoke',
          detail: { level: securityLevel, reason: 'schema_2.7' },
        });
      }
      if (migrationPending) {
        try { await chrome.storage.local.set({ [SECURITY_MIGRATION_FLAG]: false }); } catch { /* ignore */ }
      }

      if (changed) {
        await persistMediaGrantsNow().catch(e => console.warn('[Domain Firewall] 初始化后保存 mediaGrants 失败', e));
      }
      scheduleMediaSessionsSave();
    }

    function ensureMediaStateLoaded() {
      if (!mediaStateInitPromise) {
        mediaStateInitPromise = initMediaState().catch(e => {
          mediaStateInitPromise = null;
          throw e;
        });
      }
      return mediaStateInitPromise;
    }

    function touchMediaSession(tabId, frameId) {
      const now = Date.now();
      let s = mediaSessions.get(tabId);
      const created = !s;
      if (!s) {
        s = { frames: new Set(), grantedHosts: new Set(), hintHosts: new Set(), lastActivityAt: now, createdAt: now };
        mediaSessions.set(tabId, s);
      }
      if (Number.isInteger(frameId) && frameId >= 0) s.frames.add(frameId);
      s.lastActivityAt = now;
      for (const entry of mediaRules.values()) {
        if (!entry.holders.has(tabId)) continue;
        const g = mediaGrantsCache.find(x => x && x.id === entry.grantId);
        if (g && g.kind === 'manual') continue;
        entry.expiresAt = now + effectiveMediaTtlMs();
        if (g) {
          g.expiresAt = entry.expiresAt;
          mediaGrantsDirty = true;
        }
      }
      scheduleMediaSessionsSave();
      if (mediaGrantsDirty) scheduleMediaGrantsPersist();
      return { created };
    }

    async function ensureMediaGrantCapacityInternal() {
      while (mediaGrantsCache.length >= MEDIA_MAX_GRANTS) {
        const idx = mediaGrantsCache.findIndex(g => g && g.state !== 'active');
        if (idx < 0) return false;
        const old = mediaGrantsCache[idx];
        if (Number.isInteger(old.ruleId)) {
          let res;
          try { res = await releaseTransientIds([old.ruleId]); }
          catch (e) { return false; }
          // 释放失败就不淘汰（沿用拾取记录的约定，避免孤儿）
          if (!res || !res.ok) return false;
        }
        mediaGrantsCache.splice(idx, 1);
      }
      return true;
    }

    async function appendFailedMediaGrant({ host, initiatorHost, tabId, reasonCode = 'failed' }) {
      if (!(await ensureMediaGrantCapacityInternal())) return false;
      const now = Date.now();
      mediaGrantsCache.push({
        id: newMediaGrantId(),
        host: host || '',
        initiatorHost: initiatorHost || '',
        reasonCode,
        ruleId: null,
        createdAt: now,
        expiresAt: now + effectiveMediaTtlMs(),
        state: 'failed',
        holders: [],
        present: false,
        kind: 'auto',
        limit: securityPolicy.maxHostsPerTab,
        policyLevel: securityLevel,
      });
      try {
        await persistMediaGrantsNow();
      } catch (e) {
        console.warn('[Domain Firewall] 记录媒体放行失败审计失败', e);
        return false;
      }
      auditEvent({
        category: 'grant',
        action: 'grant_failed',
        result: 'failed',
        site: initiatorHost || '',
        host: host || '',
        reason: reasonCode,
        detail: { tabId, level: securityLevel, maxHostsPerTab: securityPolicy.maxHostsPerTab },
      });
      return true;
    }

    /**
     * 新增或复用一条媒体 allow 规则（必须在 mediaGrantQueue 内调用）。
     * 策略表决定 resourceTypes / 上限 / TTL；手动放行额外把 TTL 压到单次 1 分钟。
     * 先确认 DNR 写入成功，再写审计；写审计失败则回收刚建的规则，避免孤儿。
     */
    async function grantMediaHostInternal({ tabId, initiatorHost, requestHost, reasonCode, kind = 'auto', ttlMs = null }) {
      const session = mediaSessions.get(tabId);
      if (!session) return { ok: false, reason: 'no_session' };
      const key = mediaRuleKey(initiatorHost, requestHost);
      const now = Date.now();
      const existing = mediaRules.get(key);
      const ttl = ttlMs != null ? ttlMs : effectiveMediaTtlMs();

      if (existing) {
        const g = mediaGrantsCache.find(x => x && x.id === existing.grantId);
        // 手动放行是"单域名 1 分钟单次"：只给发起它的那个标签页用，不跨标签页共享。
        if (g && g.kind === 'manual' && kind !== 'manual' && !existing.holders.has(tabId)) {
          return { ok: false, reason: 'manual_single_use' };
        }
        existing.holders.add(tabId);
        // 手动放行不续期；自动放行按当前档位 TTL 顺延。
        if (!g || g.kind !== 'manual') existing.expiresAt = now + ttl;
        if (g) {
          g.holders = [...existing.holders].sort((a, b) => a - b);
          g.present = true;
          g.state = 'active';
          if (g.kind !== 'manual') g.expiresAt = existing.expiresAt;
        }
        session.grantedHosts.add(requestHost);
        session.lastActivityAt = now;
        await persistMediaGrantsNow().catch(e => console.warn('[Domain Firewall] 保存复用放行记录失败', e));
        scheduleMediaSessionsSave();
        return { ok: true, reused: true, grant: g || null };
      }

      // 分片只复用已有规则；没有 existing 分支时绝不新建审计条目。
      // reasonCode 表达的是这个 host 为什么被放行：播放清单、或直接播放的媒体文件。
      if (kind !== 'manual' && reasonCode !== 'playlist_blocked' && reasonCode !== 'direct_media') {
        return { ok: false, reason: 'segment_requires_existing_rule' };
      }

      if (!(await ensureMediaGrantCapacityInternal())) return { ok: false, reason: 'grant_capacity_full' };

      let created = null;
      try {
        await ensureBudgetReady();
        created = await dnrQueue(async () => {
          const ledger = getBudgetLedger();
          const id = ledger.allocateRuleId('TRANSIENT');
          const rule = {
            id,
            priority: MEDIA_RULE_PRIORITY,
            action: { type: 'allow' },
            condition: {
              initiatorDomains: [initiatorHost],
              requestDomains: [requestHost],
              resourceTypes: [...securityPolicy.resourceTypes],
            },
          };
          const res = await admitAndApplyInternal('TRANSIENT', { addRules: [rule], removeRuleIds: [] });
          return { id, res, rule };
        });
      } catch (e) {
        console.warn('[Domain Firewall] 写入媒体放行规则失败', e);
        return { ok: false, reason: 'dnr_error' };
      }
      if (!created || !created.res || !created.res.ok) {
        console.warn('[Domain Firewall] 媒体放行规则被预算拒绝:', created && created.res && created.res.reason);
        return { ok: false, reason: (created && created.res && created.res.reason) || 'budget_rejected' };
      }

      const grant = {
        id: newMediaGrantId(),
        host: requestHost,
        initiatorHost,
        reasonCode,
        ruleId: created.id,
        createdAt: now,
        expiresAt: now + ttl,
        state: 'active',
        holders: [tabId],
        present: true,
        kind,
        limit: securityPolicy.maxHostsPerTab,
        policyLevel: securityLevel,
      };
      const entry = {
        ruleId: created.id,
        holders: new Set([tabId]),
        grantId: grant.id,
        createdAt: now,
        expiresAt: grant.expiresAt,
      };
      mediaRules.set(key, entry);
      mediaGrantsCache.push(grant);
      session.grantedHosts.add(requestHost);
      session.lastActivityAt = now;
      try {
        await persistMediaGrantsNow();
      } catch (e) {
        mediaRules.delete(key);
        mediaGrantsCache = mediaGrantsCache.filter(g => g !== grant);
        try { await releaseTransientIds([created.id]); } catch { /* 启动对账会再清 */ }
        console.warn('[Domain Firewall] 保存媒体放行审计失败，已回收规则', e);
        return { ok: false, reason: 'storage_error' };
      }
      scheduleMediaSessionsSave();
      auditEvent({
        category: 'grant',
        action: kind === 'manual' ? 'manual_grant' : 'media_grant',
        site: initiatorHost,
        host: requestHost,
        reason: reasonCode || kind,
        detail: {
          tabId, kind, ttlMs: ttl, level: securityLevel,
          resourceTypes: [...securityPolicy.resourceTypes],
          maxHostsPerTab: securityPolicy.maxHostsPerTab,
        },
        ruleIds: [created.id],
      });
      return { ok: true, reused: false, grant };
    }

    async function handleMediaGrantBlocked(details) {
      try {
        await ensureStreamingConfig();
        if (!streamingGateEnabled) return;
        if (!securityEnabled) return;   // 总开关关掉：不自动放行、也不留手动入口
        await ensureMediaStateLoaded();
        const policy = securityPolicy;
        // 标准/严格/封闭档位只处理媒体扩展名的请求；宽松档位允许其它同 host 子资源。
        if (policy.requireMediaExtension && !MEDIA_URL_RE.test(details.url)) return;

        const tabId = details.tabId;
        const frameId = details.frameId;
        const session = mediaSessions.get(tabId);
        if (!session) return;
        if (!session.frames.has(frameId)) return;

        const state = await getState();
        if (state.mode !== 'block') return;

        const requestHost = hostFromRequestUrl(details.url);
        if (!requestHost) return;
        const whitelist = Array.isArray(state.whitelist) ? state.whitelist : [];
        for (const w of whitelist) {
          const wd = normalizeWhitelistEntry(w);
          if (wd && hostMatches(wd, requestHost)) return;   // 白名单本来就不拦
        }

        const initiatorHost = hostFromOrigin(getInitiator(details));
        if (!initiatorHost) {
          await mediaGrantQueue(() => appendFailedMediaGrant({ host: requestHost, initiatorHost: '', tabId }));
          return;
        }
        if (requestHost === initiatorHost) return;   // 同站请求不会被 CORE 拦，理论上到不了这里

        const isPlaylist = MEDIA_PLAYLIST_RE.test(details.url);
        // 直接由 <video>/<audio> 发起的媒体文件请求（资源类型 media）：它自己就是放行理由。
        // 严格档位的 resourceTypes 只有 media，正是靠这条路径仍能放行直接播放的媒体。
        const isDirectMedia = !isPlaylist && details.type === 'media' && MEDIA_URL_RE.test(details.url);

        if (isPlaylist || isDirectMedia) {
          // 封闭档位：没有任何自动放行，只把"被拦的域名"记成手动入口（弹窗里 1 分钟单次）。
          if (!policy.autoGrant) {
            recordMediaOffer({ tabId, host: requestHost, initiatorHost, reason: 'manual_required' });
            auditEvent({
              category: 'grant',
              action: 'auto_grant_skipped',
              result: 'skipped',
              site: initiatorHost,
              host: requestHost,
              reason: 'manual_required',
              detail: { tabId, level: securityLevel },
            });
            return;
          }
          // 清单/直接媒体是这条 host 的放行理由；规则若在（其它 tab 或本 tab 已放行）就复用，
          // 规则若丢失则按原因重建，保证播放器重试能恢复。
          if (!session.grantedHosts.has(requestHost) && session.grantedHosts.size >= policy.maxHostsPerTab) {
            await mediaGrantQueue(() => appendFailedMediaGrant({
              host: requestHost, initiatorHost, tabId, reasonCode: 'limit_reached',
            }));
            recordMediaOffer({ tabId, host: requestHost, initiatorHost, reason: 'limit_reached' });
            return;
          }
          const reasonCode = isPlaylist ? 'playlist_blocked' : 'direct_media';
          const res = await mediaGrantQueue(() => grantMediaHostInternal({
            tabId, initiatorHost, requestHost, reasonCode,
          }));
          if (res && !res.ok) {
            recordMediaOffer({ tabId, host: requestHost, initiatorHost, reason: res.reason || 'failed' });
          }
          return;
        }

        // 分片必须建立在同 host 播放清单已放行之上；并且只复用已有规则、不产生新审计条目。
        if (!session.grantedHosts.has(requestHost)) return;
        if (!mediaRules.has(mediaRuleKey(initiatorHost, requestHost))) return;
        await mediaGrantQueue(() => grantMediaHostInternal({
          tabId, initiatorHost, requestHost, reasonCode: null,
        }));
      } catch (e) {
        console.error('[Domain Firewall] 流媒体放行处理失败', e);
      }
    }

    // 页面侧心跳间隔：默认 60 秒；当前档位的 TTL 更短时取 TTL/2，保证心跳早于空闲回收。
    // 随 media-session 的响应下发，media-observer.js 不再读取 storage。
    function mediaHeartbeatMs() {
      const ttl = Number(effectiveMediaTtlMs());
      if (!Number.isFinite(ttl) || ttl <= 0) return 60 * 1000;
      return Math.max(1000, Math.min(60 * 1000, Math.floor(ttl / 2)));
    }

    function normalizeTabActivationMap(raw) {
      return raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
    }

    function pruneTabActivationMap(raw, now, ttlMs) {
      let changed = false;
      for (const [key, at] of Object.entries(raw)) {
        const ts = Number(at);
        if (!Number.isFinite(ts) || ts <= 0 || now - ts > ttlMs) {
          delete raw[key];
          changed = true;
        }
      }
      return changed;
    }

    async function handleMediaTabInteractionMessage(_msg, sender) {
      const tabId = sender && sender.tab && sender.tab.id;
      const frameId = Number.isInteger(sender && sender.frameId) ? sender.frameId : 0;
      if (!Number.isInteger(tabId) || tabId < 0) return { ok: false, error: 'no_tab' };
      if (frameId !== 0) return { ok: false, error: 'bad_frame' };
      await ensureStreamingConfig();
      if (!streamingGateEnabled || !securityEnabled) return { ok: true, stored: false };
      const now = Date.now();
      const ttlMs = effectiveMediaTtlMs();
      const v = await chrome.storage.session.get({ [MEDIA_TAB_ACTIVATION_KEY]: {} });
      const raw = normalizeTabActivationMap(v[MEDIA_TAB_ACTIVATION_KEY]);
      pruneTabActivationMap(raw, now, ttlMs);
      raw[String(tabId)] = now;
      await chrome.storage.session.set({ [MEDIA_TAB_ACTIVATION_KEY]: raw });
      return { ok: true, stored: true };
    }

    async function handleMediaTabActivatedMessage(_msg, sender) {
      const tabId = sender && sender.tab && sender.tab.id;
      if (!Number.isInteger(tabId) || tabId < 0) return { ok: false, error: 'no_tab' };
      await ensureStreamingConfig();
      if (!streamingGateEnabled || !securityEnabled) return { ok: true, activated: false };
      await ensureMediaStateLoaded();
      const now = Date.now();
      const ttlMs = effectiveMediaTtlMs();
      const v = await chrome.storage.session.get({ [MEDIA_TAB_ACTIVATION_KEY]: {} });
      const raw = normalizeTabActivationMap(v[MEDIA_TAB_ACTIVATION_KEY]);
      const at = Number(raw[String(tabId)]);
      const activationFresh = Number.isFinite(at) && at > 0 && now - at <= ttlMs;
      // 已有真实播放会话时也视为标签页已激活；会话和激活记录都过期才失败关闭。
      const session = mediaSessions.get(tabId);
      const sessionFresh = !!(session && now - Number(session.lastActivityAt || 0) <= ttlMs);
      let changed = pruneTabActivationMap(raw, now, ttlMs);
      if (Number.isFinite(at) && !activationFresh && raw[String(tabId)] !== undefined) {
        delete raw[String(tabId)];
        changed = true;
      }
      if (changed) await chrome.storage.session.set({ [MEDIA_TAB_ACTIVATION_KEY]: raw });
      return { ok: true, activated: activationFresh || sessionFresh };
    }

    async function clearMediaTabActivation(tabId) {
      try {
        const v = await chrome.storage.session.get({ [MEDIA_TAB_ACTIVATION_KEY]: {} });
        const raw = normalizeTabActivationMap(v[MEDIA_TAB_ACTIVATION_KEY]);
        if (raw[String(tabId)] === undefined) return;
        delete raw[String(tabId)];
        await chrome.storage.session.set({ [MEDIA_TAB_ACTIVATION_KEY]: raw });
      } catch { /* storage.session 不可用时无需清理 */ }
    }

    async function handleMediaSessionMessage(msg, sender) {
      await ensureStreamingConfig();
      if (!streamingGateEnabled) return { ok: true, disabled: true };
      if (!securityEnabled) return { ok: true, disabled: true };
      await ensureMediaStateLoaded();
      const tabId = sender && sender.tab && sender.tab.id;
      if (!Number.isInteger(tabId) || tabId < 0) return { ok: false, error: 'no_tab' };
      const frameId = Number.isInteger(sender.frameId) ? sender.frameId : 0;
      const phase = msg.phase;

      if (phase === 'start') {
        await mediaGrantQueue(async () => {
          const existed = mediaSessions.has(tabId);
          touchMediaSession(tabId, frameId);
          // 首次 play 立即落盘，避免 play 上报后 2 秒节流窗口内 SW 被回收，storage 里还没有会话；
          // 后续 touch 仍走 2 秒合并节流。
          if (!existed) await flushMediaSessionsNow();
        });
      } else if (phase === 'stop') {
        // 严格 / 封闭档位：暂停即收回。其它档位只记录活动时间，等 ended / 关页 / TTL。
        if (securityPolicy.pauseRevokes) {
          clearMediaOffer(tabId);
          await mediaGrantQueue(async () => {
            const s = mediaSessions.get(tabId);
            if (s) { s.lastActivityAt = Date.now(); scheduleMediaSessionsSave(); }
            mediaSessions.delete(tabId);
            await revokeTabFromMediaRulesInternal(tabId, 'revoked');
          });
          auditEvent({
            category: 'grant', action: 'media_revoke', result: 'revoked',
            reason: 'pause', detail: { tabId, level: securityLevel },
          });
        } else {
          await mediaGrantQueue(async () => {
            const s = mediaSessions.get(tabId);
            if (s) {
              s.lastActivityAt = Date.now();
              scheduleMediaSessionsSave();
            }
          });
        }
      } else if (phase === 'heartbeat') {
        // 心跳只续期：不创建会话、不新增 host、不改变 holders、不写新审计条目。
        await mediaGrantQueue(async () => {
          const s = mediaSessions.get(tabId);
          if (!s || !s.frames.has(frameId)) return;
          const now = Date.now();
          s.lastActivityAt = now;
          let changed = false;
          for (const entry of mediaRules.values()) {
            if (!entry.holders.has(tabId)) continue;
            const g = mediaGrantsCache.find(x => x && x.id === entry.grantId);
            if (g && g.kind === 'manual') continue;   // 手动放行 1 分钟单次，不续期
            entry.expiresAt = now + effectiveMediaTtlMs();
            if (g) {
              g.expiresAt = entry.expiresAt;
              changed = true;
            }
          }
          scheduleMediaSessionsSave();
          // 心跳的 storage.local 写入按 2 秒合并，避免 play 事件风暴放大写操作。
          if (changed) scheduleMediaGrantsPersist();
        });
      } else if (phase === 'ended') {
        await mediaGrantQueue(async () => {
          mediaSessions.delete(tabId);
          scheduleMediaSessionsSave();
          await revokeTabFromMediaRulesInternal(tabId, 'revoked');
        });
        auditEvent({ category: 'grant', action: 'media_revoke', reason: 'ended', detail: { tabId } });
      } else if (phase === 'unload') {
        await mediaGrantQueue(async () => {
          const s = mediaSessions.get(tabId);
          let shouldRevoke = false;
          if (frameId === 0) {
            // 顶层页面卸载（刷新 / 导航 / 关闭）：整个 tab 的会话结束。
            mediaSessions.delete(tabId);
            shouldRevoke = true;
          } else if (s) {
            // iframe 单独卸载：只移除该 frame；没有其它 frame 时整个 tab 结束。
            s.frames.delete(frameId);
            s.lastActivityAt = Date.now();
            if (s.frames.size === 0) {
              mediaSessions.delete(tabId);
              shouldRevoke = true;
            }
          } else {
            shouldRevoke = true;
          }
          if (shouldRevoke) {
            await revokeTabFromMediaRulesInternal(tabId, 'revoked');
            auditEvent({ category: 'grant', action: 'media_revoke', reason: 'unload', detail: { tabId, frameId } });
          }
          scheduleMediaSessionsSave();
        });
      }
      scheduleExpiryAlarm();
      return { ok: true, heartbeatMs: mediaHeartbeatMs() };
    }

    async function handleMediaHintsMessage(msg, sender) {
      await ensureStreamingConfig();
      if (!streamingGateEnabled) return { ok: true };
      if (!securityEnabled) return { ok: true, disabled: true };
      await ensureMediaStateLoaded();
      const tabId = sender && sender.tab && sender.tab.id;
      if (!Number.isInteger(tabId) || tabId < 0) return { ok: false, error: 'no_tab' };
      const frameId = Number.isInteger(sender.frameId) ? sender.frameId : 0;
      const hosts = (Array.isArray(msg.hosts) ? msg.hosts : [])
        .map(h => normalizeWhitelistEntry(h))
        .filter(Boolean)
        .slice(0, 20);
      if (!hosts.length) return { ok: true, count: 0 };
      // N-1：media-hints 只是已播放 frame 的补充线索，绝不创建会话。
      // 未真实播放的页面单独发 hints 必须什么都不发生。
      if (!mediaSessions.has(tabId)) return { ok: true, ignored: true };
      const frameHost = hostFromOrigin(
        (sender && sender.origin) || (sender && sender.url) || (sender && sender.tab && sender.tab.url)
      );
      await mediaGrantQueue(async () => {
        const s = mediaSessions.get(tabId);
        if (!s || !s.frames.has(frameId)) return;
        let changed = false;
        const now = Date.now();
        for (const h of hosts) {
          s.hintHosts.add(h);
          if (!frameHost) continue;
          const entry = mediaRules.get(mediaRuleKey(frameHost, h));
          if (!entry) continue;
          const g = mediaGrantsCache.find(x => x && x.id === entry.grantId);
          if (g && g.kind === 'manual') continue;   // 手动放行只给发起它的标签页用
          entry.holders.add(tabId);
          entry.expiresAt = now + effectiveMediaTtlMs();
          if (g) {
            g.holders = [...entry.holders].sort((a, b) => a - b);
            g.present = true;
            g.state = 'active';
            g.expiresAt = entry.expiresAt;
          }
          s.grantedHosts.add(h);
          changed = true;
        }
        s.lastActivityAt = now;
        scheduleMediaSessionsSave();
        if (changed) scheduleMediaGrantsPersist();
      });
      return { ok: true, count: hosts.length };
    }

    async function getMediaGrantsView() {
      await ensureMediaStateLoaded();
      let dyn = [];
      try { dyn = await chrome.declarativeNetRequest.getDynamicRules(); } catch { dyn = []; }
      const ids = new Set(dyn.map(r => r.id));
      let changed = false;
      for (const g of mediaGrantsCache) {
        if (!g || typeof g !== 'object') continue;
        const present = Number.isInteger(g.ruleId) && ids.has(g.ruleId);
        if (g.present !== present) { g.present = present; changed = true; }
        if (g.state === 'active' && !present) {
          g.state = 'revoked';
          g.holders = [];
          changed = true;
        }
      }
      if (changed) await persistMediaGrantsNow().catch(() => {});
      return mediaGrantsCache
        .filter(g => g && typeof g === 'object')
        .map(g => ({ ...g, holders: Array.isArray(g.holders) ? [...g.holders] : [] }))
        .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
    }

    async function sweepExpiredMediaGrants() {
      await ensureStreamingConfig();
      await ensureMediaStateLoaded();
      const now = Date.now();

      // 手动放行 = 1 分钟单次：到点直接收，不依赖标签页是否还在活动。
      await mediaGrantQueue(async () => {
        const manualExpired = [];
        for (const [key, entry] of [...mediaRules]) {
          const g = mediaGrantsCache.find(x => x && x.id === entry.grantId);
          if (!g || g.kind !== 'manual') continue;
          if ((entry.expiresAt || g.expiresAt || 0) <= now) {
            manualExpired.push({ key, ruleId: entry.ruleId, grantId: entry.grantId });
          }
        }
        if (manualExpired.length) {
          await releaseMediaRuleEntries(manualExpired, 'expired');
          await persistMediaGrantsNow().catch(() => {});
          auditEvent({
            category: 'grant', action: 'media_expired', reason: 'manual_ttl',
            detail: { count: manualExpired.length },
            ruleIds: manualExpired.map(e => e.ruleId),
          });
        }
      });

      const expiredTabIds = [];
      for (const [tabId, s] of [...mediaSessions]) {
        if (now - s.lastActivityAt > effectiveMediaTtlMs()) expiredTabIds.push(tabId);
      }
      if (!expiredTabIds.length) {
        // 仍要对账 present（防止 UI 显示 active 但规则已不在）
        const grants = await getMediaGrantsView();
        return { expiredTabs: 0, grants: grants.length };
      }
      for (const tabId of expiredTabIds) mediaSessions.delete(tabId);
      scheduleMediaSessionsSave();
      await mediaGrantQueue(async () => {
        for (const tabId of expiredTabIds) {
          await revokeTabFromMediaRulesInternal(tabId, 'expired');
        }
        await getMediaGrantsView();
      });
      auditEvent({
        category: 'grant', action: 'media_expired', reason: 'idle_ttl',
        detail: { expiredTabs: expiredTabIds.length, ttlMs: effectiveMediaTtlMs() },
      });
      return { expiredTabs: expiredTabIds.length };
    }
// ---- 脱敏 ----
// 按 key 名脱敏（宁可多遮：author 之类的也会被遮，不影响排错）。
const SENSITIVE_KEY_RE = /(pass(word|wd)?|pwd|secret|token|auth|cookie|credential|(api|access|private)[-_]?key|session|jwt|otp|cvv|cvc|card[-_]?(number|no)|ssn)/i;
// URL 查询参数额外按"整名"匹配（这些词太泛，不适合做子串匹配）
const URL_SENSITIVE_RE = new RegExp(SENSITIVE_KEY_RE.source + '|^(?:code|key|sig|signature|sid|ticket|state)$', 'i');
const SENSITIVE_HEADERS = new Set([
  'authorization', 'proxy-authorization', 'cookie', 'set-cookie',
  'x-api-key', 'x-auth-token', 'x-csrf-token', 'x-xsrf-token',
]);
const REDACTED = '[redacted]';

function redactDeep(v, depth = 0) {
  if (depth > 8 || v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map(x => redactDeep(x, depth + 1));
  const out = {};
  for (const [k, val] of Object.entries(v)) {
    out[k] = SENSITIVE_KEY_RE.test(k) ? REDACTED : redactDeep(val, depth + 1);
  }
  return out;
}

/**
 * 文本请求体脱敏，失败关闭：
 *   JSON            → 解析后按 key 脱敏；被截断 / 解析失败 → 正则兜底
 *   key=value&...   → 逐对脱敏
 *   其他（含多行文本、XML、未知格式）→ 不保存内容，只留长度
 */
function redactBodyText(text) {
  const t = String(text).trim();
  if (!t) return t;
  if (t[0] === '{' || t[0] === '[') {
    try { return JSON.stringify(redactDeep(JSON.parse(t))); } catch { /* 走兜底 */ }
    return t.replace(
      /("[^"]*(?:pass|pwd|secret|token|auth|cookie|credential|key|session|jwt|otp|cvv|cvc|ssn)[^"]*"\s*:\s*)("(?:[^"\\]|\\.)*"|"(?:[^"\\]|\\.)*$|[^,}\]\s]+)/gi,
      '$1"' + REDACTED + '"'
    );
  }
  // urlencoded：只要有以 key= 开头的段、且没有换行，就逐对解析
  // （不要求整串无空白：非标准编码里值含空格也能被识别）
  if (!/[\r\n]/.test(t) && /(^|&)[^&=\s]+=/.test(t)) {
    try {
      const parts = [];
      for (const [k, v] of new URLSearchParams(t)) {
        parts.push(encodeURIComponent(k) + '=' + (SENSITIVE_KEY_RE.test(k) ? REDACTED : encodeURIComponent(v)));
      }
      return parts.join('&');
    } catch { /* 落到下面的失败关闭 */ }
  }
  return `[omitted: unrecognized body format, ${t.length} chars]`;
}

/** 遮掉 URL 查询参数里的敏感值；保留 scheme/host/path 和其他参数的原始编码。 */
function redactUrl(raw) {
  if (!redactUrlEnabled || typeof raw !== 'string') return raw;
  const qi = raw.indexOf('?');
  if (qi < 0) return raw;
  const hi = raw.indexOf('#', qi);
  const head = raw.slice(0, qi + 1);
  const query = hi < 0 ? raw.slice(qi + 1) : raw.slice(qi + 1, hi);
  const tail = hi < 0 ? '' : raw.slice(hi);
  const out = query.split('&').map(pair => {
    const eq = pair.indexOf('=');
    if (eq < 0) return pair;
    let key = pair.slice(0, eq);
    try { key = decodeURIComponent(key.replace(/\+/g, ' ')); } catch { /* 保持原样 */ }
    return URL_SENSITIVE_RE.test(key) ? pair.slice(0, eq + 1) + REDACTED : pair;
  }).join('&');
  return head + out + tail;
}

function redactHeaders(list) {
  if (!Array.isArray(list)) return list;
  return list.map(h =>
    h && SENSITIVE_HEADERS.has(String(h.name).toLowerCase())
      ? { name: h.name, value: REDACTED }
      : h
  );
}

function finalizeLog(log) {
  log.url = redactUrl(log.url);
  log.requestHeaders = redactHeaders(log.requestHeaders);
  log.responseHeaders = redactHeaders(log.responseHeaders);
  return log;
}

function serializeRequestBody(body) {
  if (!recordBodyEnabled) return null;
  try {
    const out = {};
    if (body.formData) out.formData = redactDeep(body.formData);
    if (body.raw) {
      // body.raw 的元素是 UploadData：{ bytes?: ArrayBuffer, file?: string }，不是 ArrayBuffer 本身
      out.raw = body.raw.map(part => {
        if (part && part.bytes) {
          try {
            const len = Math.min(part.bytes.byteLength, MAX_BODY_CHARS);
            const text = new TextDecoder('utf-8').decode(new Uint8Array(part.bytes, 0, len));
            const bad = (text.match(/\uFFFD/g) || []).length;
            if (text.includes('\u0000') || bad > text.length * 0.1) {
              return `[binary ${part.bytes.byteLength} bytes]`;
            }
            return redactBodyText(text);
          } catch { return '[binary]'; }
        }
        if (part && part.file) return '[file]';
        return '[unknown]';
      });
    }
    let s = JSON.stringify(out);
    if (s.length > MAX_BODY_CHARS) s = s.slice(0, MAX_BODY_CHARS) + '...[truncated]';
    return s;
  } catch {
    return '[无法序列化]';
  }
}

// 部分请求（长连接、事件丢失等）可能始终没有 onCompleted / onErrorOccurred，
// 条目会一直留在 Map 里。超时的当作"已结束但没收到终止事件"落盘并移除；
// 超过上限时按插入顺序（最旧优先）淘汰。5 分钟以上的超长请求会被提前落盘一次，
// 之后真正结束时因条目已不在 Map 而被忽略——这是有意的取舍。
const PENDING_MAX_AGE_MS = 5 * 60 * 1000;
const PENDING_MAX_ENTRIES = 2000;

function sweepStalePendingRequests() {
  if (!pendingRequests.size) return;
  const cutoff = Date.now() - PENDING_MAX_AGE_MS;
  let removed = 0;
  const evict = (id, log) => {
    log.error = log.error || 'no_terminal_event';
    enqueueLog(finalizeLog(log));
    pendingRequests.delete(id);
    removed++;
  };
  for (const [id, log] of pendingRequests) {
    if (log.timestamp < cutoff) evict(id, log);
  }
  if (pendingRequests.size > PENDING_MAX_ENTRIES) {
    const target = Math.floor(PENDING_MAX_ENTRIES * 0.9);
    for (const [id, log] of pendingRequests) {
      if (pendingRequests.size <= target) break;
      evict(id, log);
    }
  }
  if (removed) console.warn(`[Domain Firewall] 清理 ${removed} 条未收到终止事件的 pendingRequests`);
}

const logBuffer = [];
let logFlushTimer = null;
let flushing = false;

function scheduleLogFlush() {
  if (logFlushTimer) return;
  logFlushTimer = setTimeout(() => { logFlushTimer = null; flushLogs(); }, LOG_FLUSH_DELAY_MS);
}

async function flushLogs() {
  if (flushing) return;
  if (logFlushTimer) { clearTimeout(logFlushTimer); logFlushTimer = null; }
  if (!logBuffer.length) return;
  flushing = true;
  const batch = logBuffer.splice(0, logBuffer.length);
  try {
    const { logs = [] } = await chrome.storage.local.get({ logs: [] });
    logs.push(...batch);
    if (logs.length > MAX_LOGS) logs.splice(0, logs.length - MAX_LOGS);
    await chrome.storage.local.set({ logs });
  } catch (e) {
    console.error('[Domain Firewall] flush 日志失败', e);
    logBuffer.unshift(...batch);
  } finally {
    flushing = false;
  }
  if (logBuffer.length) scheduleLogFlush();
}

function enqueueLog(log) {
  logBuffer.push(log);
  if (logBuffer.length >= LOG_FLUSH_MAX) flushLogs();
  else scheduleLogFlush();
}

const handlers = {
  onBeforeRequest: (details) => {
    if (pendingRequests.size >= PENDING_MAX_ENTRIES) sweepStalePendingRequests();
    pendingRequests.set(details.requestId, {
      id: details.requestId, timestamp: details.timeStamp, url: details.url,
      method: details.method, type: details.type, tabId: details.tabId,
      frameId: details.frameId, parentFrameId: details.parentFrameId,
      initiator: getInitiator(details),
      requestBody: details.requestBody ? serializeRequestBody(details.requestBody) : null,
      requestHeaders: null, responseHeaders: null, statusCode: null,
      fromCache: false, error: null,
    });
    if (privacyConfig.enabled) privacyObserve(details).catch(e => console.warn('[Domain Firewall] 隐私分析失败', e));
  },
  onBeforeSendHeaders: (details) => {
    const log = pendingRequests.get(details.requestId);
    if (log) log.requestHeaders = details.requestHeaders || null;
  },
  onHeadersReceived: (details) => {
    const log = pendingRequests.get(details.requestId);
    if (log) {
      log.responseHeaders = details.responseHeaders || null;
      log.statusCode = details.statusCode;
    }
  },
  onCompleted: (details) => {
    const log = pendingRequests.get(details.requestId);
    if (log) {
      log.statusCode = details.statusCode;
      log.fromCache = details.fromCache;
      enqueueLog(finalizeLog(log));
      pendingRequests.delete(details.requestId);
    }
  },
  onErrorOccurred: (details) => {
    const log = pendingRequests.get(details.requestId);
    if (log) {
      log.error = details.error;
      enqueueLog(finalizeLog(log));
      pendingRequests.delete(details.requestId);
    }
  },
};

let recordRegistered = false;

async function registerRecordListeners() {
  if (recordRegistered) return;
  await ensureRecordConfig();   // 先读完隐私开关，监听器一启用就按它执行
  if (recordRegistered) return;
  const f = { urls: ['<all_urls>'] };
  try {
    chrome.webRequest.onBeforeRequest.addListener(handlers.onBeforeRequest, f, ['requestBody']);
    chrome.webRequest.onBeforeSendHeaders.addListener(
      handlers.onBeforeSendHeaders, f, withExtraHeaders(['requestHeaders'], 'OnBeforeSendHeadersOptions'));
    chrome.webRequest.onHeadersReceived.addListener(
      handlers.onHeadersReceived, f, withExtraHeaders(['responseHeaders'], 'OnHeadersReceivedOptions'));
    chrome.webRequest.onCompleted.addListener(handlers.onCompleted, f);
    chrome.webRequest.onErrorOccurred.addListener(handlers.onErrorOccurred, f);
    recordRegistered = true;
    console.log('[Domain Firewall] 记录模式监听器已注册');
  } catch (e) {
    console.error('[Domain Firewall] 注册监听器失败', e);
  }
}

function unregisterRecordListeners() {
  if (!recordRegistered) return;
  try {
    chrome.webRequest.onBeforeRequest.removeListener(handlers.onBeforeRequest);
    chrome.webRequest.onBeforeSendHeaders.removeListener(handlers.onBeforeSendHeaders);
    chrome.webRequest.onHeadersReceived.removeListener(handlers.onHeadersReceived);
    chrome.webRequest.onCompleted.removeListener(handlers.onCompleted);
    chrome.webRequest.onErrorOccurred.removeListener(handlers.onErrorOccurred);
  } catch (e) { /* ignore */ }
  pendingRequests.clear();
  recordRegistered = false;
  console.log('[Domain Firewall] 记录模式监听器已注销');
}

// MV3 的 SW 休眠后，只有「在脚本顶层同步注册」的监听器才能唤醒它；而 registerRecordListeners
// 要先异步读取模式才注册，休眠后新请求唤醒不了 SW。
// 解决：在顶层常驻一个极轻量的 main_frame 监听器（每次顶层导航至多触发一次）当唤醒源，
// 唤醒后立刻按当前模式补注册完整的记录监听器。
// 为什么不把全部监听器常驻：那样 block/off 模式下每个请求都会唤醒 SW，开销太大。
// 已知代价：唤醒那一次导航的 main_frame 请求本身，以及注册完成前的极少数请求可能漏记。
let ensuringRecord = false;
function ensureRecordState() {
  if (recordRegistered || ensuringRecord) return;   // 连开多个标签时不重复排队
  ensuringRecord = true;
  applyQueue(async () => {
    if (recordRegistered) return;
    const { mode } = await getState();
    if (mode === 'record') await registerRecordListeners();
  })
    .catch(e => console.error('[Domain Firewall] 唤醒后注册记录监听器失败', e))
    .finally(() => { ensuringRecord = false; });
}

// ============ 模式应用 ============
function applyMode() {
  return applyQueue(async () => {
    const { mode } = await getState();
    if (mode === 'record') {
      await registerRecordListeners();   // 幂等；已注册时不再注销重注册，避免清空进行中的 pendingRequests
    } else {
      unregisterRecordListeners();
    }
    await scheduleRulesUpdate();
    await applyRulesets();
  });
}

// ============ 元素拾取记录 ============
async function getPickerRules() {
  const { pickerRules = [] } = await chrome.storage.local.get({ pickerRules: [] });
  return pickerRules;
}
async function setPickerRules(rules) {
  await chrome.storage.local.set({ pickerRules: rules });
}

async function broadcastCosmeticUpdate() {
  const tabs = await chrome.tabs.query({});
  for (const t of tabs) {
    if (!t.id) continue;
    chrome.tabs.sendMessage(t.id, { type: 'cosmetic-updated' }).catch(() => {});
  }
}

async function addPickerRecord(msg, sender) {
  // 站点归属只信 sender（content script 所在页），不读 msg.hostname：
  // 后者是消息自称，网页/其它上下文可以随便填，采信它就能替别的站点写规则。
  const host = hostFromSender(sender);
  if (!host) return { ok: false, error: 'bad_source' };
  const { advancedMode = false } = await chrome.storage.local.get({ advancedMode: false });
  const rules = await getPickerRules();
  const record = {
    id: 'pick_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8),
    hostname: host, selector: msg.selector, url: msg.url || null,
    dnrRuleIds: [], expiresAt: null, dnrExpired: false,
    createdAt: Date.now(), active: true,
  };
  let netError = null;   // 高级模式下"网络拦截没写进去"的原因，交给 UI 提示
  if (advancedMode && record.url) {
    const ttl = await getTransientTtlMs();
    try {
      const id = await applyPickerDnrRule(record);
      record.dnrRuleIds.push(id);
      record.expiresAt = Date.now() + ttl;
    } catch (e) {
      console.warn('[Domain Firewall] 生成网络拦截规则失败', e);
      netError = (e && e.message) ? e.message : String(e);
    }
  }
  rules.push(record);
  await setPickerRules(rules);
  broadcastCosmeticUpdate();
  return { ok: true, record, netError };
}

async function removePickerRecord(id) {
  const rules = await getPickerRules();
  const rec = rules.find(r => r.id === id);
  if (!rec) return;
  if (rec.dnrRuleIds && rec.dnrRuleIds.length) {
    try {
      const res = await releaseTransientIds(rec.dnrRuleIds);
      if (!res.ok) throw new Error(res.reason || 'release_failed');
    } catch (e) {
      console.warn('[Domain Firewall] 释放拾取网络规则失败，保留记录以便重试', e);
      return;
    }
  }
  await setPickerRules(rules.filter(r => r.id !== id));
  broadcastCosmeticUpdate();
}

async function togglePickerRecord(id, active) {
  const rules = await getPickerRules();
  const rec = rules.find(r => r.id === id);
  if (!rec) return;

  const needsRearm = active && rec.url && (!rec.dnrRuleIds || !rec.dnrRuleIds.length);
  if (needsRearm) {
    const ttl = await getTransientTtlMs();
    try {
      const newId = await applyPickerDnrRule(rec);
      rec.dnrRuleIds = [newId];
      rec.expiresAt = Date.now() + ttl;
      rec.dnrExpired = false;
      rec.active = true;
      await setPickerRules(rules);
      broadcastCosmeticUpdate();
    } catch (e) {
      console.warn('[Domain Firewall] 重建拾取网络规则失败', e);
    }
    return;
  }

  if (rec.active === active) return;
  rec.active = active;

  if (!active && rec.dnrRuleIds && rec.dnrRuleIds.length) {
    try {
      const res = await releaseTransientIds(rec.dnrRuleIds);
      if (!res.ok) throw new Error(res.reason || 'release_failed');
    } catch (e) {
      console.warn('[Domain Firewall] 释放拾取网络规则失败', e);
      rec.active = true;
      await setPickerRules(rules);
      return;
    }
    rec.dnrRuleIds = [];
    rec.expiresAt = null;
  }
  await setPickerRules(rules);
  broadcastCosmeticUpdate();
}

// ============ TRANSIENT sweep ============
async function sweepExpiredTransientRules() {
  sweepStalePendingRequests();
  const rules = await getPickerRules();
  const now = Date.now();
  const expiredRecs = [];
  const staleIds = new Set();

  for (const rec of rules) {
    if (!rec.dnrRuleIds || !rec.dnrRuleIds.length) continue;
    if (rec.expiresAt && rec.expiresAt <= now) {
      expiredRecs.push(rec);
      for (const id of rec.dnrRuleIds) staleIds.add(id);
    }
  }
  if (!expiredRecs.length) return;

  const idList = [...staleIds];
  let released;
  try {
    const res = await releaseTransientIds(idList);
    if (!res.ok) {
      // 释放失败：DNR 里的规则还在，记录保持原样，下次 sweep 重试
      console.warn('[Domain Firewall] sweep 释放被拒绝:', res.reason);
      return;
    }
    released = new Set(res.released);
  } catch (e) {
    console.error('[Domain Firewall] sweep 释放失败', e);
    return;
  }

  let changed = false;
  for (const rec of expiredRecs) {
    const stillHave = (rec.dnrRuleIds || []).filter(id => !released.has(id));
    if (stillHave.length) { rec.dnrRuleIds = stillHave; continue; }
    rec.dnrRuleIds = [];
    rec.dnrExpired = true;
    changed = true;
  }
  if (changed) {
    await setPickerRules(rules);
    console.log(`[Domain Firewall] sweep 释放 ${released.size} 条过期 TRANSIENT 规则`);
  }
}

// ============ 到期回收（2.8-H） ============
// 周期性 sweep 每 5 分钟一次，粒度太粗：1 分钟的手动放行、2 分钟的严格档放行、最短 1 分钟的同意会话
// 实际最多会多活约 5 分钟。这里再按“最近一个到期时间”安排一次性 alarm，到点触发同一套 sweep。
// Chrome 对 alarm 的最小延迟约 30 秒，所以实际回收最多比到期时间晚 30 秒左右。
const EXPIRY_ALARM_NAME = 'df-expiry';
const EXPIRY_ALARM_MIN_DELAY_MS = 30 * 1000;
let expiryAlarmAt = 0;

function nextExpiryAt() {
  let earliest = Infinity;
  const take = (v) => { if (Number.isFinite(v) && v > 0 && v < earliest) earliest = v; };
  try {
    const ttl = effectiveMediaTtlMs();
    for (const s of mediaSessions.values()) take(Number(s && s.lastActivityAt) + ttl + 1);
    for (const entry of mediaRules.values()) {
      const g = mediaGrantsCache.find(x => x && x.id === entry.grantId);
      if (g && g.kind === 'manual') take(Number(entry.expiresAt || g.expiresAt));
    }
  } catch { /* 媒体引擎尚未初始化 */ }
  for (const s of consentSessions.values()) {
    if (!s) continue;
    if (s.status === 'active') take(Number(s.expiresAt));
    if (Number(s.verificationDeadline) > 0) take(Number(s.verificationDeadline));
  }
  return earliest;
}

function scheduleExpiryAlarm() {
  try {
    const at = nextExpiryAt();
    if (!Number.isFinite(at)) return;
    const now = Date.now();
    const when = Math.max(at, now + EXPIRY_ALARM_MIN_DELAY_MS);
    // 已经有一个不晚于它的 alarm 在排队就不重建（心跳会不断把到期时间往后推，重建会很频繁）；
    // 那个 alarm 触发后会重新计算并接力。
    if (expiryAlarmAt > now && expiryAlarmAt <= when) return;
    expiryAlarmAt = when;
    Promise.resolve(chrome.alarms.create(EXPIRY_ALARM_NAME, { when })).catch(() => {});
  } catch { /* ignore */ }
}

async function ensureSweepAlarm() {
  try {
    const existing = await chrome.alarms.get(SWEEP_ALARM_NAME);
    if (existing) return;
    await chrome.alarms.create(SWEEP_ALARM_NAME, {
      delayInMinutes: SWEEP_INITIAL_DELAY_MIN,
      periodInMinutes: SWEEP_INTERVAL_MIN,
    });
  } catch (e) {
    console.error('[Domain Firewall] 创建 sweep alarm 失败', e);
  }
}

// ============ 静态规则集 ============
async function getEnabledRulesets() {
  const { enabledRulesets = ['easylist'] } = await chrome.storage.local.get({
    enabledRulesets: ['easylist'],
  });
  return enabledRulesets.filter(id => RULESET_IDS.includes(id));
}

async function applyRulesets() {
  const enabled = await getEnabledRulesets();
  const all = new Set(RULESET_IDS);
  const disableRulesetIds = [...all].filter(id => !enabled.includes(id));
  const enableRulesetIds = enabled.filter(id => all.has(id));
  try {
    // 已经是目标状态就不重复调用（SW 每次唤醒都会走到这里）
    const current = new Set(await chrome.declarativeNetRequest.getEnabledRulesets());
    const enableDelta = enableRulesetIds.filter(id => !current.has(id));
    const disableDelta = disableRulesetIds.filter(id => current.has(id));
    if (!enableDelta.length && !disableDelta.length) return;
    await chrome.declarativeNetRequest.updateEnabledRulesets({
      enableRulesetIds: enableDelta, disableRulesetIds: disableDelta,
    });
    console.log('[Domain Firewall] 规则集已更新，启用:', enableRulesetIds.join(', ') || '（无）');
  } catch (e) {
    console.error('[Domain Firewall] 更新规则集失败', e);
  }
}

// ============ 批次进度存储 ============
const progressStorage = {
  async save(data) {
    try {
      await chrome.storage.session.set({ [BATCH_PROGRESS_KEY]: data });
    } catch (e) {
      console.warn('[Domain Firewall] 保存批次进度失败', e);
    }
  },
  async load() {
    try {
      const r = await chrome.storage.session.get({ [BATCH_PROGRESS_KEY]: null });
      return r[BATCH_PROGRESS_KEY];
    } catch (e) { return null; }
  },
  async clear() {
    try { await chrome.storage.session.remove(BATCH_PROGRESS_KEY); }
    catch (e) { /* ignore */ }
  },
};

let lastProgressSaveAt = 0;
async function maybeSaveProgress(force, data) {
  const now = Date.now();
  if (!force && now - lastProgressSaveAt < BATCH_PROGRESS_SAVE_INTERVAL) return;
  lastProgressSaveAt = now;
  await progressStorage.save(data);
}

// ============ 规则签名（去重用） ============
function normalizeForSig(obj) {
  if (obj === null || typeof obj !== 'object') return obj;
  if (Array.isArray(obj)) {
    const normalized = obj.map(normalizeForSig);
    if (obj.every(x => typeof x === 'string' || typeof x === 'number')) normalized.sort();
    return normalized;
  }
  const out = {};
  for (const k of Object.keys(obj).sort()) out[k] = normalizeForSig(obj[k]);
  return out;
}

function stripForSig(rule) {
  const { id, priority, ...rest } = rule;
  return rest;
}

function ruleSignature(rule) {
  return JSON.stringify({
    c: normalizeForSig(rule.condition || {}),
    a: normalizeForSig(rule.action || {}),
  });
}

// ============ 活跃批次锁 ============
const batchLock = {
  id: null,
  tryLock(batchId) {
    if (this.id) return false;
    this.id = batchId;
    return true;
  },
  unlock() { this.id = null; },
};

// ============ CUSTOM：转换器（2.x API） ============
let __converter = null;

async function ensureConverter() {
  if (__converter) return __converter;
  if (!self.DnrConverter || !self.DnrConverter.FilterConverter) {
    throw new Error('转换器未加载（dnr-converter.bundle.js）');
  }
  // 2.x：FilterConverter 构造无参数
  __converter = new self.DnrConverter.FilterConverter();
  return __converter;
}

function makeFilter(id, text) {
  const F = self.DnrConverter.Filter;
  if (!F) throw new Error('DnrConverter.Filter 不可用');
  if (typeof F.fromText === 'function') return F.fromText(text);
  return new F(id, text);
}

/**
 * 用 2.x API 转换单行文本。
 * 返回 { ok, rules, errors } 或抛出异常。
 */
async function convertSingleLine(converter, cid, line) {
  const filter = makeFilter(cid, line);
  const results = await converter.convert([filter]);
  if (!Array.isArray(results) || !results.length) {
    return { ok: false, reason: 'no_result', errors: ['converter.convert 返回空数组'] };
  }
  const first = results[0] || {};
  const { ruleset, errors, limitations } = first;

  if (!ruleset || typeof ruleset.getDeclarativeRules !== 'function') {
    return { ok: false, reason: 'no_ruleset', errors: ['ruleset 缺少 getDeclarativeRules'] };
  }

  let rules = await ruleset.getDeclarativeRules();
  if (!Array.isArray(rules)) rules = [];

  if (errors && errors.length) {
    return { ok: false, reason: 'conversion_failed', errors, limitations };
  }
  if (!rules.length) {
    return { ok: false, reason: 'no_dnr_rule', errors: [], limitations };
  }
  // 例外规则（@@）会转成优先级很高的 allow / allowAllRequests，压过 CORE 的拦截规则（priority 1）：
  // 一条 @@ 就能让匹配的第三方请求绕过防火墙，allowAllRequests 更是整页放行。自定义规则只接受拦截类。
  if (rules.some(r => r && r.action && (r.action.type === 'allow' || r.action.type === 'allowAllRequests'))) {
    return {
      ok: false, reason: 'exception_rule_not_allowed',
      errors: ['例外规则（@@）会压过防火墙的拦截规则，自定义规则里不接受'], limitations,
    };
  }
  return { ok: true, rules, limitations };
}

function parseFilterLines(text) {
  const lines = String(text || '').split(/\r?\n/);
  const out = [];
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith('!')) continue;
    if (line.startsWith('[') && line.endsWith(']')) continue;
    out.push(line);
  }
  return [...new Set(out)];
}

async function getCustomRules() {
  const { customRules = [] } = await chrome.storage.local.get({ customRules: [] });
  return customRules;
}
async function setCustomRules(rules) {
  await chrome.storage.local.set({ customRules: rules });
}
async function getCustomBatches() {
  const { customBatches = [] } = await chrome.storage.local.get({ customBatches: [] });
  return customBatches;
}
async function setCustomBatches(batches) {
  await chrome.storage.local.set({ customBatches: batches });
}

function makeCancelledResult(partialSucceeded, failed) {
  return {
    ok: false, reason: 'cancelled', cancelled: true,
    succeeded: 0, conversionFailed: failed.length,
    convertPartial: partialSucceeded,
    failed, rejectedByBudget: [],
  };
}

async function addCustomFiltersBatch({ text, atomic = false, onProgress, signal, resumeState = null } = {}) {
  await ensureBudgetReady();

  // —— 恢复 / 新批次初始化 ——
  let batchId, lines, succeeded, failed, startIdx, startedAt;
  if (resumeState) {
    batchId = resumeState.batchId;
    text = resumeState.text;
    atomic = !!resumeState.atomic;
    startedAt = resumeState.startedAt || Date.now();
    lines = parseFilterLines(text);
    succeeded = Array.isArray(resumeState.succeeded) ? resumeState.succeeded.slice() : [];
    failed = Array.isArray(resumeState.failed) ? resumeState.failed.slice() : [];
    startIdx = resumeState.current || 0;
    if (lines.length !== resumeState.total ||
        !Number.isInteger(startIdx) || startIdx < 0 || startIdx > lines.length) {
      succeeded = [];
      failed = [];
      startIdx = 0;
    }
    const existingBatches = await getCustomBatches();
    if (existingBatches.find(b => b.id === batchId)) {
      await progressStorage.clear();
      return { ok: true, alreadyCompleted: true, batchId, succeeded: 0, conversionFailed: 0, budgetRejected: 0, deduped: 0 };
    }
  } else {
    batchId = 'batch_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8);
    startedAt = Date.now();
    lines = parseFilterLines(text);
    succeeded = [];
    failed = [];
    startIdx = 0;
  }

  if (!lines.length) return { ok: false, reason: 'empty' };
  if (lines.length > BATCH_MAX_LINES) {
    return { ok: false, reason: 'too_many_lines', limit: BATCH_MAX_LINES, actual: lines.length };
  }

  if (!batchLock.tryLock(batchId)) {
    return { ok: false, reason: 'batch_in_progress', activeBatchId: batchLock.id };
  }

  try {
    const progress = {
      batchId, text, atomic, startedAt,
      total: lines.length, current: startIdx, phase: 'convert',
      succeeded, failed,
      cancelled: false, completed: false,
    };
    await maybeSaveProgress(true, progress);
    if (onProgress) onProgress({ phase: 'parse', total: lines.length, resumeFrom: startIdx });

    // —— 转换阶段（2.x API） ——
    let converter;
    try { converter = await ensureConverter(); }
    catch (e) {
      await progressStorage.clear();
      return { ok: false, reason: 'converter_unavailable', error: String(e) };
    }
    let cid = 1;

    for (let i = startIdx; i < lines.length; i++) {
      if (signal && signal.cancelled) {
        await progressStorage.clear();
        return makeCancelledResult(succeeded.length, failed);
      }
      const line = lines[i];
      try {
        const conv = await convertSingleLine(converter, cid++, line);
        if (conv.ok) {
          succeeded.push({ line, rules: conv.rules });
        } else {
          failed.push({
            line,
            reason: conv.reason,
            errors: conv.errors || [],
            limitations: conv.limitations || [],
          });
        }
      } catch (e) {
        failed.push({ line, reason: 'exception', errors: [String(e)] });
      }
      progress.current = i + 1;
      await maybeSaveProgress(false, progress);
      if (onProgress) onProgress({ phase: 'convert', current: i + 1, total: lines.length, line });
    }

    if (signal && signal.cancelled) {
      await progressStorage.clear();
      return makeCancelledResult(succeeded.length, failed);
    }

    if (atomic && failed.length > 0) {
      await progressStorage.clear();
      return {
        ok: false, reason: 'atomic_conversion_failed',
        succeeded: 0, conversionFailed: failed.length, failed,
        deduped: 0, dedupedLines: [], rejectedByBudget: [],
      };
    }

    if (!succeeded.length) {
      await progressStorage.clear();
      return {
        ok: false, reason: 'all_failed',
        succeeded: 0, conversionFailed: failed.length, failed,
        deduped: 0, dedupedLines: [], rejectedByBudget: [],
      };
    }

    if (onProgress) onProgress({ phase: 'admit', succeeded: succeeded.length, failed: failed.length });
    progress.phase = 'admit';
    await maybeSaveProgress(true, progress);

    // —— 准入阶段（含去重） ——
    return await dnrQueue(async () => {
      if (signal && signal.cancelled) {
        await progressStorage.clear();
        return makeCancelledResult(succeeded.length, failed);
      }

      const ledger = getBudgetLedger();
      const temp = ledger.snapshot();

      // 构建现有 CUSTOM 规则签名索引 + 已归属记录的 ID 集合
      const existingDnr = await chrome.declarativeNetRequest.getDynamicRules();
      const existingBySig = new Map();
      for (const r of existingDnr) {
        if (inferPoolFromId(r.id) !== 'CUSTOM') continue;
        existingBySig.set(ruleSignature(stripForSig(r)), r);
      }
      const currentRecords = await getCustomRules();
      const ownedIds = new Set();
      for (const r of currentRecords) for (const id of r.dnrRuleIds || []) ownedIds.add(id);

      // 三分类：新规则 / 认领孤儿 / 去重跳过
      const toAdmit = [];
      const toClaim = [];
      const dedupedLines = [];

      for (const { line, rules } of succeeded) {
        const sigs = rules.map(r => ruleSignature(stripForSig(r)));
        const matches = sigs.map(s => existingBySig.get(s));
        if (matches.every(Boolean)) {
          const ids = matches.map(r => r.id);
          if (ids.every(id => ownedIds.has(id))) {
            dedupedLines.push({ line, reason: 'duplicate_existing' });
            continue;
          }
          for (const id of ids) ownedIds.add(id);
          toClaim.push({ line, ids, rules: matches.map(r => ({ ...r })) });
          continue;
        }
        toAdmit.push({ line, rules, sigs });
      }

      if (!toAdmit.length && !toClaim.length) {
        await progressStorage.clear();
        return {
          ok: false,
          reason: dedupedLines.length ? 'all_duplicates' : 'all_failed',
          succeeded: 0, conversionFailed: failed.length, failed,
          deduped: dedupedLines.length, dedupedLines, rejectedByBudget: [],
        };
      }

      if (atomic) {
        let totalCount = 0, totalUnsafe = 0, totalRegex = 0;
        for (const { rules } of toAdmit) {
          const c = analyzeRules(rules);
          totalCount += rules.length;
          totalUnsafe += c.unsafe;
          totalRegex += c.regex;
        }
        if (totalCount > 0) {
          const check = temp.canAdmit('CUSTOM', totalCount, { unsafe: totalUnsafe, regex: totalRegex });
          if (!check.ok) {
            await progressStorage.clear();
            return {
              ok: false, reason: 'atomic_budget_exceeded', budgetReason: check.reason,
              succeeded: 0, conversionFailed: failed.length, failed,
              deduped: dedupedLines.length, dedupedLines,
              rejectedByBudget: toAdmit.map(s => ({ line: s.line, reason: check.reason })),
            };
          }
        }
      }

      const acceptedLines = [...toClaim.map(x => ({ ...x, isClaimed: true }))];
      const rejectedByBudget = [];

      for (const { line, rules, sigs } of toAdmit) {
        const counts = analyzeRules(rules);
        const check = temp.canAdmit('CUSTOM', rules.length, counts);
        if (!check.ok) {
          if (atomic) {
            await progressStorage.clear();
            return {
              ok: false, reason: 'atomic_budget_exceeded', budgetReason: check.reason,
              succeeded: 0, conversionFailed: failed.length, failed,
              deduped: dedupedLines.length, dedupedLines,
              rejectedByBudget: [{ line, reason: check.reason }],
            };
          }
          rejectedByBudget.push({ line, reason: check.reason });
          continue;
        }
        const ids = [];
        const batchRules = [];
        for (const r of rules) {
          const id = ledger.allocateRuleId('CUSTOM');
          ids.push(id);
          // 保留转换器算出的 priority：它用优先级表达 @@ 例外（≈1e5）、$important（≈1e6）等语义，
          // 统一压成 1000 会让 $important 拦截规则压不过普通例外规则。
          batchRules.push({ ...r, id, priority: r.priority || 1 });
        }
        temp.commit('CUSTOM', batchRules);
        acceptedLines.push({ line, ids, rules: batchRules, isClaimed: false });
      }

      if (!acceptedLines.length) {
        await progressStorage.clear();
        return {
          ok: false, reason: 'budget_exceeded',
          succeeded: 0, conversionFailed: failed.length, failed,
          deduped: dedupedLines.length, dedupedLines,
          budgetRejected: rejectedByBudget.length, rejectedByBudget,
        };
      }

      const newRules = acceptedLines.filter(a => !a.isClaimed).flatMap(a => a.rules);
      if (newRules.length > 0) {
        const res = await admitAndApplyInternal('CUSTOM', { addRules: newRules, removeRuleIds: [] });
        if (!res.ok) {
          await progressStorage.clear();
          return {
            ok: false, reason: res.reason,
            succeeded: 0, conversionFailed: failed.length, failed,
            deduped: dedupedLines.length, dedupedLines,
            budgetRejected: rejectedByBudget.length, rejectedByBudget,
          };
        }
      }

      const now = Date.now();
      const newRecords = acceptedLines.map(({ line, ids }) => ({
        id: 'custom_' + now + '_' + Math.random().toString(36).slice(2, 8),
        batchId, text: line, dnrRuleIds: ids,
        createdAt: now, active: true, stale: false,
      }));
      currentRecords.push(...newRecords);
      await setCustomRules(currentRecords);

      const batches = await getCustomBatches();
      batches.push({
        id: batchId, createdAt: now, totalLines: lines.length,
        succeeded: newRecords.length,
        conversionFailed: failed.length,
        budgetRejected: rejectedByBudget.length,
        deduped: dedupedLines.length,
        atomic,
        failures: [...failed, ...rejectedByBudget],
        dedupedLines,
      });
      await setCustomBatches(batches);

      await progressStorage.clear();

      return {
        ok: true, batchId,
        succeeded: newRecords.length,
        conversionFailed: failed.length,
        budgetRejected: rejectedByBudget.length,
        deduped: dedupedLines.length,
        dnrRuleCount: newRules.length,
        claimedCount: acceptedLines.filter(a => a.isClaimed).length,
        failed, rejectedByBudget, dedupedLines,
      };
    });
  } finally {
    batchLock.unlock();
  }
}

async function removeCustomRule(recordId) {
  const records = await getCustomRules();
  const rec = records.find(r => r.id === recordId);
  if (!rec) return { ok: false, reason: 'not_found' };
  const res = await releaseIdsFromPool('CUSTOM', rec.dnrRuleIds || []);
  if (!res.ok) {
    rec.stale = true;
    await setCustomRules(records);
    return { ok: false, reason: res.reason || 'release_failed' };
  }
  await setCustomRules(records.filter(r => r.id !== recordId));
  return { ok: true };
}

async function removeCustomBatch(batchId) {
  const records = await getCustomRules();
  const inBatch = records.filter(r => r.batchId === batchId);
  if (!inBatch.length) return { ok: false, reason: 'not_found' };
  const ids = inBatch.flatMap(r => r.dnrRuleIds || []);
  const res = await releaseIdsFromPool('CUSTOM', ids);
  if (!res.ok) {
    for (const r of inBatch) r.stale = true;
    await setCustomRules(records);
    return { ok: false, reason: res.reason || 'release_failed' };
  }
  const batches = await getCustomBatches();
  await chrome.storage.local.set({   // 一次写入，避免两次写之间失败留下半截状态
    customRules: records.filter(r => r.batchId !== batchId),
    customBatches: batches.filter(b => b.id !== batchId),
  });
  return { ok: true };
}

// ============ 消息 ============
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // 第一道闸（同步）：只接受本扩展自己的上下文。
  // 这是纵深防御，不是主防线：manifest 没有 externally_connectable，Chrome 只会把本扩展
  // 自己的 content script / 扩展页消息投递到这里，网页无法伪造 sender.id。真正的主防线是
  // 下面 cosmetic-get / picker-add 用 sender 推导站点，而不是采信 msg.hostname。
  if (!sender || sender.id !== chrome.runtime.id) {
    sendResponse({ ok: false, error: 'bad_sender' });
    return false;
  }
  // 空消息保持原有的静默行为（不是未知 type）。
  if (!msg || !msg.type) return;
  (async () => {
    try {
      // 2.7-B：消息形状白名单。未知 type 仍返回 unknown_type；已知 type 但字段形状不对返回
      // bad_message，两种情况都不产生存储/规则副作用，并记 boundary 审计。
      const shape = validateMessageShape(msg.type, msg);
      if (shape) {
        const error = shape === 'unknown_type' ? 'unknown_type' : 'bad_message';
        auditEvent({
          category: 'boundary',
          action: 'message_rejected',
          result: 'rejected',
          site: hostFromSender(sender) || '',
          reason: shape,
          detail: {
            type: auditText(msg.type, 60),
            error,
            senderKind: sender.tab ? 'tab' : 'extension',
          },
        });
        sendResponse(shape === 'unknown_type'
          ? { ok: false, error: 'unknown_type' }
          : { ok: false, error: 'bad_message', reason: shape });
        return;
      }
      // 2.8-H：特权消息只接受扩展页；内容脚本只能发 CONTENT_SCRIPT_MESSAGE_TYPES 里的类型。
      if (!isExtensionPageSender(sender) && !CONTENT_SCRIPT_MESSAGE_TYPES.has(msg.type)) {
        auditForbiddenSender(msg.type, sender);
        sendResponse({ ok: false, error: 'forbidden_sender' });
        return;
      }
      // 需要标签页上下文的操作：缺 sender.tab 一律拒绝，避免用消息内容伪造归属。
      if ((msg.type === 'picker-add' || msg.type === 'media-session' || msg.type === 'media-hints' ||
           msg.type === 'media-tab-interaction' || msg.type === 'media-tab-activated') &&
          !(sender.tab && Number.isInteger(sender.tab.id) && sender.tab.id >= 0)) {
        sendResponse({ ok: false, error: 'no_tab' });
        return;
      }
      // picker-add 必须写到一个真实网页的站点名下。扩展页（设置页 / popup）虽然可能带 sender.tab，
      // 但 URL 是 chrome-extension://，没有可归属的 http(s) 站点；这种情况同样按 no_tab 拒绝，
      // 不能退回去采信 msg.hostname。
      if (msg.type === 'picker-add' && !hostFromSender(sender)) {
        sendResponse({ ok: false, error: 'no_tab' });
        return;
      }
      if (msg.type === 'cosmetic-get') {
        const rules = await getPickerRules();
        // 只按消息来源的站点取规则；取不到 http(s) host 时返回空规则集。
        // 消息里的 msg.hostname 仅作旧版兼容保留，不再采信（见 docs/开发与维护.md）。
        const host = hostFromSender(sender);
        const matched = host ? rules.filter(r => r.active && hostMatches(r.hostname, host)) : [];
        sendResponse({ rules: matched });
      } else if (msg.type === 'picker-add') {
        sendResponse(await addPickerRecord(msg, sender));
      } else if (msg.type === 'picker-remove') {
        await removePickerRecord(msg.id);
        sendResponse({ ok: true });
      } else if (msg.type === 'picker-toggle') {
        await togglePickerRecord(msg.id, !!msg.active);
        sendResponse({ ok: true });
      } else if (msg.type === 'picker-config') {
        // 内容脚本不能直接读 storage，拾取面板要用的“高级模式”开关由后台代读。
        const cfg = await chrome.storage.local.get({ advancedMode: false });
        sendResponse({ ok: true, advancedMode: cfg.advancedMode === true });
      } else if (msg.type === 'picker-list') {
        const rules = await getPickerRules();
        sendResponse({ rules });
      } else if (msg.type === 'budget-snapshot') {
        const snap = await getBudgetSnapshot();
        sendResponse({ ok: true, snapshot: snap });
      } else if (msg.type === 'security-policy') {
        await ensureSecurityConfig();
        sendResponse({
          ok: true,
          ...securityPolicySnapshot(),
          levels: [...SECURITY_LEVELS],
          table: securityPolicyTableView(),
          categories: [...AUDIT_CATEGORIES],
        });
      } else if (msg.type === 'consent-policy-get') {
        await ensureConsentSessionsRestored();
        await refreshConsentPolicies();
        await sweepConsentSessions();
        const host = hostFromSender(sender);
        const entry = resolveConsentEntry(host);
        sendResponse({
          ok: true,
          host: host || null,
          enabled: consentGuardEnabled,
          defaultMode: consentDefaultMode,
          mode: resolveConsentMode(host),
          ttlMs: entry ? entry.ttlMs : null,
        });
      } else if (msg.type === 'consent-policy-current') {
        sendResponse(await handleConsentPolicyCurrent(msg));
      } else if (msg.type === 'consent-policy-set') {
        sendResponse(await handleConsentPolicySet(msg));
      } else if (msg.type === 'consent-session-start') {
        await ensureConsentSessionsRestored();
        await refreshConsentPolicies();
        await sweepConsentSessions();
        const host = hostFromSender(sender);
        const frameId = Number.isInteger(sender.frameId) ? sender.frameId : 0;
        if (!host || !sender.tab) { sendResponse({ ok: false, error: 'no_tab' }); return; }
        if (frameId !== 0) { sendResponse({ ok: false, error: 'bad_frame' }); return; }
        const entry = resolveConsentEntry(host);
        const mode = resolveConsentMode(host);
        if (mode !== 'observe' && mode !== 'quarantine') {
          sendResponse({ ok: false, error: 'policy_' + mode });
          return;
        }
        const attempt = Number.isInteger(msg.attempt) ? msg.attempt : 0;
        const now = Date.now();
        // 一个标签页只保留一个同意会话；同一页面重复点击复用，换策略先结束旧会话。
        const existing = [...consentSessions.values()].find((s) => s.tabId === sender.tab.id);
        if (existing && existing.pageHost === host && existing.mode === mode) {
          existing.rejectState = 'attempted';
          existing.rejectEvidence = null;
          existing.confirmedAt = null;
          existing.attemptCount = Math.max(Number(existing.attemptCount) || 0, attempt);
          existing.lastAttemptAt = now;
          existing.verificationDeadline = now + CONSENT_CONFIRM_TIMEOUT_MS;
          if (existing.mode === 'quarantine' && !existing.ruleId) await applyConsentQuarantine(existing);
          scheduleConsentConfirmTimer(existing);
          await persistConsentSessionsNow();
          sendResponse({ ok: true, session: existing, reused: true });
          return;
        }
        if (existing) await finishConsentSession(existing.id, 'replaced');
        const session = ConsentSession.createSession({
          tabId: sender.tab.id, pageHost: host, mode,
          ttlMs: (entry && entry.ttlMs) || Number(msg.ttlMs) || undefined,
          attemptCount: attempt,
        });
        session.rejectState = 'attempted';
        session.rejectEvidence = null;
        session.lastAttemptAt = now;
        session.verificationDeadline = now + CONSENT_CONFIRM_TIMEOUT_MS;
        consentSessions.set(session.id, session);
        startConsentObserver(session);
        // quarantine 仍按用户策略立即隔离；确认状态只描述 CMP 是否接受，不改变隔离语义。
        await applyConsentQuarantine(session);
        scheduleConsentConfirmTimer(session);
        await persistConsentSessionsNow();
        sendResponse({ ok: true, session });
      } else if (msg.type === 'consent-session-verify') {
        await ensureConsentSessionsRestored();
        const session = consentSessions.get(msg.id);
        if (!session) { sendResponse({ ok: false, error: 'no_session' }); return; }
        const frameId = Number.isInteger(sender.frameId) ? sender.frameId : 0;
        if (!sender.tab || sender.tab.id !== session.tabId || frameId !== 0) {
          sendResponse({ ok: false, error: 'bad_sender' });
          return;
        }
        const attempt = Number.isInteger(msg.attempt) ? msg.attempt : 0;
        if (attempt > 0 && Number(session.attemptCount) > attempt) {
          sendResponse({ ok: true, session, ignored: 'stale_attempt' });
          return;
        }
        if (session.rejectState === 'confirmed' && msg.state !== 'confirmed') {
          sendResponse({ ok: true, session, ignored: 'already_confirmed' });
          return;
        }
        clearConsentConfirmTimer(session.id);
        if (typeof ConsentSession !== 'undefined') {
          ConsentSession.applyRejectState(session, msg.state, msg.evidence || null, Date.now());
        } else {
          session.rejectState = msg.state;
          session.rejectEvidence = msg.evidence || null;
        }
        if (attempt > 0) session.attemptCount = Math.max(Number(session.attemptCount) || 0, attempt);
        session.verificationDeadline = 0;
        if (session.mode === 'quarantine' && !session.ruleId) await applyConsentQuarantine(session);
        await persistConsentSessionsNow();
        sendResponse({ ok: true, session });
      } else if (msg.type === 'consent-session-end') {
        const session = await finishConsentSession(msg.id, 'ended');
        sendResponse({ ok: !!session, session });
      } else if (msg.type === 'consent-session-list') {
        await ensureConsentSessionsRestored();
        await sweepConsentSessions();
        const sessions = [...consentSessions.values()].sort((a, b) => (b.startedAt || 0) - (a.startedAt || 0));
        sendResponse({ ok: true, active: sessions.length, sessions });
      } else if (msg.type === 'consent-history-list') {
        const v = await chrome.storage.local.get({ [CONSENT_HISTORY_KEY]: [] });
        const history = (Array.isArray(v[CONSENT_HISTORY_KEY]) ? v[CONSENT_HISTORY_KEY] : [])
          .filter((s) => s && typeof s === 'object' && s.id)
          .sort((a, b) => (b.endedAt || 0) - (a.endedAt || 0));
        sendResponse({ ok: true, sessions: history, total: history.length });
      } else if (msg.type === 'reconcile-now') {
        await ensureSecurityConfig();
        const result = await reconcileRulesAndState('manual');
        sendResponse({ ok: !!(result && result.ok), result });
      } else if (msg.type === 'validate-storage') {
        const result = await validateStoredState();
        sendResponse(result);
      } else if (msg.type === 'audit-clear') {
        await ensureAuditReady();
        auditCache = [];
        auditDirty = true;
        await flushAudit();
        auditEvent({
          category: 'maintenance', action: 'audit_cleared', actor: 'user',
          detail: { previous: 0 },
        });
        sendResponse({ ok: true });
      } else if (msg.type === 'sweep-now') {
        await sweepExpiredTransientRules();
        await sweepExpiredMediaGrants();
        sendResponse({ ok: true });
      } else if (msg.type === 'media-session') {
        sendResponse(await handleMediaSessionMessage(msg, sender));
      } else if (msg.type === 'media-hints') {
        sendResponse(await handleMediaHintsMessage(msg, sender));
      } else if (msg.type === 'media-tab-interaction') {
        sendResponse(await handleMediaTabInteractionMessage(msg, sender));
      } else if (msg.type === 'media-tab-activated') {
        sendResponse(await handleMediaTabActivatedMessage(msg, sender));
      } else if (msg.type === 'media-grants-list') {
        await ensureMediaStateLoaded();
        const grants = await getMediaGrantsView();
        const sessions = [...mediaSessions.entries()].map(([tabId, sess]) => ({
          tabId,
          frames: [...sess.frames],
          grantedHosts: [...sess.grantedHosts],
          lastActivityAt: sess.lastActivityAt,
          createdAt: sess.createdAt,
        }));
        const offers = [...mediaOffers.entries()].map(([tabId, offer]) => ({
          tabId,
          host: offer.host,
          initiatorHost: offer.initiatorHost,
          reason: offer.reason,
          at: offer.at,
        }));
        sendResponse({ ok: true, grants, sessions, offers });
      } else if (msg.type === 'media-grants-revoke') {
        await ensureMediaStateLoaded();
        let result = { ok: false, reason: 'bad_request' };
        await mediaGrantQueue(async () => {
          if (msg.all) {
            result = await revokeAllMediaRulesInternal('revoked');
          } else if (msg.grantId) {
            result = await revokeGrantByIdInternal(String(msg.grantId));
          } else if (Number.isInteger(Number(msg.tabId))) {
            const tabId = Number(msg.tabId);
            mediaSessions.delete(tabId);
            clearMediaOffer(tabId);
            scheduleMediaSessionsSave();
            await revokeTabFromMediaRulesInternal(tabId, 'revoked');
            result = { ok: true };
          }
        });
        sendResponse(result);
      } else if (msg.type === 'media-grants-clear') {
        await ensureMediaStateLoaded();
        await mediaGrantQueue(async () => {
          await revokeAllMediaRulesInternal('revoked');
          mediaGrantsCache = [];
          mediaOffers.clear();
          scheduleMediaOffersPersist();
          await persistMediaGrantsNow();
        });
        auditEvent({ category: 'grant', action: 'grants_cleared', actor: 'user' });
        sendResponse({ ok: true });
      } else if (msg.type === 'manual-grant') {
        sendResponse(await handleManualGrant(msg));
      } else if (msg.type === 'media-offer-clear') {
        sendResponse(handleMediaOfferClear(msg));
      } else if (msg.type === 'custom-add-batch') {
        const res = await addCustomFiltersBatch({ text: msg.text, atomic: !!msg.atomic });
        sendResponse(res);
      } else if (msg.type === 'custom-add') {
        const res = await addCustomFiltersBatch({ text: msg.text, atomic: false });
        sendResponse(res);
      } else if (msg.type === 'custom-remove') {
        const res = await removeCustomRule(msg.id);
        sendResponse(res);
      } else if (msg.type === 'custom-remove-batch') {
        const res = await removeCustomBatch(msg.batchId);
        sendResponse(res);
      } else if (msg.type === 'custom-list') {
        const rules = await getCustomRules();
        const batches = await getCustomBatches();
        sendResponse({ rules, batches });
      } else if (msg.type === 'batch-progress-get') {
        const progress = await progressStorage.load();
        sendResponse({ ok: true, progress });
      } else if (msg.type === 'batch-progress-discard') {
        await progressStorage.clear();
        sendResponse({ ok: true });
      } else {
        sendResponse({ ok: false, error: 'unknown_type' });
      }
    } catch (e) {
      sendResponse({ ok: false, error: String(e) });
    }
  })();
  return true;
});

// ============ Port：批量导入进度推送 ============
chrome.runtime.onConnect.addListener((port) => {
  // 端口同样先校验来源（纵深防御），再按名字筛；端口不存在 sender 视为非法。
  if (!port.sender || port.sender.id !== chrome.runtime.id || !isExtensionPageSender(port.sender)) {
    // 批量导入只允许设置页发起；内容脚本的 sender.id 虽然也是本扩展，但不能走这条通道。
    try { port.disconnect(); } catch { /* ignore */ }
    return;
  }
  if (port.name !== 'custom-batch') return;
  let cancelled = false;
  let started = false;

  const post = (data) => {
    try { port.postMessage(data); } catch { cancelled = true; }
  };

  port.onMessage.addListener((msg) => {
    if (!msg || typeof msg !== 'object') return;
    if (msg.type === 'cancel') { cancelled = true; return; }

    if (msg.type === 'discard-progress') {
      progressStorage.clear().then(() => post({ type: 'discarded' }));
      return;
    }

    if (msg.type !== 'start' || started) {
      if (msg.type !== 'start') {
        auditEvent({
          category: 'boundary', action: 'port_rejected', result: 'rejected',
          reason: 'unknown_port_type', detail: { type: auditText(msg.type, 60) },
        });
      }
      return;
    }

    // 2.7-B：端口消息同样做形状校验；不合法的消息直接回错误，不进入导入流程。
    if (typeof msg.text !== 'string' || !msg.text || msg.text.length > 2000000 ||
        (msg.atomic !== undefined && typeof msg.atomic !== 'boolean')) {
      post({ type: 'error', error: 'bad_message' });
      auditEvent({
        category: 'boundary', action: 'port_rejected', result: 'rejected',
        reason: 'bad_message', detail: { type: 'start' },
      });
      return;
    }

    started = true;

    const signal = { get cancelled() { return cancelled; } };
    (async () => {
      try {
        let resumeState = null;
        if (msg.resume) {
          const prog = await progressStorage.load();
          if (!prog) {
            post({ type: 'error', error: '没有未完成的批次' });
            return;
          }
          resumeState = prog;
        }
        const res = await addCustomFiltersBatch({
          text: msg.text,
          atomic: !!msg.atomic,
          signal,
          onProgress: (p) => post({ type: 'progress', ...p }),
          resumeState,
        });
        post({ type: 'done', result: res });
      } catch (e) {
        post({ type: 'error', error: String(e) });
      }
    })();
  });

  port.onDisconnect.addListener(() => { cancelled = true; });
});

// ============ 事件 ============
let securityChangeInFlight = false;

function auditListDiff(before, after) {
  const a = Array.isArray(before) ? before : [];
  const b = Array.isArray(after) ? after : [];
  const beforeSet = new Set(a.map(String));
  const afterSet = new Set(b.map(String));
  const added = b.filter(x => !beforeSet.has(String(x))).slice(0, 20);
  const removed = a.filter(x => !afterSet.has(String(x))).slice(0, 20);
  return { added, removed };
}

// 换档 / 总开关走同一条通道：更新内存策略 → 收掉旧规则 → 审计；收不掉就回滚设置。
async function handleSecurityStorageChange(prev, next) {
  if (securityChangeInFlight) return;
  if (prev.enabled === next.enabled && prev.level === next.level) return;
  securityChangeInFlight = true;
  try {
    applySecurityState(next.enabled, next.level);
    auditEvent({
      category: 'policy',
      action: 'security_config',
      detail: { from: prev, to: { enabled: securityEnabled, level: securityLevel } },
    });

    // 总开关关掉、或者档位变化：旧规则的类型/上限/时长都不再符合策略表，一律收回。
    await ensureMediaStateLoaded();
    let revokeResult = { ok: true };
    await mediaGrantQueue(async () => {
      revokeResult = await revokeAllMediaRulesInternal('revoked');
    });
    if (!revokeResult || !revokeResult.ok) {
      // 可回滚：恢复上一组设置与内存态，并留下失败审计（不静默）。
      applySecurityState(prev.enabled, prev.level);
      try {
        await setInternal({
          [SECURITY_ENABLED_KEY]: prev.enabled,
          [SECURITY_LEVEL_KEY]: prev.level,
        });
      } catch (e) {
        console.warn('[Domain Firewall] 回滚安全设置失败', e);
      }
      auditEvent({
        category: 'maintenance',
        action: 'security_rollback',
        result: 'failed',
        reason: (revokeResult && revokeResult.reason) || 'revoke_failed',
        detail: { from: next, to: prev },
      });
      return;
    }
    auditEvent({
      category: 'grant',
      action: 'grants_cleared',
      reason: 'security_config_changed',
      detail: { enabled: securityEnabled, level: securityLevel },
    });
  } catch (e) {
    console.error('[Domain Firewall] 应用安全策略失败', e);
    auditEvent({
      category: 'maintenance',
      action: 'security_apply_failed',
      result: 'failed',
      reason: String(e),
      detail: { level: next.level, enabled: next.enabled },
    });
  } finally {
    securityChangeInFlight = false;
  }
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== 'local') return;

  // 后台自己的写入不算用户操作：按期望值配对后跳过审计，其它逻辑照旧。
  const externalKeys = new Set();
  for (const key of Object.keys(changes)) {
    const marks = internalWrites.get(key);
    if (marks && marks.has(stableValue(changes[key].newValue))) continue;   // 自己的写入
    externalKeys.add(key);
  }

  if (changes.mode || changes.whitelist) applyMode().catch(e => console.error('[Domain Firewall] applyMode 失败', e));
  if (changes.budgetConfig) {
    const budgetProblems = typeof budgetConfigProblems === 'function'
      ? budgetConfigProblems(changes.budgetConfig.newValue) : [];
    if (budgetProblems.length) {
      auditEvent({
        category: 'maintenance', action: 'budget_config_invalid', result: 'failed',
        reason: budgetProblems.join(',').slice(0, 120),
      });
    }
    // 账本的所有写入都必须在 dnrQueue 内：否则进行中的准入会提交到被丢弃的旧账本。
    // resetBudgetLedger 内部不再进队列，放进来不会死锁。
    dnrQueue(() => resetBudgetLedger())
      .then(() => scheduleRulesUpdate())
      .catch(e => console.error('[Domain Firewall] 重建预算账本失败', e));
  }
  if (changes.enabledRulesets) {
    applyRulesets().catch(e => console.error('[Domain Firewall] 应用规则集失败', e));
  }
  if (changes.recordRequestBody) {
    const nv = changes.recordRequestBody.newValue;
    recordBodyEnabled = nv === undefined ? RECORD_BODY_DEFAULT : !!nv;
  }
  if (changes.redactUrl) {
    redactUrlEnabled = changes.redactUrl.newValue !== false;
  }
  if (changes[STREAMING_GATE_KEY]) {
    const nv = changes[STREAMING_GATE_KEY].newValue;
    const wasEnabled = streamingGateEnabled !== false;
    streamingGateEnabled = nv !== false;
    if (!streamingGateEnabled && wasEnabled) {
      // 开关 true -> false：立即撤销全部媒体规则，审计 active 全置 revoked。
      mediaGrantQueue(async () => {
        await ensureMediaStateLoaded();
        await revokeAllMediaRulesInternal('revoked');
        mediaOffers.clear();
        scheduleMediaOffersPersist();
      }).catch(e => console.error('[Domain Firewall] 关闭流媒体放行时清场失败', e));
    }
  }
  if (changes[MEDIA_GRANT_TTL_KEY]) {
    mediaTtlOverrideMs = clampMediaTtlOverride(changes[MEDIA_GRANT_TTL_KEY].newValue);
  }
  if (changes[MEDIA_GRANTS_KEY] && externalKeys.has(MEDIA_GRANTS_KEY)) {
    // 只有外部写入才替换缓存；自己的写入已经在内存里，用事件里的旧快照覆盖会丢掉后续修改。
    const nv = changes[MEDIA_GRANTS_KEY].newValue;
    mediaGrantsCache = Array.isArray(nv) ? nv : [];
  }
  if (changes[AUDIT_KEY] && externalKeys.has(AUDIT_KEY)) {
    const nv = changes[AUDIT_KEY].newValue;
    auditCache = Array.isArray(nv) ? nv.filter(isAuditEvent).slice(-AUDIT_MAX_EVENTS) : [];
    if (!auditCache.length) {
      auditEvent({ category: 'maintenance', action: 'audit_cleared', actor: 'user' });
    }
  }

  // 隐私情报设置 / 数据
  if (changes[PRIVACY_ENABLED_KEY] || changes[PRIVACY_SENSITIVITY_KEY]) {
    const enabled = changes[PRIVACY_ENABLED_KEY]
      ? changes[PRIVACY_ENABLED_KEY].newValue === true
      : privacyConfig.enabled;
    const sensitivity = changes[PRIVACY_SENSITIVITY_KEY]
      ? changes[PRIVACY_SENSITIVITY_KEY].newValue
      : privacyConfig.sensitivity;
    privacyConfig = {
      enabled,
      sensitivity: privacyEngineReady() ? PrivacyEngine.normalizeSensitivity(sensitivity) : 'L2',
    };
    if (enabled) ensurePrivacyData().catch(e => console.warn('[Domain Firewall] 预加载隐私数据失败', e));
  }
  if (changes[PRIVACY_FINDINGS_KEY] && externalKeys.has(PRIVACY_FINDINGS_KEY)) {
    const nv = changes[PRIVACY_FINDINGS_KEY].newValue;
    privacyFindings = trimPrivacyFindings(nv);
    privacyFindingsReady = Promise.resolve(privacyFindings);
  }

  if (changes[CONSENT_GUARD_ENABLED_KEY] || changes[CONSENT_DEFAULT_MODE_KEY] || changes[CONSENT_POLICIES_KEY]) {
    consentGuardEnabled = changes[CONSENT_GUARD_ENABLED_KEY]
      ? changes[CONSENT_GUARD_ENABLED_KEY].newValue === true
      : consentGuardEnabled;
    consentDefaultMode = changes[CONSENT_DEFAULT_MODE_KEY] && typeof ConsentPolicies !== 'undefined'
      ? ConsentPolicies.normalizeMode(changes[CONSENT_DEFAULT_MODE_KEY].newValue)
      : consentDefaultMode;
    if (changes[CONSENT_POLICIES_KEY] && typeof ConsentPolicies !== 'undefined') {
      const result = ConsentPolicies.validatePolicies(changes[CONSENT_POLICIES_KEY].newValue);
      consentPolicies = Array.isArray(result.policies) ? result.policies : [];
      consentPoliciesReady = Promise.resolve(consentPolicies);
    }
  }

  // 安全策略（总开关 / 档位）
  if (changes[SECURITY_ENABLED_KEY] || changes[SECURITY_LEVEL_KEY]) {
    const prev = { enabled: securityEnabled, level: securityLevel };
    const next = {
      enabled: (changes[SECURITY_ENABLED_KEY]
        ? changes[SECURITY_ENABLED_KEY].newValue
        : securityEnabled) !== false,
      level: normalizeSecurityLevel(changes[SECURITY_LEVEL_KEY]
        ? changes[SECURITY_LEVEL_KEY].newValue
        : securityLevel),
    };
    handleSecurityStorageChange(prev, next).catch(e => console.error('[Domain Firewall] 安全策略变更处理失败', e));
  }

  // 策略变更审计：只记外部写入，避免后台自己修数据时刷屏。
  if (externalKeys.has('mode')) {
    auditEvent({ category: 'policy', action: 'mode', detail: { from: changes.mode.oldValue, to: changes.mode.newValue } });
  }
  if (externalKeys.has('whitelist')) {
    auditEvent({
      category: 'policy', action: 'whitelist',
      detail: {
        from: Array.isArray(changes.whitelist.oldValue) ? changes.whitelist.oldValue.length : 0,
        to: Array.isArray(changes.whitelist.newValue) ? changes.whitelist.newValue.length : 0,
        ...auditListDiff(changes.whitelist.oldValue, changes.whitelist.newValue),
      },
    });
  }
  if (externalKeys.has(STREAMING_GATE_KEY)) {
    auditEvent({
      category: 'policy', action: 'streaming_gate',
      detail: { to: changes[STREAMING_GATE_KEY].newValue !== false },
    });
  }
  if (externalKeys.has(MEDIA_GRANT_TTL_KEY)) {
    auditEvent({
      category: 'policy', action: 'media_ttl_override',
      detail: { to: mediaTtlOverrideMs, level: securityLevel },
    });
  }
  if (externalKeys.has('transientTtlMs')) {
    auditEvent({
      category: 'policy', action: 'transient_ttl',
      detail: { to: changes.transientTtlMs.newValue },
    });
  }
  if (externalKeys.has('enabledRulesets')) {
    auditEvent({
      category: 'policy', action: 'rulesets',
      detail: auditListDiff(changes.enabledRulesets.oldValue, changes.enabledRulesets.newValue),
    });
  }
  if (externalKeys.has('budgetConfig')) {
    auditEvent({ category: 'policy', action: 'budget', detail: { to: changes.budgetConfig.newValue ? 'custom' : 'default' } });
  }
  if (externalKeys.has('advancedMode')) {
    auditEvent({ category: 'policy', action: 'advanced_mode', detail: { to: changes.advancedMode.newValue === true } });
  }
  if (externalKeys.has('recordRequestBody') || externalKeys.has('redactUrl')) {
    auditEvent({
      category: 'policy', action: 'record_privacy',
      detail: {
        recordRequestBody: changes.recordRequestBody ? changes.recordRequestBody.newValue === true : undefined,
        redactUrl: changes.redactUrl ? changes.redactUrl.newValue !== false : undefined,
      },
    });
  }
});

// 顶层同步注册的唤醒源（见 ensureRecordState 的说明）。必须留在脚本顶层，不能放进任何异步回调。
chrome.webRequest.onBeforeRequest.addListener(
  () => { ensureRecordState(); },
  { urls: ['<all_urls>'], types: ['main_frame'] }
);

// 拦截规则不再依赖活动标签页（见 CORE 一节），因此不再监听 tabs.onActivated / onUpdated。

// 流媒体放行的两个唤醒源必须顶层同步注册（MV3 休眠后异步注册的监听器唤不醒 SW）。
// onErrorOccurred 回调先做同步预筛再 await，降低每个失败请求都唤醒后台的代价。
chrome.webRequest.onErrorOccurred.addListener((details) => {
  if (streamingGateEnabled === false) return;
  if (!securityEnabled) return;
  if (!(details.tabId > 0)) return;
  // Chromium 对 DNR block 报 net::ERR_BLOCKED_BY_CLIENT；Firefox 的 DNR block
  // 实测报 NS_ERROR_ABORT。两者都只在下面的 media 扩展名/资源类型同步预筛之后
  // 才进入媒体放行，避免把任意网络中断当成放行理由。
  if (details.error !== 'net::ERR_BLOCKED_BY_CLIENT' && details.error !== 'NS_ERROR_ABORT') return;
  if (details.type !== 'media' && details.type !== 'xmlhttprequest' && details.type !== 'other') return;
  if (!MEDIA_URL_RE.test(details.url)) return;
  handleMediaGrantBlocked(details);
}, { urls: ['<all_urls>'] });

chrome.tabs.onRemoved.addListener((tabId) => {
  // 同步先移除内存会话，再异步撤销规则（撤销走队列外，且不在 dnrQueue 内）。
  mediaSessions.delete(tabId);
  clearMediaTabActivation(tabId).catch(() => {});
  clearMediaOffer(tabId);
  scheduleMediaSessionsSave();
  mediaGrantQueue(async () => {
    await ensureMediaStateLoaded();
    await revokeTabFromMediaRulesInternal(tabId, 'revoked');
  }).catch(e => console.error('[Domain Firewall] 关闭标签页后撤销媒体放行失败', e));
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === CORE_RETRY_ALARM) {
    // 在队列外触发：scheduleRulesUpdate 自己会进 dnrQueue。
    scheduleRulesUpdate().catch(e => console.error('[Domain Firewall] 重试写入防火墙规则失败', e));
    return;
  }
  if (alarm.name === EXPIRY_ALARM_NAME) expiryAlarmAt = 0;
  else if (alarm.name !== SWEEP_ALARM_NAME) return;
  Promise.allSettled([
    sweepExpiredTransientRules().catch(e => console.error('[Domain Firewall] sweep 失败', e)),
    sweepExpiredMediaGrants().catch(e => console.error('[Domain Firewall] 媒体 sweep 失败', e)),
    sweepConsentSessions().catch(e => console.error('[Domain Firewall] 同意会话 sweep 失败', e)),
  ]).then(() => scheduleExpiryAlarm());   // 还有没到期的，就按最近的一个再排一次
});

chrome.runtime.onInstalled.addListener(() => {
  ensureSweepAlarm();
  applyMode().catch(e => console.error('[Domain Firewall] applyMode 失败', e));
  validateStoredState().catch(e => console.error('[Domain Firewall] 安装后存储校验失败', e));
  reconcileRulesAndState('installed').catch(e => console.error('[Domain Firewall] 安装后对账失败', e));
});
chrome.runtime.onStartup.addListener(() => {
  ensureSweepAlarm();
  applyMode().catch(e => console.error('[Domain Firewall] applyMode 失败', e));
  validateStoredState().catch(e => console.error('[Domain Firewall] 启动后存储校验失败', e));
});

if (chrome.tabs && chrome.tabs.onRemoved) {
  chrome.tabs.onRemoved.addListener((tabId) => {
    for (const [id, s] of consentSessions) {
      if (s.tabId === tabId) finishConsentSession(id, 'tab_closed').catch(() => {});
    }
  });
}

// 页面跳转/刷新时结束该标签页的旧会话并清掉隔离规则；否则旧规则会继续拦新页面。
if (chrome.tabs && chrome.tabs.onUpdated) {
  chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
    if (!changeInfo || (!changeInfo.url && changeInfo.status !== 'loading')) return;
    for (const [id, s] of consentSessions) {
      if (s.tabId === tabId) finishConsentSession(id, 'navigated').catch(() => {});
    }
  });
}

if (chrome.runtime.onSuspend) {
  chrome.runtime.onSuspend.addListener(() => {
    flushLogs();
    flushAudit();
    flushPrivacyFindings();
    persistMediaOffersNow();
    persistConsentSessionsNow().catch(() => {});
  });
}

ensureSweepAlarm();
ensureSecurityConfig()
  .then(() => ensurePrivacyConfig())
  .then(() => ensureConsentPolicies())
  .then(() => ensureConsentSessionsRestored())
  .then(() => validateStoredState())
  .catch(e => console.error('[Domain Firewall] 初始化安全策略/隐私/存储校验失败', e));
applyMode().catch(e => console.error('[Domain Firewall] applyMode 失败', e));
// 启动对账：清理上一次浏览器会话遗留的媒体规则；浏览器重启后 storage.session 已清空。
ensureMediaStateLoaded()
  .then(() => reconcileRulesAndState('startup'))
  .catch(e => console.error('[Domain Firewall] 初始化流媒体状态/对账失败', e));