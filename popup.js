// ============ 状态读写 ============
async function getState() {
  return chrome.storage.local.get({
    mode: 'block',
    whitelist: [],
    advancedMode: false,
  });
}

// ============ 域名校验（PSL） ============
// 与 background.js 的 normalizeWhitelistEntry 保持同一套规则：
// 输入可以是裸域名、带端口/路径的字符串或完整 URL；中文域名会转成 punycode 后保存
// （DNR 只接受 ASCII 域名）。保存的就是用户填的粒度：cdn.example.com 只放行它自己及其子域名。
function normalizeDomain(input) {
  const raw = (input || '').trim().toLowerCase();
  if (!raw) return null;

  let u;
  try {
    // URL 解析会去掉协议 / 端口 / 路径，并把 IDN 转成 punycode；空白、非法端口会直接抛错
    u = new URL(raw.includes('://') ? raw : `http://${raw}`);
  } catch { return null; }
  if (u.username || u.password) return null;      // user@host 之类的写法一律拒绝

  const s = u.hostname.replace(/\.+$/, '');
  if (!s || s.length > 253 || !s.includes('.')) return null;
  for (const label of s.split('.')) {              // 每段 1–63 字符，首尾必须是字母或数字
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return null;
  }
  // 公共后缀（co.uk / github.io）不能进白名单：会放行整个后缀下的所有站点
  if (typeof getRootDomain === 'function' && getRootDomain(s) === null) return null;
  return s;
}

// ============ 模式文案 ============
function modeText(mode) {
  return {
    block: '拦截模式：仅允许页面自身站点（含子域名）及白名单通信',
    record: '记录模式：不拦截，记录所有请求',
    off: '关闭：不拦截也不记录',
  }[mode] || mode;
}

// ============ 白名单渲染 ============
function renderWhitelist(list) {
  const box = document.getElementById('whitelist');
  box.innerHTML = '';
  if (!list.length) {
    box.innerHTML = '<div class="hint">暂无白名单</div>';
    return;
  }
  for (const d of list) {
    const item = document.createElement('div');
    item.className = 'whitelist-item';
    const span = document.createElement('span');
    span.textContent = d;
    const btn = document.createElement('button');
    btn.textContent = '删除';
    btn.onclick = async () => {
      const { whitelist } = await getState();
      await chrome.storage.local.set({
        whitelist: whitelist.filter(x => x !== d),
      });
    };
    item.append(span, btn);
    box.appendChild(item);
  }
}

// ============ 拾取按钮可用性 ============
function setPickerEnabled(enabled, reason) {
  const btn = document.getElementById('pick-element');
  if (!btn) return;
  btn.disabled = !enabled;
  btn.title = enabled ? '' : (reason || '');
}

function isPickableUrl(url) {
  if (!url) return false;
  return url.startsWith('http://') || url.startsWith('https://');
}

// ============ 提示（替代 alert）============
// 弹窗里的 alert() 在不同浏览器里表现不一致（Firefox 的弹窗里可能被吞掉），改用页内提示。
let noticeTimer = null;
function showNotice(text, kind = 'error', sticky = false) {
  const el = document.getElementById('notice');
  if (!el) return;
  el.textContent = text;
  el.className = 'notice ' + kind;
  el.hidden = false;
  if (noticeTimer) { clearTimeout(noticeTimer); noticeTimer = null; }
  if (!sticky) noticeTimer = setTimeout(() => { el.hidden = true; }, 9000);
}

// ============ 防火墙规则状态（2.8-H） ============
// 后台写 CORE 规则失败时会把状态放进 storage.session；这里常驻提示，不自动消失。
let coreNoticeShown = false;
async function refreshCoreStatus() {
  const el = document.getElementById('notice');
  if (!el) return;
  let status = null;
  try {
    const v = await chrome.storage.session.get({ coreRuleStatus: null });
    status = v.coreRuleStatus;
  } catch { return; }
  if (status && status.ok === false) {
    coreNoticeShown = true;
    showNotice(
      '防火墙规则没有写入成功，当前可能没有在拦截（' + String(status.reason || '未知原因').slice(0, 80) + '）。' +
      '后台已自动重试 ' + (status.attempts || 1) + ' 次；也可以在上方重新选择一次模式再试。',
      'error', true);
  } else if (coreNoticeShown) {
    coreNoticeShown = false;
    el.hidden = true;
  }
}

// ============ 站点访问权限 ============
// 拦截本身（DNR 的 block）不需要主机权限，但记录模式（webRequest）和元素拾取（content script）需要。
// Chrome / Edge / Opera 用户可以把"网站访问权限"改成"点击时"，Firefox 默认不授予主机权限——两边都可能缺。
async function hasAllSitesAccess() {
  try { return await chrome.permissions.contains({ origins: ['<all_urls>'] }); }
  catch { return true; }   // 无法判断时不打扰用户
}

async function refreshHostWarning() {
  const el = document.getElementById('host-warning');
  if (el) el.hidden = await hasAllSitesAccess();
}

// ============ 安全策略摘要（2.7-C） ============
async function loadSecuritySummary() {
  const el = document.getElementById('security-summary');
  if (!el) return;
  try {
    const res = await chrome.runtime.sendMessage({ type: 'security-policy' });
    if (!res || !res.ok) throw new Error('no policy');
    if (res.enabled === false) {
      el.textContent = '安全策略：已关闭（只认白名单，不自动/手动放行）';
    } else if (res.autoGrant === false) {
      el.textContent = `安全策略：${res.label}（不自动放行，仅手动放行 1 分钟）`;
    } else {
      const ttl = Math.max(1, Math.round(Number(res.effectiveTtlMs || res.ttlMs || 0) / 60000));
      el.textContent = `安全策略：${res.label} · 每页 ${res.maxHostsPerTab} 域名 / ${ttl} 分钟`;
    }
  } catch {
    el.textContent = '';
  }
}

// ============ 流媒体放行摘要 ============
const OFFER_REASON_TEXT = Object.freeze({
  manual_required: '封闭档位不自动放行',
  limit_reached: '已到当前档位的域名上限',
  failed: '放行失败',
});

async function refreshMediaSummary(tab) {
  const summary = document.getElementById('media-summary');
  const btn = document.getElementById('media-revoke');
  const offerSection = document.getElementById('media-offer-section');
  const offerText = document.getElementById('media-offer');
  const offerBtn = document.getElementById('media-offer-grant');
  const ignoreBtn = document.getElementById('media-offer-ignore');
  if (!summary || !btn) return;

  let gateEnabled = true;
  let securityEnabled = true;
  try {
    const v = await chrome.storage.local.get({ streamingGateEnabled: true, securityEnabled: true });
    gateEnabled = v.streamingGateEnabled !== false;
    securityEnabled = v.securityEnabled !== false;
  } catch { /* 忽略 */ }
  if (offerSection) offerSection.hidden = true;
  if (!securityEnabled) {
    summary.textContent = '安全策略已在设置中关闭';
    btn.disabled = true;
    btn.onclick = null;
    return;
  }
  if (!gateEnabled) {
    summary.textContent = '流媒体临时放行已在设置中关闭';
    btn.disabled = true;
    btn.onclick = null;
    return;
  }

  let grants = [];
  let offers = [];
  try {
    const res = await chrome.runtime.sendMessage({ type: 'media-grants-list' });
    if (res && Array.isArray(res.grants)) grants = res.grants;
    if (res && Array.isArray(res.offers)) offers = res.offers;
  } catch { /* 后台尚未就绪 */ }

  const tabId = tab && Number.isInteger(tab.id) ? tab.id : null;
  const active = tabId == null ? [] : grants.filter(g =>
    g && g.state === 'active' && Array.isArray(g.holders) && g.holders.includes(tabId));
  const hosts = [...new Set(active.map(g => g.host).filter(Boolean))];
  summary.textContent = `本页播放中：临时放行 ${hosts.length} 个域名`;
  btn.disabled = hosts.length === 0;
  btn.onclick = hosts.length ? async () => {
    btn.disabled = true;
    try { await chrome.runtime.sendMessage({ type: 'media-grants-revoke', tabId }); } catch { /* 忽略 */ }
    await refreshMediaSummary(tab);
  } : null;

  const offer = tabId == null ? null : offers.find(o => Number(o.tabId) === tabId && o && o.host);
  if (offer && offerSection && offerText && offerBtn && ignoreBtn) {
    offerSection.hidden = false;
    offerText.textContent =
      `本页要用的 ${offer.host} 被拦下了（${OFFER_REASON_TEXT[offer.reason] || offer.reason || '被拦截'}）。` +
      '可以手动临时放行 1 分钟；只对这一个域名生效。';
    offerBtn.disabled = false;
    offerBtn.onclick = async () => {
      offerBtn.disabled = true;
      let res = null;
      try {
        res = await chrome.runtime.sendMessage({ type: 'manual-grant', tabId, host: offer.host });
      } catch (e) {
        res = { ok: false, error: String(e) };
      }
      if (!res || !res.ok) {
        showNotice('临时放行失败：' + ((res && (res.error || res.reason)) || '未知错误'));
      }
      await refreshMediaSummary(tab);
    };
    ignoreBtn.onclick = async () => {
      try { await chrome.runtime.sendMessage({ type: 'media-offer-clear', tabId }); } catch { /* 忽略 */ }
      await refreshMediaSummary(tab);
    };
  }
}

// ============ 初始化 ============
async function init() {
  const state = await getState();

  const radios = document.querySelectorAll('input[name="mode"]');
  const statusEl = document.getElementById('status');
  const refreshStatus = (mode) => {
    statusEl.className = 'status ' + mode;
    statusEl.textContent = modeText(mode);
    radios.forEach(r => { r.checked = r.value === mode; });
  };
  refreshStatus(state.mode);
  radios.forEach(r => {
    r.onchange = async () => {
      if (r.checked) await chrome.storage.local.set({ mode: r.value });
    };
  });

  const domainEl = document.getElementById('current-domain');
  let currentTab = null;
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    currentTab = tab || null;
    if (tab && tab.url) {
      domainEl.textContent = new URL(tab.url).hostname;
    } else {
      domainEl.textContent = '无法解析';
    }
  } catch {
    domainEl.textContent = '无法解析';
  }

  const consentBtn = document.getElementById('consent-reject');
  const consentHint = document.getElementById('consent-policy');
  const consentModeEl = document.getElementById('consent-page-policy');

  // ---- 2.8.4：本页策略 ----
  // 站点不由弹窗决定：只发 tabId，后台用 chrome.tabs.get(tabId).url 推导 host。
  // 这样即使消息被改写（例如塞进 host:'victim.test'），也只能改真实页面所属站点。
  const CONSENT_MODE_LABELS = { ask: '询问', observe: '纯观察', quarantine: '拒绝并隔离', allow: '不自动处理' };
  const consentTabId = currentTab && Number.isInteger(currentTab.id) ? currentTab.id : null;
  let consentPolicyBusy = false;

  function describeConsentPolicy(res) {
    if (!res || !res.ok) {
      if (res && res.error === 'bad_page') return '此页面不支持设置（仅 http/https 网页）';
      if (res && res.error === 'no_tab') return '当前标签页不可用';
      return '无法读取本页策略';
    }
    if (res.enabled !== true) return '同意弹窗守卫未启用（' + (CONSENT_MODE_LABELS[res.mode] || res.mode) + '）';
    const label = CONSENT_MODE_LABELS[res.mode] || res.mode;
    if (res.source === 'site') return '本站自定义：' + label;
    if (res.source === 'parent') return '本页策略：' + label + '（继承父域规则，非本站自定义）';
    return '本页策略：' + label + '（继承默认，非本站自定义）';
  }

  async function refreshConsentPolicy() {
    if (!consentHint) return;
    if (consentTabId == null) {
      if (consentModeEl) { consentModeEl.disabled = true; consentModeEl.value = ''; }
      consentHint.textContent = '当前页面不可操作';
      return;
    }
    let res = null;
    try {
      res = await chrome.runtime.sendMessage({ type: 'consent-policy-current', tabId: consentTabId });
    } catch (e) {
      res = { ok: false, error: String(e) };
    }
    if (consentModeEl) {
      const blocked = !res || !res.ok;
      consentModeEl.disabled = blocked || consentPolicyBusy;
      // 下拉回显的是"本站配置"：有本站条目就显示它，否则显示"继承默认"。
      // 实际生效档位（可能是继承默认/父域）由下面的 hint 文案说清楚，避免把继承值误当成已配置。
      consentModeEl.value = (!blocked && res.source === 'site')
        ? String(res.exactMode || res.mode || 'ask')
        : '';
    }
    consentHint.textContent = describeConsentPolicy(res);
    return res;
  }

  if (consentModeEl) {
    consentModeEl.onchange = async () => {
      if (consentTabId == null) return;
      const nextMode = consentModeEl.value;   // '' = 继承默认（删除本站条目）
      consentPolicyBusy = true;
      consentModeEl.disabled = true;
      try {
        const res = await chrome.runtime.sendMessage({
          type: 'consent-policy-set', tabId: consentTabId, mode: nextMode,
        });
        if (!res || !res.ok) {
          showNotice('本页策略保存失败：' + ((res && (res.error === 'bad_page'
            ? '此页面不支持设置（仅 http/https 网页）'
            : res.error)) || '未知错误'));
        } else if (nextMode === '') {
          showNotice('已改为继承默认策略', 'ok');
        } else {
          showNotice('已保存本页策略：' + (CONSENT_MODE_LABELS[nextMode] || nextMode) + '（已打开的页面刷新后按新策略处理）', 'ok');
        }
      } catch (e) {
        showNotice('本页策略保存失败：' + (e && e.message ? e.message : String(e)));
      } finally {
        consentPolicyBusy = false;
        await refreshConsentPolicy();
      }
    };
  }
  await refreshConsentPolicy();
  const consentReport = document.getElementById('consent-report');
  const refreshConsentReport = async () => {
    if (!consentReport) return;
    try {
      const r = await chrome.runtime.sendMessage({ type: 'consent-session-list' });
      const tabId = currentTab && Number.isInteger(currentTab.id) ? currentTab.id : null;
      const s = r && Array.isArray(r.sessions)
        ? r.sessions.find(x => x && x.tabId === tabId)
        : null;
      if (!s) { consentReport.textContent = ''; return; }
      const cookie = (s.findings || []).filter(f => f.cookieHeaderPresent).length;
      const auth = (s.findings || []).filter(f => f.authHeaderPresent).length;
      const verb = s.mode === 'quarantine' ? (s.quarantineError ? '隔离规则创建失败' : '隔离中') : '观察中';
      const reject = { confirmed: '拒绝已确认', unconfirmed: '拒绝未确认', attempted: '拒绝待确认', verifying: '拒绝待确认' }[s.rejectState] || '';
      consentReport.textContent = `${verb}${reject ? '·' + reject : ''}：${(s.findings || []).length} 条请求，带 Cookie ${cookie}，带 Authorization ${auth}`;
    } catch { consentReport.textContent = ''; }
  };
  refreshConsentReport();
  if (consentBtn) {
    consentBtn.onclick = async () => {
      if (!currentTab || !Number.isInteger(currentTab.id)) {
        consentHint.textContent = '当前页面不可操作';
        return;
      }
      consentBtn.disabled = true;
      try {
        const res = await chrome.tabs.sendMessage(currentTab.id, { type: 'consent-reject' });
        if (res && res.ok && res.state === 'confirmed') {
          consentHint.textContent = '已点击拒绝；CMP 已确认关闭';
        } else if (res && res.ok && res.state === 'unconfirmed') {
          consentHint.textContent = '已点击拒绝，但 CMP 未确认；请检查弹窗';
        } else if (res && res.ok && res.state === 'unobserved') {
          consentHint.textContent = '已点击拒绝；当前策略不建立会话';
        } else {
          consentHint.textContent = res && res.ok
            ? '已点击拒绝；正在等待 CMP 确认'
            : '未找到可点击的拒绝按钮，请手动处理';
        }
        setTimeout(refreshConsentReport, 500);
      } catch {
        consentHint.textContent = '未找到同意弹窗，或页面未加载脚本';
      } finally {
        consentBtn.disabled = false;
      }
    };
  }

  if (!currentTab || !isPickableUrl(currentTab.url)) {
    setPickerEnabled(false, '此页面不支持拾取（仅 http/https）');
  } else {
    setPickerEnabled(true);
  }

  await refreshMediaSummary(currentTab);
  await loadSecuritySummary();
  await refreshCoreStatus();

  // 缺少"所有网站"访问权限时给出提示与授权入口
  await refreshHostWarning();
  const grantBtn = document.getElementById('grant-host');
  if (grantBtn) {
    grantBtn.onclick = async () => {
      try {
        const granted = await chrome.permissions.request({ origins: ['<all_urls>'] });
        if (!granted) showNotice('未授予权限。请按下方说明在浏览器的扩展管理页里手动开启。');
      } catch {
        // Firefox 的弹窗里请求权限可能失败（弹窗会因权限提示失焦而关闭）
        showNotice('无法在弹窗里请求权限，请按下方说明在浏览器的扩展管理页里手动开启。');
      }
      refreshHostWarning();
    };
  }
  if (chrome.permissions && chrome.permissions.onAdded) {
    chrome.permissions.onAdded.addListener(refreshHostWarning);
    chrome.permissions.onRemoved.addListener(refreshHostWarning);
  }

  const advEl = document.getElementById('advanced-mode');
  advEl.checked = !!state.advancedMode;
  advEl.onchange = () => {
    chrome.storage.local.set({ advancedMode: advEl.checked });
  };

  // ---------- 元素拾取：ping 握手 ----------
  document.getElementById('pick-element').onclick = async () => {
    if (!currentTab || !currentTab.id) {
      showNotice('无法获取当前标签页');
      return;
    }

    // 1. 先 ping，确认 content script 已注入
    let alive = false;
    try {
      const pong = await chrome.tabs.sendMessage(currentTab.id, { type: 'ping' });
      alive = (pong === 'pong');
    } catch {
      alive = false;
    }

    if (!alive) {
      if (!(await hasAllSitesAccess())) {
        showNotice('尚未授予「所有网站」访问权限，无法在页面里拾取元素。请先点上方的“授予权限”，或按说明在扩展管理页里开启。');
      } else {
        showNotice(
          '拾取功能需要先刷新页面。\n' +
          '原因：扩展重载后，已打开的页面里运行的是旧的 content script。\n' +
          '解决：在当前页面按 F5 刷新，然后重新点此按钮。'
        );
      }
      return;
    }

    // 2. 启动拾取
    try {
      await chrome.tabs.sendMessage(currentTab.id, { type: 'start-picker' });
      window.close();
    } catch (e) {
      showNotice('启动拾取失败：' + (e && e.message ? e.message : String(e)));
    }
  };

  renderWhitelist(state.whitelist);

  const inputEl = document.getElementById('new-whitelist');
  const addBtn = document.getElementById('add-whitelist');

  const doAdd = async () => {
    const d = normalizeDomain(inputEl.value);
    if (!d) {
      showNotice('请输入有效域名，例如 cdn.example.com\n· 公共后缀（如 co.uk、github.io）不被接受\n· 中文域名会转成 punycode（xn--…）保存');
      return;
    }
    const { whitelist } = await getState();
    if (whitelist.includes(d)) {
      inputEl.value = '';
      return;
    }
    await chrome.storage.local.set({ whitelist: [...whitelist, d] });
    inputEl.value = '';
  };

  addBtn.onclick = doAdd;
  inputEl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') { e.preventDefault(); doAdd(); }
  });

  document.getElementById('open-options').onclick = () => {
    chrome.runtime.openOptionsPage();
  };

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local') return;
    if (changes.mode) refreshStatus(changes.mode.newValue);
    if (changes.consentSitePolicies || changes.consentGuardEnabled || changes.consentGuardDefaultMode) {
      if (!consentPolicyBusy) refreshConsentPolicy();
    }
    if (changes.whitelist) renderWhitelist(changes.whitelist.newValue || []);
    if (changes.advancedMode) advEl.checked = !!changes.advancedMode.newValue;
    if (changes.mediaGrants || changes.streamingGateEnabled || changes.securityEnabled) {
      refreshMediaSummary(currentTab);
      loadSecuritySummary();
    }
    if (changes.securityLevel) loadSecuritySummary();
  });

  // 封闭档位的手动入口存在 storage.session（mediaOffers），单独监听一下。
  try {
    chrome.storage.session.onChanged.addListener((changes) => {
      if (changes && changes.mediaOffers) refreshMediaSummary(currentTab);
      if (changes && changes.consentActiveSessions) refreshConsentReport();
      if (changes && changes.coreRuleStatus) refreshCoreStatus();
    });
  } catch { /* 老版本浏览器没有 storage.session */ }
}

init().catch(e => {
  console.error('[Domain Firewall popup] 初始化失败', e);
  const statusEl = document.getElementById('status');
  if (statusEl) {
    statusEl.className = 'status off';
    statusEl.textContent = '初始化失败：' + e;
  }
});