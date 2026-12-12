// ============================================================================
// 状态
// ============================================================================
let allLogs = [];
let renderedLogs = [];
let renderTimer = null;

let pickerRules = [];
let customRules = [];
let customBatches = [];

let activeBatchPort = null;
let mediaGrants = [];
let auditEvents = [];
let securityInfo = null;
let privacyFindings = [];
let privacyConfig = { enabled: false, sensitivity: 'L2' };
let consentPoliciesState = [];
let consentActiveSessions = [];
let consentHistorySessions = [];
let consentGuardEnabledState = false;
let consentDefaultModeState = 'ask';
let consentRefreshTimer = null;

const CONSENT_MODE_LABELS = Object.freeze({
  ask: '询问', observe: '纯观察', quarantine: '拒绝并隔离', allow: '不自动处理',
});
const CONSENT_END_REASON_LABELS = Object.freeze({
  ended: '手动结束', expired: '到期', tab_closed: '标签页关闭',
  navigated: '跳转/刷新', replaced: '策略变更', policy_changed: '策略变更',
});
const CONSENT_REJECT_LABELS = Object.freeze({
  attempted: '待确认', verifying: '待确认', confirmed: '已确认',
  unconfirmed: '未确认', unobserved: '未观察',
});

const PRIVACY_RISK_LABELS = Object.freeze({
  known_tracker: '已知追踪',
  declared_vendor: '已登记厂商',
  unknown_third_party: '未知第三方',
  same_site: '同站请求',
  same_host: '同站请求（旧记录）',
});
const PRIVACY_SIGNAL_LABELS = Object.freeze({
  known_tracker_domain: '命中已知追踪域名',
  declared_vendor: '有厂商映射',
  different_site: '跨站',
  third_party: '第三方',
  same_site: '同站（eTLD+1）',
  different_host: '跨主机（旧记录）',
  same_host: '同主机（旧记录）',
  beacon_request: 'ping/beacon 请求',
});

const SECURITY_LEVEL_ORDER = ['lenient', 'standard', 'strict', 'closed'];
const AUDIT_CATEGORY_LABELS = Object.freeze({
  policy: '策略变更',
  grant: '放行与收回',
  boundary: '信任边界',
  maintenance: '自动对账',
});

const MEDIA_REASON_TEXT = Object.freeze({
  playlist_blocked: '播放器要的播放清单被拦住了，已临时放行',
  limit_reached: '本标签页已放行到当前档位的域名上限，这个域名没有放行',
  failed: '放行失败：无法确定发起页面或媒体域名',
  manual_required: '封闭档位不自动放行；可在弹窗里手动临时放行 1 分钟',
  manual_grant: '手动临时放行（1 分钟，单次）',
  security_disabled: '安全策略已关闭，不自动放行',
  policy_changed: '安全档位变更，旧放行已收回',
});

const BATCH_PROGRESS_KEY = 'batch-progress';
const CORE_STATUS_KEY = 'coreRuleStatus';

// ============================================================================
// 工具函数
// ============================================================================
function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtTime(ts) {
  return ts ? new Date(ts).toLocaleString() : '-';
}

function fmtMediaRemain(expiresAt) {
  if (!expiresAt) return '';
  const remain = Number(expiresAt) - Date.now();
  if (remain <= 0) return '已到期';
  const min = Math.ceil(remain / 60000);
  if (min < 60) return min + ' 分钟后到期';
  const hr = Math.floor(min / 60);
  if (hr < 24) return hr + ' 小时 ' + (min % 60) + ' 分钟后到期';
  return Math.floor(hr / 24) + ' 天 ' + (hr % 24) + ' 小时后到期';
}

async function loadStreamingGateConfig() {
  const v = await chrome.storage.local.get({ streamingGateEnabled: true });
  document.getElementById('streaming-gate-enabled').checked = v.streamingGateEnabled !== false;
  renderSecurityPolicySummary();
}

// ============================================================================
// 安全策略（2.7-C）
// ============================================================================
async function loadSecurity() {
  let info = null;
  try {
    const res = await chrome.runtime.sendMessage({ type: 'security-policy' });
    if (res && res.ok) info = res;
  } catch { /* 后台未就绪时回退到直接读 storage */ }
  if (!info) {
    const v = await chrome.storage.local.get({ securityEnabled: true, securityLevel: 'standard' });
    info = {
      ok: true,
      enabled: v.securityEnabled !== false,
      level: SECURITY_LEVEL_ORDER.includes(v.securityLevel) ? v.securityLevel : 'standard',
      label: v.securityLevel || 'standard',
      autoGrant: true,
      maxHostsPerTab: 5,
      effectiveTtlMs: 5 * 60 * 1000,
      resourceTypes: ['media', 'xmlhttprequest'],
      pauseRevokes: false,
      levels: SECURITY_LEVEL_ORDER,
      table: {},
    };
  }
  securityInfo = info;
  renderSecurity();
  renderSecurityPolicySummary();
}

function renderWhitelistReadonly(list) {
  const box = document.getElementById('whitelist-readonly');
  if (!box) return;
  box.replaceChildren();
  if (!Array.isArray(list) || list.length === 0) {
    box.textContent = '暂无白名单';
    return;
  }
  const ul = document.createElement('ul');
  ul.style.margin = '6px 0 0';
  ul.style.paddingLeft = '20px';
  for (const entry of list) {
    const li = document.createElement('li');
    li.className = 'mono';
    li.textContent = String(entry);
    ul.appendChild(li);
  }
  box.appendChild(ul);
}

async function loadWhitelistReadonly() {
  const v = await chrome.storage.local.get({ whitelist: [] });
  renderWhitelistReadonly(Array.isArray(v.whitelist) ? v.whitelist : []);
}

function coreRuleStatusText(st) {
  if (!st || st.ok !== false) return '';
  const attempts = Number.isInteger(st.attempts) ? st.attempts : 0;
  const max = Number.isInteger(st.maxAttempts) ? st.maxAttempts : 5;
  if (st.state === 'exhausted' || attempts >= max) return '拦截规则未能生效，请重建规则';
  return `拦截规则写入失败，正在重试（第 ${attempts}/${max} 次）`;
}

async function loadCoreRuleStatus() {
  const el = document.getElementById('core-rule-status');
  if (!el) return;
  let st = null;
  try {
    const r = await chrome.storage.session.get({ [CORE_STATUS_KEY]: null });
    st = r ? r[CORE_STATUS_KEY] : null;
  } catch { /* 老版本浏览器没有 storage.session */ }
  const text = coreRuleStatusText(st);
  el.textContent = text;
  el.className = 'msg' + (st && st.state === 'exhausted' ? ' error' : '');
  el.style.display = text ? 'block' : 'none';
  el.title = st && st.reason ? String(st.reason) : '';
}

function levelCardHtml(level) {
  const p = (securityInfo.table && securityInfo.table[level]) || {};
  const checked = level === securityInfo.level;
  const tag = p.autoGrant === false ? '<span class="tag">仅手动</span>' : '';
  return `<label class="policy-item${checked ? ' checked' : ''}">
    <input type="radio" name="security-level" value="${esc(level)}" ${checked ? 'checked' : ''}>
    <span class="policy-name">${esc(p.label || level)}${tag}</span>
    <span class="policy-desc">${esc(p.summary || '')}</span>
  </label>`;
}

function renderSecurity() {
  if (!securityInfo) return;
  const enabledEl = document.getElementById('security-enabled');
  enabledEl.checked = securityInfo.enabled !== false;

  const levels = Array.isArray(securityInfo.levels) && securityInfo.levels.length
    ? securityInfo.levels : SECURITY_LEVEL_ORDER;
  const box = document.getElementById('security-levels');
  box.innerHTML = levels.map(levelCardHtml).join('');
  box.querySelectorAll('input[name="security-level"]').forEach(input => {
    input.onchange = async () => {
      if (!input.checked) return;
      const status = document.getElementById('security-status');
      status.textContent = '正在切换档位并收回旧放行…';
      status.className = 'msg';
      await chrome.storage.local.set({ securityLevel: input.value });
      setTimeout(loadSecurity, 400);
    };
  });

  const p = securityInfo;
  const status = document.getElementById('security-status');
  status.textContent = p.enabled === false
    ? '已关闭：只认白名单，不自动放行、无手动放行'
    : `当前档位：${p.label || p.level}`;
  status.className = 'msg ' + (p.enabled === false ? 'error' : 'ok');
}

function renderSecurityPolicySummary() {
  const el = document.getElementById('media-policy-summary');
  if (!el || !securityInfo) return;
  const p = securityInfo;
  if (p.enabled === false) {
    el.textContent = '安全策略总开关已关闭：不自动放行';
    return;
  }
  const ttl = Math.max(1, Math.round(Number(p.effectiveTtlMs || p.ttlMs || 0) / 60000));
  const types = Array.isArray(p.resourceTypes) && p.resourceTypes.length
    ? p.resourceTypes.join(' + ') : '—';
  if (p.autoGrant === false) {
    el.textContent = `当前：${p.label || p.level} · 不自动放行，仅手动放行 1 分钟`;
  } else {
    el.textContent = `当前：${p.label || p.level} · 每标签页 ${p.maxHostsPerTab} 个域名 / ${ttl} 分钟 · ${types}`
      + (p.pauseRevokes ? ' · 暂停即收回' : '');
  }
}

async function setSecurityEnabled(enabled) {
  const status = document.getElementById('security-status');
  status.textContent = enabled ? '正在启用…' : '正在关闭并收回全部放行…';
  status.className = 'msg';
  await chrome.storage.local.set({ securityEnabled: !!enabled });
  setTimeout(loadSecurity, 500);
}

// ============================================================================
// 审计报告（2.7-A）
// ============================================================================
async function loadAudit() {
  const v = await chrome.storage.local.get({ auditEvents: [] });
  auditEvents = Array.isArray(v.auditEvents) ? v.auditEvents.filter(e => e && e.category) : [];
  renderAudit();
}

function auditDetailText(ev) {
  const d = ev && ev.detail;
  const parts = [];
  if (ev && ev.reason) parts.push(ev.reason);
  if (d && typeof d === 'object') {
    for (const [k, v] of Object.entries(d)) {
      if (v === undefined || v === null || v === '') continue;
      let s;
      try { s = typeof v === 'object' ? JSON.stringify(v) : String(v); }
      catch { s = '[object]'; }
      // 不在数据层截断；由审计表格的最大高度 + 内部滚动展示完整说明。
      parts.push(k + '=' + s);
      if (parts.length >= 6) break;
    }
  }
  return parts.join('；');
}

function renderAudit() {
  const tbody = document.getElementById('audit-body');
  if (!tbody) return;
  const filter = document.getElementById('audit-filter').value;
  const list = [...auditEvents]
    .filter(e => !filter || e.category === filter)
    .sort((a, b) => (b.at || 0) - (a.at || 0))
    .slice(0, 100);
  document.getElementById('audit-count').textContent =
    `显示 ${list.length} 条 / 共 ${auditEvents.length} 条`;
  if (!list.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty">暂无审计事件</td></tr>';
    return;
  }
  tbody.innerHTML = list.map(e => {
    const site = [e.site, e.host].filter(Boolean).join(' → ');
    const rules = Array.isArray(e.ruleIds) && e.ruleIds.length
      ? '<span class="mono">' + e.ruleIds.slice(0, 6).map(esc).join(', ') + '</span>' : '';
    return `<tr>
      <td>${fmtTime(e.at)}</td>
      <td><span class="audit-cat ${esc(e.category)}">${esc(AUDIT_CATEGORY_LABELS[e.category] || e.category)}</span></td>
      <td class="mono">${esc(e.action)}</td>
      <td><span class="audit-result ${esc(e.result || '')}">${esc(e.result || 'ok')}</span></td>
      <td class="mono audit-site"><div class="cell-scroll">${esc(site)}</div></td>
      <td><div class="audit-detail">${esc(auditDetailText(e))}</div></td>
      <td><div class="cell-scroll">${rules || '<span class="muted">—</span>'}</div></td>
    </tr>`;
  }).join('');
}

function auditPolicyTableHtml(table) {
  const levels = SECURITY_LEVEL_ORDER.filter(l => table && table[l]);
  if (!levels.length) return '<p class="muted">（未取到策略表）</p>';
  return `<table>
    <thead><tr><th>档位</th><th>自动放行</th><th>每标签页域名上限</th><th>保留时长</th><th>放行类型</th><th>暂停即收回</th><th>手动放行</th></tr></thead>
    <tbody>${levels.map(level => {
      const p = table[level];
      const ttl = Math.round(Number(p.ttlMs || 0) / 60000);
      return `<tr>
        <td><strong>${esc(p.label || level)}</strong>（${esc(level)}）</td>
        <td>${p.autoGrant ? '是' : '否（仅手动）'}</td>
        <td>${p.autoGrant ? p.maxHostsPerTab : '—'}</td>
        <td>${p.autoGrant ? ttl + ' 分钟' : '—'}</td>
        <td>${esc((p.resourceTypes || []).join(' + '))}</td>
        <td>${p.pauseRevokes ? '是' : '否'}</td>
        <td>${p.manualAllowed ? '单域名 ' + Math.round(Number(p.manualTtlMs || 60000) / 60000) + ' 分钟' : '否'}</td>
      </tr>`;
    }).join('')}</tbody>
  </table>`;
}

async function buildAuditReportHtml() {
  const [raw, grantsRes, budgetRes] = await Promise.all([
    chrome.storage.local.get({ auditEvents: [], pickerRules: [], customRules: [], customBatches: [], mode: 'block', whitelist: [] }),
    chrome.runtime.sendMessage({ type: 'media-grants-list' }).catch(() => null),
    chrome.runtime.sendMessage({ type: 'budget-snapshot' }).catch(() => null),
  ]);
  if (!securityInfo) await loadSecurity();
  const events = Array.isArray(raw.auditEvents) ? raw.auditEvents : [];
  const counts = {};
  for (const c of Object.keys(AUDIT_CATEGORY_LABELS)) counts[c] = 0;
  for (const e of events) if (counts[e.category] !== undefined) counts[e.category]++;
  const version = chrome.runtime.getManifest().version;
  const grants = grantsRes && Array.isArray(grantsRes.grants) ? grantsRes.grants : [];
  const activeGrants = grants.filter(g => g && g.state === 'active');
  const budget = budgetRes && budgetRes.ok ? budgetRes.snapshot : null;
  const policy = securityInfo || {};
  const table = policy.table || {};

  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

  const rows = [...events].sort((a, b) => (b.at || 0) - (a.at || 0)).map(e => {
    const site = [e.site, e.host].filter(Boolean).join(' → ');
    const rules = Array.isArray(e.ruleIds) ? e.ruleIds.join(', ') : '';
    return `<tr>
      <td class="nowrap">${esc(new Date(Number(e.at) || 0).toLocaleString())}</td>
      <td><span class="cat ${esc(e.category)}">${esc(AUDIT_CATEGORY_LABELS[e.category] || e.category)}</span></td>
      <td class="mono">${esc(e.action)}</td>
      <td class="res ${esc(e.result || '')}">${esc(e.result || 'ok')}</td>
      <td class="mono audit-site"><div class="cell-scroll">${esc(site)}</div></td>
      <td><div class="audit-detail">${esc(auditDetailText(e))}</div></td>
      <td class="mono"><div class="cell-scroll">${esc(rules)}</div></td>
    </tr>`;
  }).join('');

  const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Domain Firewall ${esc(version)} 审计报告</title>
<style>
  :root { color-scheme: light dark; --fg:#1f2328; --muted:#6b7280; --line:#dfe3e8; --bg:#ffffff; --soft:#f7f8fa; --brand:#2e5bff; }
  @media (prefers-color-scheme: dark) { :root { --fg:#e6e8eb; --muted:#9ba3ae; --line:#353b45; --bg:#1a1d21; --soft:#23272e; --brand:#7393ff; } }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 28px 32px 56px; background: var(--bg); color: var(--fg);
         font: 13px/1.6 system-ui, -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; }
  h1 { font-size: 20px; margin: 0 0 4px; }
  h2 { font-size: 15px; margin: 28px 0 10px; }
  .sub { color: var(--muted); font-size: 12px; }
  .cards { display: flex; flex-wrap: wrap; gap: 10px; margin: 16px 0 8px; }
  .card { flex: 1 1 150px; padding: 10px 12px; border: 1px solid var(--line); border-radius: 8px; background: var(--soft); }
  .card .k { color: var(--muted); font-size: 11px; }
  .card .v { font-size: 16px; font-weight: 600; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; vertical-align: top; padding: 7px 9px; border-bottom: 1px solid var(--line); }
  th { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: .04em; background: var(--soft); }
  tr:last-child td { border-bottom: none; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11px; word-break: break-all; }
  .nowrap { white-space: nowrap; }
  .muted { color: var(--muted); }
  .cat { display: inline-block; padding: 1px 6px; border-radius: 3px; font-size: 10px; font-weight: 600; white-space: nowrap; }
  .cat.policy { background: #e8edff; color: #2e5bff; }
  .cat.grant { background: #e8f5e9; color: #2e7d32; }
  .cat.boundary { background: #fff3e0; color: #ef6c00; }
  .cat.maintenance { background: #eceff1; color: #546e7a; }
  .res.rejected { color: #ef6c00; } .res.failed { color: #c62828; } .res.repaired { color: #2e5bff; }
  .audit-table { table-layout: fixed; }
  .table-wrap { max-height: min(420px, 42vh); overflow: auto; }
  .table-wrap thead th { position: sticky; top: 0; z-index: 2; }
  .audit-detail, .cell-scroll { max-height: 4.5em; overflow-y: auto; overflow-x: hidden; white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; padding-right: 4px; scrollbar-gutter: stable; line-height: 1.5; }
  .audit-site { overflow-wrap: anywhere; word-break: break-word; }
  ul { margin: 6px 0; padding-left: 20px; color: var(--muted); }
  footer { margin-top: 32px; color: var(--muted); font-size: 11px; border-top: 1px solid var(--line); padding-top: 12px; }
</style>
</head>
<body>
<h1>Domain Firewall ${esc(version)} · 审计报告</h1>
<div class="sub">导出时间：${esc(new Date().toLocaleString())} · 事件 ${events.length} 条 · 单文件报告（无外部资源）</div>
<div class="cards">
  <div class="card"><div class="k">安全策略</div><div class="v">${esc(policy.label || policy.level || '—')}</div><div class="sub">${policy.enabled === false ? '总开关已关闭' : '已启用'}</div></div>
  <div class="card"><div class="k">模式</div><div class="v">${esc(raw.mode || 'block')}</div><div class="sub">白名单 ${Array.isArray(raw.whitelist) ? raw.whitelist.length : 0} 条</div></div>
  <div class="card"><div class="k">放行中</div><div class="v">${activeGrants.length}</div><div class="sub">媒体临时放行（active）</div></div>
  <div class="card"><div class="k">规则预算</div><div class="v">${budget && budget._total ? budget._total.used : '—'}</div><div class="sub">动态规则已用 / ${budget && budget._total ? budget._total.safeLimit : '—'}</div></div>
</div>
<h2>按类别统计</h2>
<table><thead><tr><th>类别</th><th>条数</th></tr></thead><tbody>
${Object.entries(AUDIT_CATEGORY_LABELS).map(([k, v]) => `<tr><td>${esc(v)}（${esc(k)}）</td><td>${counts[k] || 0}</td></tr>`).join('')}
</tbody></table>
<h2>安全策略表（四档）</h2>
${auditPolicyTableHtml(table)}
<h2>事件表</h2>
${events.length ? `<div class="table-wrap"><table class="audit-table">
<thead><tr><th style="width:15%">时间</th><th style="width:10%">类别</th><th style="width:13%">动作</th><th style="width:8%">结果</th><th style="width:17%">站点 / 域名</th><th style="width:27%">说明</th><th style="width:10%">规则 ID</th></tr></thead>
<tbody>${rows}</tbody></table></div>` : '<p class="muted">没有审计事件。</p>'}
<h2>数据摘要</h2>
<ul>
  <li>元素拾取记录：${Array.isArray(raw.pickerRules) ? raw.pickerRules.length : 0} 条</li>
  <li>自定义规则：${Array.isArray(raw.customRules) ? raw.customRules.length : 0} 条；批次 ${Array.isArray(raw.customBatches) ? raw.customBatches.length : 0} 个</li>
  <li>媒体放行记录：${grants.length} 条（其中 active ${activeGrants.length} 条）</li>
</ul>
<footer>本报告由 Domain Firewall 在本地生成，不含完整 URL、请求头/请求体或凭据；“站点 / 域名”与“规则 ID”用于说明决策依据。事件上限 500 条，超出后丢弃最旧的。</footer>
</body>
</html>`;
  return html;
}

// 供真机验收直接检查同一份导出内容（下载按钮也用这个函数）。
window.__dfBuildAuditHtml = buildAuditReportHtml;

async function exportAuditHtml() {
  const btn = document.getElementById('audit-export');
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = '生成中…';
  try {
    const html = await buildAuditReportHtml();
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domain-firewall-audit-${new Date().toISOString().replace(/[:.]/g, '-')}.html`;
    a.click();
    URL.revokeObjectURL(url);
    btn.textContent = '已导出';
    setTimeout(() => { btn.textContent = old; }, 1500);
  } catch (e) {
    btn.textContent = '导出失败';
    console.error('[Domain Firewall options] 导出审计报告失败', e);
    setTimeout(() => { btn.textContent = old; }, 2000);
  } finally {
    btn.disabled = false;
  }
}

async function loadMediaGrants() {
  try {
    const res = await chrome.runtime.sendMessage({ type: 'media-grants-list' });
    if (res && Array.isArray(res.grants)) {
      mediaGrants = res.grants;
      renderMediaGrants();
      return;
    }
  } catch { /* 后台未就绪时回退到直接读 storage */ }
  const v = await chrome.storage.local.get({ mediaGrants: [] });
  mediaGrants = Array.isArray(v.mediaGrants) ? v.mediaGrants : [];
  renderMediaGrants();
}

function mediaStateHtml(g) {
  const holders = Array.isArray(g.holders) ? g.holders : [];
  if (g.state === 'active') {
    return '<span class="badge on">已放行</span>' +
      (holders.length ? '<br><span class="muted">仍在使用（' + holders.length + ' 个标签页）</span>' : '');
  }
  if (g.state === 'expired') return '<span class="muted">已到期</span>';
  if (g.state === 'failed') {
    if (g.reasonCode === 'limit_reached') return '<span class="muted">达上限</span>';
    return '<span style="color:#c62828">失败</span>';
  }
  return '<span class="badge off">已撤销</span>';
}

function renderMediaGrants() {
  const tbody = document.getElementById('media-grant-body');
  if (!tbody) return;
  const list = [...mediaGrants]
    .filter(g => g && typeof g === 'object')
    .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0))
    .slice(0, 50);
  if (!list.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty">暂无放行记录</td></tr>';
    return;
  }
  tbody.innerHTML = list.map(g => {
    let reason = MEDIA_REASON_TEXT[g.reasonCode] || g.reasonCode || '';
    if (g.reasonCode === 'limit_reached' && Number.isFinite(Number(g.limit))) {
      reason = `本标签页已放行 ${Number(g.limit)} 个域名（上限），这个域名没有放行`;
    }
    // 终态（已撤销/已到期）显示「实际结束时间」，不要拿未来的 expiresAt 冒充"到期时间"。
    const isTerminal = g.state === 'expired' || g.state === 'revoked';
    const expires = isTerminal
      ? (g.endedAt
        ? esc(fmtTime(g.endedAt)) + '<br><span class="muted">已结束</span>'
        : '<span class="muted">已结束</span>')
      : (g.expiresAt && g.state !== 'failed'
        ? esc(fmtTime(g.expiresAt)) + '<br><span class="muted">' + esc(fmtMediaRemain(g.expiresAt)) + '</span>'
        : '');
    const action = g.state === 'active'
      ? '<button data-media-action="revoke" data-id="' + esc(g.id) + '">撤销</button>'
      : '';
    const kindTag = g.kind === 'manual' ? ' <span class="tag">手动</span>' : '';
    return '<tr>' +
      '<td>' + fmtTime(g.createdAt) + '</td>' +
      '<td class="mono"><div class="cell-scroll">' + esc(g.host || '') + kindTag + '</div></td>' +
      '<td>' + expires + '</td>' +
      '<td><div class="cell-scroll">' + esc(reason) + '</div></td>' +
      '<td>' + mediaStateHtml(g) + '</td>' +
      '<td class="row-actions">' + action + '</td>' +
    '</tr>';
  }).join('');

  tbody.querySelectorAll('button[data-media-action="revoke"]').forEach(btn => {
    btn.onclick = async () => {
      btn.disabled = true;
      const res = await chrome.runtime.sendMessage({
        type: 'media-grants-revoke',
        grantId: btn.dataset.id,
      });
      if (!res || !res.ok) alert('撤销失败：' + ((res && res.reason) || '未知错误'));
      await loadMediaGrants();
    };
  });
}

function buildDetail(log) {
  return {
    id: log.id,
    tabId: log.tabId,
    frameId: log.frameId,
    initiator: log.initiator,
    fromCache: log.fromCache,
    error: log.error,
    requestHeaders: log.requestHeaders,
    responseHeaders: log.responseHeaders,
    requestBody: log.requestBody,
  };
}

// ============================================================================
// 日志渲染
// ============================================================================
function render() {
  const q = document.getElementById('filter').value.trim().toLowerCase();
  const t = document.getElementById('type-filter').value;
  let logs = allLogs;
  if (q) logs = logs.filter(l => l.url && l.url.toLowerCase().includes(q));
  if (t) logs = logs.filter(l => l.type === t);

  document.getElementById('count').textContent =
    `匹配 ${logs.length} 条 / 总计 ${allLogs.length} 条`;

  const tbody = document.getElementById('log-body');
  if (!logs.length) {
    renderedLogs = [];
    tbody.innerHTML = '<tr><td colspan="6" class="empty">无匹配日志</td></tr>';
    return;
  }

  renderedLogs = [...logs].reverse();

  tbody.innerHTML = renderedLogs.map((log, i) => `<tr>
      <td>${fmtTime(log.timestamp)}</td>
      <td>${esc(log.method)}</td>
      <td>${esc(log.type)}</td>
      <td>${log.error
        ? '<span style="color:#c62828">ERR</span>'
        : esc(log.statusCode ?? '-')}</td>
      <td class="url"><div class="cell-scroll mono">${esc(log.url)}</div></td>
      <td><details data-idx="${i}"><summary>查看</summary><pre class="detail-pre"></pre></details></td>
    </tr>`).join('');

  // 延迟 stringify：仅当 details 展开时才生成 JSON
  tbody.querySelectorAll('details[data-idx]').forEach(d => {
    d.addEventListener('toggle', () => {
      if (!d.open) return;
      const pre = d.querySelector('.detail-pre');
      if (pre && !pre.textContent) {
        const log = renderedLogs[+d.dataset.idx];
        if (log) pre.textContent = JSON.stringify(buildDetail(log), null, 2);
      }
    });
  });
}

function scheduleRender() {
  if (renderTimer) return;
  renderTimer = setTimeout(() => {
    renderTimer = null;
    render();
  }, 200);
}

async function loadLogs() {
  const { logs = [] } = await chrome.storage.local.get({ logs: [] });
  allLogs = logs;
  render();
}

// ============================================================================
// 元素拾取记录
// ============================================================================
async function loadPickerRules() {
  const { pickerRules: rules = [] } = await chrome.storage.local.get({ pickerRules: [] });
  pickerRules = rules;
  renderPicker();
}

function fmtTtl(r) {
  if (!r.active) return '<span class="muted">停用</span>';
  const hasNet = r.dnrRuleIds && r.dnrRuleIds.length > 0;
  if (!hasNet) {
    return r.dnrExpired
      ? '<span style="color:#c62828">已过期</span>'
      : '<span class="muted">仅隐藏</span>';
  }
  if (!r.expiresAt) return '<span class="muted">永久</span>';
  const remain = r.expiresAt - Date.now();
  if (remain <= 0) return '<span style="color:#c62828">已过期</span>';
  const min = Math.floor(remain / 60000);
  if (min < 60) return `${min} 分钟`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr} 小时`;
  return `${Math.floor(hr / 24)} 天 ${hr % 24} 小时`;
}

function renderPicker() {
  const tbody = document.getElementById('picker-body');
  if (!pickerRules.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty">暂无拾取记录</td></tr>';
    return;
  }

  tbody.innerHTML = [...pickerRules].reverse().map(r => {
    const hasNet = r.url && (r.dnrRuleIds || []).length > 0;
    const canRearm = r.active && r.url && !hasNet;
    const primaryAction = canRearm
      ? `<button data-action="rearm" data-id="${esc(r.id)}">重新拦截</button>`
      : `<button data-action="toggle" data-id="${esc(r.id)}">${r.active ? '停用' : '启用'}</button>`;
    return `<tr>
      <td>${fmtTime(r.createdAt)}</td>
      <td>${esc(r.hostname)}</td>
      <td class="mono"><div class="cell-scroll">${esc(r.selector)}</div></td>
      <td class="mono"><div class="cell-scroll">${r.url ? esc(r.url) : '<span class="muted">—</span>'}</div></td>
      <td>${fmtTtl(r)}</td>
      <td>${r.active
        ? '<span class="badge on">启用</span>'
        : '<span class="badge off">停用</span>'}</td>
      <td class="row-actions">
        ${primaryAction}
        <button data-action="remove" data-id="${esc(r.id)}">删除</button>
      </td>
    </tr>`;
  }).join('');

  tbody.querySelectorAll('button[data-action]').forEach(btn => {
    btn.onclick = async () => {
      const id = btn.dataset.id;
      const action = btn.dataset.action;
      if (action === 'remove') {
        if (!confirm('删除此拾取记录？元素将重新显示（需刷新页面），关联的网络拦截也会释放。')) return;
        await chrome.runtime.sendMessage({ type: 'picker-remove', id });
      } else if (action === 'rearm') {
        await chrome.runtime.sendMessage({ type: 'picker-toggle', id, active: true });
      } else {
        const rec = pickerRules.find(x => x.id === id);
        if (!rec) return;
        await chrome.runtime.sendMessage({
          type: 'picker-toggle', id, active: !rec.active,
        });
      }
      loadPickerRules();
      refreshBudgetSnapshot();
    };
  });
}

// ============================================================================
// 预算份额
// ============================================================================
const BUDGET_KEYS = ['CORE', 'CUSTOM', 'TRANSIENT', 'RESERVE'];
const BUDGET_DEFAULTS_PCT = { CORE: 15, CUSTOM: 15, TRANSIENT: 30, RESERVE: 40 };
const BUDGET_PREV_REGEX = { CORE: 0.05, CUSTOM: 0.70, TRANSIENT: 0.15, RESERVE: 0.10 };

function updateBudgetTotal() {
  let total = 0;
  for (const k of BUDGET_KEYS) {
    total += Number(document.getElementById('share-' + k).value) || 0;
  }
  document.getElementById('budget-total').textContent = `合计 ${total}%`;
}

async function loadBudgetConfig() {
  const { budgetConfig } = await chrome.storage.local.get({ budgetConfig: null });
  for (const k of BUDGET_KEYS) {
    const pct = budgetConfig && budgetConfig[k]
      ? Math.round((budgetConfig[k].share || 0) * 100)
      : BUDGET_DEFAULTS_PCT[k];
    document.getElementById('share-' + k).value = pct;
  }
  updateBudgetTotal();
}

async function refreshBudgetSnapshot() {
  const el = document.getElementById('budget-snapshot');
  try {
    const res = await chrome.runtime.sendMessage({ type: 'budget-snapshot' });
    if (res && res.ok) el.textContent = JSON.stringify(res.snapshot, null, 2);
    else el.textContent = '（无法获取快照）';
  } catch (e) {
    el.textContent = String(e);
  }
}

// ============================================================================
// TRANSIENT TTL
// ============================================================================
const TTL_DEFAULT_HOURS = 24;

async function loadTtlConfig() {
  const { transientTtlMs } = await chrome.storage.local.get({ transientTtlMs: null });
  const hours = transientTtlMs
    ? Math.round((Number(transientTtlMs) / 3600000) * 10) / 10
    : TTL_DEFAULT_HOURS;
  document.getElementById('ttl-hours').value = hours;
  document.getElementById('ttl-status').textContent =
    transientTtlMs ? '' : '（使用默认值）';
}

// ============================================================================
// 静态规则集
// ============================================================================
const RULESET_META = {
  easylist: { name: 'EasyList', desc: '基础广告过滤（推荐）' },
  'adguard-base': { name: 'AdGuard Base', desc: '更激进的广告与跟踪器过滤' },
};

async function loadRulesets() {
  const { enabledRulesets = ['easylist'] } = await chrome.storage.local.get({
    enabledRulesets: ['easylist'],
  });
  const box = document.getElementById('ruleset-list');
  // Firefox 包可能只带 easylist（AMO 对单个 >5MB JSON 不解析），按 manifest 实际声明的规则集渲染。
  const declared = ((chrome.runtime.getManifest().declarative_net_request || {}).rule_resources || [])
    .map((r) => r && r.id)
    .filter(Boolean);
  const available = new Set(declared);
  const visible = Object.entries(RULESET_META).filter(([id]) => !available.size || available.has(id));
  box.innerHTML = visible.map(([id, meta]) => {
    const checked = enabledRulesets.includes(id);
    return `<label class="ruleset-item">
      <input type="checkbox" data-ruleset="${id}" ${checked ? 'checked' : ''}>
      <span><strong>${meta.name}</strong><br><span class="muted">${meta.desc}</span></span>
    </label>`;
  }).join('');

  box.querySelectorAll('input[data-ruleset]').forEach(cb => {
    cb.onchange = async () => {
      const { enabledRulesets = ['easylist'] } = await chrome.storage.local.get({
        enabledRulesets: ['easylist'],
      });
      const id = cb.dataset.ruleset;
      const next = cb.checked
        ? [...new Set([...enabledRulesets, id])]
        : enabledRulesets.filter(x => x !== id);
      await chrome.storage.local.set({ enabledRulesets: next });
    };
  });
}

// ============================================================================
// 恢复横幅
// ============================================================================
async function checkProgressBanner() {
  try {
    const r = await chrome.storage.session.get({ [BATCH_PROGRESS_KEY]: null });
    const prog = r[BATCH_PROGRESS_KEY];
    const banner = document.getElementById('resume-banner');
    const detail = document.getElementById('resume-detail');
    const addBtn = document.getElementById('add-custom-batch');

    if (!prog || prog.completed || prog.cancelled) {
      banner.style.display = 'none';
      if (!activeBatchPort) addBtn.disabled = false;
      return;
    }

    const cur = prog.current || 0;
    const total = prog.total || 0;
    const phaseText = prog.phase === 'admit' ? '（已转换完成，等待写入）' : '';
    detail.textContent = `批次 ${prog.batchId}：已转换 ${cur}/${total} 行${phaseText}`;
    banner.style.display = 'block';

    // 有未完成批次时禁用「批量导入」，避免误覆盖
    if (!activeBatchPort) addBtn.disabled = true;
  } catch {
    // session storage 不可用时静默失败
  }
}

// ============================================================================
// 批量导入结果格式化
// ============================================================================
function formatBatchResult(res) {
  const lines = [];

  if (res.alreadyCompleted) {
    lines.push('该批次已落盘，无需恢复。');
    return lines.join('\n');
  }

  if (res.cancelled) {
    lines.push('已取消，未写入任何规则。');
    if (res.convertPartial) lines.push(`取消前已转换成功：${res.convertPartial} 行`);
    if (res.conversionFailed) lines.push(`取消前已转换失败：${res.conversionFailed} 行`);
    if (res.failed && res.failed.length) {
      lines.push('', '转换失败明细：');
      for (const f of res.failed) lines.push(`  [${f.reason}] ${f.line}`);
    }
    return lines.join('\n');
  }

  if (!res.ok) {
    lines.push(`导入失败：${res.reason || 'unknown'}`);
    if (res.budgetReason) lines.push(`预算原因：${res.budgetReason}`);
  } else {
    lines.push(`成功：${res.succeeded} 行，生成 ${res.dnrRuleCount} 条新 DNR 规则`);
    if (res.claimedCount) lines.push(`认领孤儿规则：${res.claimedCount} 行`);
    if (res.deduped) lines.push(`去重跳过：${res.deduped} 行（规则已存在）`);
    if (res.conversionFailed) lines.push(`转换失败：${res.conversionFailed} 行`);
    if (res.budgetRejected) lines.push(`预算拒绝：${res.budgetRejected} 行`);
  }

  if (res.dedupedLines && res.dedupedLines.length) {
    lines.push('', '去重明细：');
    for (const d of res.dedupedLines) lines.push(`  [${d.reason}] ${d.line}`);
  }
  if (res.failed && res.failed.length) {
    lines.push('', '转换失败明细：');
    for (const f of res.failed) {
      lines.push(`  [${f.reason}] ${f.line}`);
      if (f.errors && f.errors.length) {
        lines.push(`    ${f.errors.slice(0, 1).join('; ')}`);
      }
    }
  }
  if (res.rejectedByBudget && res.rejectedByBudget.length) {
    lines.push('', '预算拒绝明细：');
    for (const f of res.rejectedByBudget) lines.push(`  [${f.reason}] ${f.line}`);
  }

  return lines.join('\n');
}

// ============================================================================
// 批量导入：Port 长连接 + 进度 + 取消 + 恢复
// ============================================================================
function setupBatchImport() {
  const input = document.getElementById('custom-rule-input');
  const msg = document.getElementById('custom-rule-msg');
  const progressEl = document.getElementById('custom-progress');
  const progressBar = document.getElementById('custom-progress-bar');
  const cancelBtn = document.getElementById('custom-cancel');
  const addBtn = document.getElementById('add-custom-batch');
  const details = document.getElementById('custom-result-details');
  const pre = document.getElementById('custom-result-pre');

  // 暴露给恢复按钮
  window.runBatchImport = async ({ resume = false } = {}) => {
    if (activeBatchPort) return;

    let text, atomic;
    if (resume) {
      const r = await chrome.storage.session.get({ [BATCH_PROGRESS_KEY]: null });
      const prog = r[BATCH_PROGRESS_KEY];
      if (!prog) {
        msg.textContent = '没有可恢复的批次';
        return;
      }
      text = prog.text;
      atomic = !!prog.atomic;
      input.value = text;
      document.getElementById('atomic-mode').checked = atomic;
    } else {
      text = input.value;
      atomic = document.getElementById('atomic-mode').checked;
      if (!text.trim()) return;
    }

    progressEl.style.display = 'block';
    progressBar.value = 0;
    progressBar.max = 100;
    cancelBtn.style.display = 'inline-block';
    addBtn.disabled = true;
    msg.textContent = resume ? '恢复中…' : '准备中…';
    details.style.display = 'none';
    pre.textContent = '';

    let port;
    try {
      port = chrome.runtime.connect({ name: 'custom-batch' });
    } catch (e) {
      msg.textContent = '连接失败：' + e;
      finish(port);
      return;
    }
    activeBatchPort = port;

    let done = false;
    let lastProgressAt = 0;

    port.onMessage.addListener((m) => {
      if (!m || !m.type) return;

      if (m.type === 'progress') {
        if (m.phase === 'parse') {
          msg.textContent = m.resumeFrom
            ? `恢复解析完成，从第 ${m.resumeFrom + 1} 行继续（共 ${m.total} 行）`
            : `解析完成，共 ${m.total} 行`;
          progressBar.max = m.total;
          progressBar.value = m.resumeFrom || 0;
        } else if (m.phase === 'convert') {
          const now = Date.now();
          if (now - lastProgressAt < 100 && m.current < m.total) return;
          lastProgressAt = now;
          const snippet = m.line.length > 60 ? m.line.slice(0, 60) + '…' : m.line;
          msg.textContent = `转换中 ${m.current}/${m.total}: ${snippet}`;
          progressBar.max = m.total;
          progressBar.value = m.current;
        } else if (m.phase === 'admit') {
          msg.textContent = `预算检查与写入中（转换成功 ${m.succeeded}，失败 ${m.failed}）`;
        }
      } else if (m.type === 'done') {
        done = true;
        const res = m.result;
        pre.textContent = formatBatchResult(res);
        details.style.display = 'block';
        details.open = !res.ok;

        if (res.cancelled) {
          msg.textContent = '已取消，未写入任何规则';
        } else if (res.alreadyCompleted) {
          msg.textContent = '该批次已完成，无需恢复';
        } else {
          msg.textContent = res.ok
            ? `已导入 ${res.succeeded} 行（去重 ${res.deduped || 0}，转换失败 ${res.conversionFailed}，预算拒绝 ${res.budgetRejected}）`
            : `导入失败：${res.reason || 'unknown'}`;
          if (res.ok) input.value = '';
        }

        loadCustomData();
        refreshBudgetSnapshot();
        checkProgressBanner();
        try { port.disconnect(); } catch { /* ignore */ }
      } else if (m.type === 'error') {
        done = true;
        msg.textContent = '错误：' + m.error;
        try { port.disconnect(); } catch { /* ignore */ }
      }
    });

    port.onDisconnect.addListener(() => {
      if (!done) {
        msg.textContent = '连接中断（可能 Service Worker 重启），下次打开此页可恢复';
      }
      finish(port);
      checkProgressBanner();
    });

    cancelBtn.onclick = () => {
      try { port.postMessage({ type: 'cancel' }); } catch { /* ignore */ }
      msg.textContent = '正在取消…';
    };

    try {
      port.postMessage({ type: 'start', text, atomic, resume });
    } catch (e) {
      msg.textContent = '发送失败：' + e;
      try { port.disconnect(); } catch { /* ignore */ }
    }

    function finish(p) {
      if (activeBatchPort !== p && p) return;
      activeBatchPort = null;
      cancelBtn.style.display = 'none';
      addBtn.disabled = false;
      setTimeout(() => {
        if (!activeBatchPort) progressEl.style.display = 'none';
      }, 1500);
    }
  };

  addBtn.onclick = () => window.runBatchImport({ resume: false });
}

// ============================================================================
// 自定义规则：数据加载与渲染
// ============================================================================
async function loadCustomData() {
  try {
    const res = await chrome.runtime.sendMessage({ type: 'custom-list' });
    if (res && res.rules) {
      customRules = res.rules;
      customBatches = res.batches || [];
    }
  } catch {
    customRules = [];
    customBatches = [];
  }
  renderCustomBatches();
  renderCustomRules();
}

function renderCustomBatches() {
  const tbody = document.getElementById('custom-batch-body');
  if (!customBatches.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty">暂无批次</td></tr>';
    return;
  }

  tbody.innerHTML = [...customBatches].reverse().map(b => `<tr>
    <td>${fmtTime(b.createdAt)}${b.atomic ? ' <span class="muted">(原子)</span>' : ''}</td>
    <td>${b.totalLines}</td>
    <td>${b.succeeded}</td>
    <td>${b.deduped || 0}</td>
    <td>${b.conversionFailed}</td>
    <td>${b.budgetRejected}</td>
    <td class="row-actions">
      <button data-batch-action="remove" data-id="${esc(b.id)}">删除整批</button>
    </td>
  </tr>`).join('');

  tbody.querySelectorAll('button[data-batch-action="remove"]').forEach(btn => {
    btn.onclick = async () => {
      if (!confirm('删除整个批次？该批次下的所有规则都会被释放。')) return;
      const res = await chrome.runtime.sendMessage({
        type: 'custom-remove-batch',
        batchId: btn.dataset.id,
      });
      if (!res.ok) alert('删除失败：' + (res.reason || '未知错误'));
      loadCustomData();
      refreshBudgetSnapshot();
    };
  });
}

function renderCustomRules() {
  const tbody = document.getElementById('custom-rule-body');
  if (!customRules.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="empty">暂无自定义规则</td></tr>';
    return;
  }

  tbody.innerHTML = [...customRules].reverse().map(r => `<tr>
    <td>${fmtTime(r.createdAt)}</td>
    <td class="mono"><div class="cell-scroll">${esc(r.text)}</div></td>
    <td>${r.dnrRuleIds ? r.dnrRuleIds.length : 0}</td>
    <td>${r.stale
      ? '<span style="color:#c62828">需要重试</span>'
      : '<span class="badge on">启用</span>'}</td>
    <td class="row-actions">
      <button data-custom-action="remove" data-id="${esc(r.id)}">删除</button>
    </td>
  </tr>`).join('');

  tbody.querySelectorAll('button[data-custom-action="remove"]').forEach(btn => {
    btn.onclick = async () => {
      if (!confirm('删除此自定义规则？')) return;
      const res = await chrome.runtime.sendMessage({
        type: 'custom-remove',
        id: btn.dataset.id,
      });
      if (!res.ok) alert('删除失败：' + (res.reason || '未知错误'));
      loadCustomData();
      refreshBudgetSnapshot();
    };
  });
}

// ============================================================================
// 事件绑定
// ============================================================================
function bindStaticEvents() {
  // 日志
  document.getElementById('refresh').onclick = loadLogs;
  document.getElementById('filter').oninput = scheduleRender;
  document.getElementById('type-filter').onchange = scheduleRender;

  document.getElementById('export').onclick = () => {
    const blob = new Blob([JSON.stringify(allLogs, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domain-firewall-logs-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  document.getElementById('clear').onclick = async () => {
    if (!confirm('确定清空所有日志？')) return;
    await chrome.storage.local.set({ logs: [] });
    allLogs = [];
    render();
  };

  // 预算份额
  document.getElementById('share-CORE').oninput = updateBudgetTotal;
  document.getElementById('share-CUSTOM').oninput = updateBudgetTotal;
  document.getElementById('share-TRANSIENT').oninput = updateBudgetTotal;
  document.getElementById('share-RESERVE').oninput = updateBudgetTotal;

  document.getElementById('save-budget').onclick = async () => {
    const shares = {};
    let total = 0;
    for (const k of BUDGET_KEYS) {
      const v = Number(document.getElementById('share-' + k).value);
      if (!Number.isFinite(v) || v < 0 || v > 100) {
        alert(`${k} 份额无效`);
        return;
      }
      shares[k] = v;
      total += v;
    }
    if (total > 100) {
      alert('总份额不能超过 100%');
      return;
    }
    if (shares.RESERVE < 5) {
      alert('RESERVE 至少 5%');
      return;
    }

    const budgetConfig = {};
    for (const k of BUDGET_KEYS) {
      budgetConfig[k] = {
        share: shares[k] / 100,
        regexShare: BUDGET_PREV_REGEX[k],
      };
    }
    await chrome.storage.local.set({ budgetConfig });
    refreshBudgetSnapshot();
    alert('已保存，账本将按新份额重建。');
  };

  document.getElementById('reset-budget').onclick = async () => {
    await chrome.storage.local.set({ budgetConfig: null });
    await loadBudgetConfig();
    refreshBudgetSnapshot();
  };

  // TTL
  document.getElementById('save-ttl').onclick = async () => {
    const hours = Number(document.getElementById('ttl-hours').value);
    if (!Number.isFinite(hours) || hours <= 0 || hours > 720) {
      alert('请输入 0.1 到 720 之间的小时数');
      return;
    }
    await chrome.storage.local.set({ transientTtlMs: Math.round(hours * 3600000) });
    document.getElementById('ttl-status').textContent = '已保存';
  };

  // 流媒体临时放行
  document.getElementById('streaming-gate-enabled').onchange = async (e) => {
    await chrome.storage.local.set({ streamingGateEnabled: e.target.checked });
    document.getElementById('media-policy-summary').textContent =
      e.target.checked ? '' : '已关闭，正在撤销全部放行';
    setTimeout(loadStreamingGateConfig, 500);
  };

  document.getElementById('media-refresh').onclick = loadMediaGrants;

  document.getElementById('media-grants-clear').onclick = async () => {
    if (!confirm('清空放行记录？当前所有媒体放行会先被撤销。')) return;
    await chrome.runtime.sendMessage({ type: 'media-grants-clear' });
    await loadMediaGrants();
  };

  // 安全策略
  document.getElementById('security-enabled').onchange = (e) => setSecurityEnabled(e.target.checked);

  // 隐私情报
  document.getElementById('privacy-enabled').onchange = (e) => setPrivacySetting('privacyIntelligenceEnabled', e.target.checked);
  document.getElementById('privacy-sensitivity').onchange = (e) => setPrivacySetting('privacySensitivity', e.target.value);
  document.getElementById('privacy-refresh').onclick = loadPrivacy;
  document.getElementById('privacy-export').onclick = exportPrivacyHtml;
  document.getElementById('privacy-clear').onclick = clearPrivacyFindings;

  // 审计报告
  document.getElementById('audit-refresh').onclick = loadAudit;
  document.getElementById('audit-filter').onchange = renderAudit;
  document.getElementById('audit-export').onclick = exportAuditHtml;
  document.getElementById('audit-clear').onclick = async () => {
    if (!confirm('清空全部审计事件？导出文件不会被删除。')) return;
    await chrome.runtime.sendMessage({ type: 'audit-clear' });
    await loadAudit();
  };

  document.getElementById('sweep-now').onclick = async () => {
    document.getElementById('ttl-status').textContent = '清理中…';
    try {
      await chrome.runtime.sendMessage({ type: 'sweep-now' });
      await loadPickerRules();
      await refreshBudgetSnapshot();
      document.getElementById('ttl-status').textContent = '已清理';
    } catch (e) {
      document.getElementById('ttl-status').textContent = '清理失败：' + e;
    }
  };

  // 恢复横幅
  document.getElementById('resume-btn').onclick = async () => {
    if (activeBatchPort) return;
    await window.runBatchImport({ resume: true });
  };

  document.getElementById('discard-btn').onclick = async () => {
    if (!confirm('丢弃上次未完成的批次进度？')) return;
    try {
      await chrome.runtime.sendMessage({ type: 'batch-progress-discard' });
    } catch { /* ignore */ }
    try {
      await chrome.storage.session.remove(BATCH_PROGRESS_KEY);
    } catch { /* ignore */ }
    document.getElementById('resume-banner').style.display = 'none';
    document.getElementById('add-custom-batch').disabled = false;
  };

  bindConsentEvents();
}

// ============================================================================
// storage 监听
// ============================================================================
function bindStorageListeners() {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'session' && changes[BATCH_PROGRESS_KEY]) {
      checkProgressBanner();
      return;
    }
    if (area !== 'local') return;

    if (changes.logs) {
      allLogs = changes.logs.newValue || [];
      scheduleRender();
    }
    if (changes.whitelist) {
      renderWhitelistReadonly(Array.isArray(changes.whitelist.newValue) ? changes.whitelist.newValue : []);
    }
    if (changes.pickerRules) {
      pickerRules = changes.pickerRules.newValue || [];
      renderPicker();
    }
    if (changes.budgetConfig) {
      loadBudgetConfig();
      refreshBudgetSnapshot();
    }
    if (changes.transientTtlMs) {
      loadTtlConfig();
    }
    if (changes.enabledRulesets) {
      loadRulesets();
    }
    if (changes.customRules || changes.customBatches) {
      loadCustomData();
    }
    if (changes.mediaGrants) {
      mediaGrants = Array.isArray(changes.mediaGrants.newValue) ? changes.mediaGrants.newValue : [];
      renderMediaGrants();
    }
    if (changes.streamingGateEnabled) {
      loadStreamingGateConfig();
    }
    if (changes.securityEnabled || changes.securityLevel) {
      loadSecurity();
    }
    if (changes.auditEvents) {
      auditEvents = Array.isArray(changes.auditEvents.newValue) ? changes.auditEvents.newValue : [];
      renderAudit();
    }
    if (changes.privacyIntelligenceEnabled || changes.privacySensitivity || changes.privacyFindings) {
      loadPrivacy();
    }
    if (changes.consentGuardEnabled || changes.consentGuardDefaultMode ||
        changes.consentSitePolicies || changes.consentHistory) {
      loadConsent();
    }
  });

  // 进行中的会话只写 storage.session；变化时刷新报告表，让新会话/观察计数实时出现。
  try {
    chrome.storage.session.onChanged.addListener((changes) => {
      if (!changes) return;
      if (changes[CORE_STATUS_KEY]) loadCoreRuleStatus();
      if (!changes.consentActiveSessions) return;
      if (consentRefreshTimer) clearTimeout(consentRefreshTimer);
      consentRefreshTimer = setTimeout(() => {
        consentRefreshTimer = null;
        refreshConsentSessions();
      }, 300);
    });
  } catch { /* 老版本浏览器没有 storage.session */ }
}

// ============================================================================
// 隐私情报（2.8，只读审计）
// ============================================================================
async function loadPrivacy() {
  const v = await chrome.storage.local.get({
    privacyIntelligenceEnabled: false,
    privacySensitivity: 'L2',
    privacyFindings: [],
  });
  privacyConfig = {
    enabled: v.privacyIntelligenceEnabled === true,
    sensitivity: ['L1', 'L2', 'L3', 'L4'].includes(v.privacySensitivity) ? v.privacySensitivity : 'L2',
  };
  privacyFindings = Array.isArray(v.privacyFindings) ? v.privacyFindings.filter(f => f && f.pageHost && f.requestHost) : [];
  const enabledEl = document.getElementById('privacy-enabled');
  const sensitivityEl = document.getElementById('privacy-sensitivity');
  if (enabledEl) enabledEl.checked = privacyConfig.enabled;
  if (sensitivityEl) sensitivityEl.value = privacyConfig.sensitivity;
  renderPrivacy();
}

function privacyEvidenceText(f) {
  const parts = [];
  for (const s of (Array.isArray(f.signals) ? f.signals : [])) {
    parts.push(PRIVACY_SIGNAL_LABELS[s] || s);
  }
  if (Array.isArray(f.resourceTypes) && f.resourceTypes.length) {
    parts.push('类型: ' + f.resourceTypes.slice(0, 5).join('/'));
  }
  return parts.join('；') || '-';
}

function renderPrivacy() {
  const tbody = document.getElementById('privacy-body');
  if (!tbody) return;
  const list = [...privacyFindings].sort((a, b) => (b.lastSeenAt || 0) - (a.lastSeenAt || 0)).slice(0, 100);
  const countEl = document.getElementById('privacy-count');
  if (countEl) countEl.textContent = `显示 ${list.length} 条 / 共 ${privacyFindings.length} 条`;
  if (!list.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty">暂无隐私发现（需在记录模式下使用）</td></tr>';
    return;
  }
  tbody.innerHTML = list.map(f => {
    const vendor = f.vendorName
      ? esc(f.vendorName) + (f.vendorId ? ' <span class="muted">#' + esc(f.vendorId) + '</span>' : '')
      : '<span class="muted">-</span>';
    return `<tr>
      <td class="mono"><div class="cell-scroll">${esc(f.pageHost)} → ${esc(f.requestHost)}</div></td>
      <td><span class="tag">${esc(PRIVACY_RISK_LABELS[f.risk] || f.risk)}</span></td>
      <td class="cell-wrap">${vendor}</td>
      <td><div class="cell-scroll">${esc(privacyEvidenceText(f))}</div></td>
      <td>${esc(f.count || 1)}</td>
      <td>${fmtTime(f.lastSeenAt)}</td>
    </tr>`;
  }).join('');
}

async function setPrivacySetting(key, value) {
  await chrome.storage.local.set({ [key]: value });
  const status = document.getElementById('privacy-status');
  if (status) {
    status.textContent = '已保存';
    setTimeout(() => { status.textContent = ''; }, 1500);
  }
  setTimeout(loadPrivacy, 300);
}

async function clearPrivacyFindings() {
  if (!confirm('清空隐私发现？不会影响防火墙规则或白名单。')) return;
  await chrome.storage.local.set({ privacyFindings: [] });
  await loadPrivacy();
}

function buildPrivacyReportHtml() {
  const list = [...privacyFindings].sort((a, b) => (b.lastSeenAt || 0) - (a.lastSeenAt || 0));
  const rows = list.map(f => `<tr>
    <td><div class="cell-scroll">${esc(f.pageHost)} → ${esc(f.requestHost)}</div></td>
    <td>${esc(PRIVACY_RISK_LABELS[f.risk] || f.risk)}</td>
    <td class="cell-wrap">${esc(f.vendorName || '-')}${f.vendorId ? ' (#' + esc(f.vendorId) + ')' : ''}</td>
    <td><div class="cell-scroll">${esc(privacyEvidenceText(f))}</div></td>
    <td>${esc(f.count || 1)}</td>
    <td>${esc(fmtTime(f.firstSeenAt))}</td>
    <td>${esc(fmtTime(f.lastSeenAt))}</td>
  </tr>`).join('');
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>Domain Firewall 隐私审计报告</title>
<style>
body{font-family:system-ui,"Segoe UI",sans-serif;margin:24px;color:#1f2937;background:#f8fafc}h1{font-size:20px}
p{color:#475569}table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}
th,td{border:1px solid #cbd5e1;padding:7px 9px;text-align:left;vertical-align:top}th{background:#e2e8f0}
.fixed-table{table-layout:fixed}.cell-scroll{max-height:4.5em;overflow-y:auto;overflow-x:hidden;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;padding-right:4px;line-height:1.5}.cell-wrap{overflow-wrap:anywhere;word-break:break-word}
.table-wrap{max-height:min(420px,42vh);overflow:auto}.table-wrap thead th{position:sticky;top:0;z-index:2}
footer{margin-top:18px;color:#64748b;font-size:12px}
</style></head><body>
<h1>Domain Firewall · 隐私审计报告</h1>
<p>生成时间：${esc(new Date().toLocaleString())}；发现：${list.length} 条；敏感度：${esc(privacyConfig.sensitivity)}；开关：${privacyConfig.enabled ? '开' : '关'}</p>
<div class="table-wrap"><table class="fixed-table"><thead><tr><th style="width:20%">页面 → 请求</th><th style="width:9%">风险</th><th style="width:14%">厂商</th><th style="width:31%">证据</th><th style="width:8%">次数</th><th style="width:9%">首次</th><th style="width:9%">最近</th></tr></thead><tbody>${rows || '<tr><td colspan="7">暂无发现</td></tr>'}</tbody></table></div>
<footer>由 Domain Firewall 在本地生成；不含完整 URL、请求体、Cookie 值或凭据。结论为“疑似/未知”，不自动修改防火墙规则。</footer>
</body></html>`;
}

window.__dfBuildPrivacyHtml = buildPrivacyReportHtml;

async function exportPrivacyHtml() {
  const btn = document.getElementById('privacy-export');
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = '生成中…';
  try {
    const html = buildPrivacyReportHtml();
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domain-firewall-privacy-${new Date().toISOString().replace(/[:.]/g, '-')}.html`;
    a.click();
    URL.revokeObjectURL(url);
    btn.textContent = '已导出';
    setTimeout(() => { btn.textContent = old; }, 1500);
  } catch (e) {
    btn.textContent = '导出失败';
    console.error('[Domain Firewall options] 导出隐私报告失败', e);
    setTimeout(() => { btn.textContent = old; }, 2000);
  } finally {
    btn.disabled = false;
  }
}

// ============================================================================
// 同意弹窗守卫（Consent Guard）
// ============================================================================
function consentApi() {
  return typeof ConsentPolicies !== 'undefined' ? ConsentPolicies : null;
}

function setConsentStatus(text, kind = '') {
  const el = document.getElementById('consent-status');
  if (!el) return;
  el.textContent = text;
  el.className = 'msg' + (kind ? ' ' + kind : '');
}

function consentModeLabel(mode) {
  return CONSENT_MODE_LABELS[mode] || mode || '-';
}

function consentRejectLabel(session) {
  return CONSENT_REJECT_LABELS[session && session.rejectState] || '未记录';
}

async function loadConsent() {
  const api = consentApi();
  const v = await chrome.storage.local.get({
    consentGuardEnabled: false,
    consentGuardDefaultMode: 'ask',
    consentSitePolicies: [],
  });
  consentGuardEnabledState = v.consentGuardEnabled === true;
  consentDefaultModeState = api ? api.normalizeMode(v.consentGuardDefaultMode) : 'ask';
  const validated = api
    ? api.validatePolicies(v.consentSitePolicies)
    : { ok: false, policies: [], errors: ['consent-policies.js 未加载'] };
  consentPoliciesState = Array.isArray(validated.policies) ? validated.policies : [];

  const enabledEl = document.getElementById('consent-enabled');
  if (enabledEl) enabledEl.checked = consentGuardEnabledState;
  const defaultEl = document.getElementById('consent-default-mode');
  if (defaultEl) defaultEl.value = consentDefaultModeState;

  renderConsentPolicies();
  if (!validated.ok) {
    setConsentStatus(`已忽略 ${validated.errors.length} 条非法站点策略`, 'error');
  }
  await refreshConsentSessions();
}

async function saveConsentPolicies(list) {
  const api = consentApi();
  if (!api) { setConsentStatus('策略模块未加载，无法保存', 'error'); return false; }
  const result = api.validatePolicies(list);
  if (!result.ok) {
    setConsentStatus('策略未保存：' + result.errors.slice(0, 3).join('；'), 'error');
    return false;
  }
  await chrome.storage.local.set({ consentSitePolicies: result.policies });
  consentPoliciesState = result.policies;
  renderConsentPolicies();
  return true;
}

function renderConsentPolicies() {
  const tbody = document.getElementById('consent-policy-body');
  if (!tbody) return;
  const list = [...consentPoliciesState].sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  if (!list.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="empty">暂无站点策略（使用默认策略）</td></tr>';
    return;
  }
  tbody.innerHTML = list.map((p) => `<tr>
    <td class="mono"><div class="cell-scroll">${esc(p.host)}</div></td>
    <td>${esc(consentModeLabel(p.mode))}</td>
    <td>${p.includeSubdomains ? '含子域名' : '精确 host'}</td>
    <td>${Math.round(Number(p.ttlMs || 0) / 60000)} 分钟</td>
    <td>${fmtTime(p.updatedAt)}</td>
    <td class="row-actions"><button data-host="${esc(p.host)}">删除</button></td>
  </tr>`).join('');
  tbody.querySelectorAll('button[data-host]').forEach((btn) => {
    btn.onclick = async () => {
      const host = btn.dataset.host;
      if (!confirm(`删除 ${host} 的同意策略？之后按默认策略处理。`)) return;
      const api = consentApi();
      if (!api) return;
      if (await saveConsentPolicies(api.removePolicy(consentPoliciesState, host))) {
        setConsentStatus(`已删除 ${host}`, 'ok');
      }
    };
  });
}

async function addConsentPolicy() {
  const api = consentApi();
  const hostEl = document.getElementById('consent-host');
  if (!api || !hostEl) return;
  const host = api.normalizeHost(hostEl.value);
  if (!host) {
    setConsentStatus('请输入有效域名，例如 example.com（不要带协议、端口或路径）', 'error');
    return;
  }
  const mode = document.getElementById('consent-mode').value;
  const ttlMs = Number(document.getElementById('consent-ttl').value);
  const includeSubdomains = document.getElementById('consent-subdomains').checked;
  let next;
  try {
    next = api.upsertPolicy(consentPoliciesState, { host, mode, includeSubdomains, ttlMs });
  } catch (e) {
    setConsentStatus('策略无效：' + (e && e.message ? e.message : String(e)), 'error');
    return;
  }
  if (await saveConsentPolicies(next)) {
    hostEl.value = '';
    setConsentStatus(`已保存 ${host}：${consentModeLabel(mode)}`, 'ok');
  }
}

async function refreshConsentSessions() {
  let active = null;
  let history = null;
  try { active = await chrome.runtime.sendMessage({ type: 'consent-session-list' }); } catch { /* ignore */ }
  try { history = await chrome.runtime.sendMessage({ type: 'consent-history-list' }); } catch { /* ignore */ }
  consentActiveSessions = active && Array.isArray(active.sessions) ? active.sessions : [];
  consentHistorySessions = history && Array.isArray(history.sessions) ? history.sessions : [];
  renderConsentSessions();
}

function consentFindingStats(session) {
  const list = Array.isArray(session && session.findings) ? session.findings : [];
  return {
    total: list.length,
    cookie: list.filter((f) => f && f.cookieHeaderPresent).length,
    auth: list.filter((f) => f && f.authHeaderPresent).length,
  };
}

function renderConsentSessions() {
  const tbody = document.getElementById('consent-session-body');
  const countEl = document.getElementById('consent-session-count');
  if (!tbody) return;
  const rows = [
    ...consentActiveSessions.map((s) => ({ s, active: true })),
    ...consentHistorySessions.map((s) => ({ s, active: false })),
  ];
  rows.sort((a, b) => {
    if (a.active !== b.active) return a.active ? -1 : 1;
    return (b.s.startedAt || 0) - (a.s.startedAt || 0);
  });
  if (countEl) {
    countEl.textContent = rows.length
      ? `进行中 ${consentActiveSessions.length} / 历史 ${consentHistorySessions.length}`
      : '暂无会话';
  }
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="empty">暂无观察会话</td></tr>';
    return;
  }
  tbody.innerHTML = rows.slice(0, 100).map(({ s, active }) => {
    const stats = consentFindingStats(s);
    const status = active
      ? (s.quarantineError
        ? `<span class="badge off" title="${esc(s.quarantineError)}">隔离失败</span>`
        : '<span class="badge on">进行中</span>')
      : `<span class="badge off">${esc(CONSENT_END_REASON_LABELS[s.endReason] || s.endReason || '已结束')}</span>`;
    const ended = active ? fmtTime(s.expiresAt) + ' 到期' : fmtTime(s.endedAt);
    const rejectState = s.rejectState || '';
    const rejectCls = rejectState === 'confirmed' ? 'on' : (rejectState === 'unconfirmed' || rejectState === 'unobserved' ? 'off' : '');
    const rejectTitle = s.rejectEvidence ? ` title="${esc(s.rejectEvidence)}"` : '';
    const rejectEvidence = s.rejectEvidence
      ? `<div class="cell-scroll muted" style="max-height:4.5em;margin-top:4px">${esc(s.rejectEvidence)}</div>`
      : '';
    const reject = `<span class="badge ${rejectCls}"${rejectTitle}>${esc(consentRejectLabel(s))}</span>${rejectEvidence}`;
    return `<tr>
      <td class="mono"><div class="cell-scroll">${esc(s.pageHost || '-')}</div></td>
      <td>${esc(consentModeLabel(s.mode))}</td>
      <td>${reject}</td>
      <td>${status}</td>
      <td>${fmtTime(s.startedAt)}</td>
      <td>${ended}</td>
      <td>${stats.total}</td>
      <td>${stats.cookie} / ${stats.auth}</td>
      <td class="row-actions">${active ? `<button data-end="${esc(s.id)}">结束</button>` : ''}</td>
    </tr>`;
  }).join('');
  tbody.querySelectorAll('button[data-end]').forEach((btn) => {
    btn.onclick = async () => {
      btn.disabled = true;
      try { await chrome.runtime.sendMessage({ type: 'consent-session-end', id: btn.dataset.end }); }
      catch { /* ignore */ }
      await refreshConsentSessions();
    };
  });
}

// ============================================================================
// 站点策略导入 / 导出（2.8.4）
// ============================================================================
// 导出格式：{ schemaVersion, exportedAt, policies:[{host, mode, includeSubdomains, ttlMs, updatedAt}] }
// 导入纪律：先全量校验，再一次性写存储。只要一条都不合法就完全不动 storage（存储字节保持不变）。
const CONSENT_POLICY_SCHEMA_VERSION = 1;
const CONSENT_POLICY_IMPORT_MAX = 200;

function buildConsentPolicyExport() {
  const list = Array.isArray(consentPoliciesState) ? consentPoliciesState : [];
  return {
    schemaVersion: CONSENT_POLICY_SCHEMA_VERSION,
    exportedAt: new Date().toISOString(),
    policies: [...list]
      .sort((a, b) => String(a.host || '').localeCompare(String(b.host || '')))
      .map((p) => {
        const out = {
          host: p.host,
          mode: p.mode,
          includeSubdomains: p.includeSubdomains === true,
          updatedAt: Number.isFinite(Number(p.updatedAt)) ? Number(p.updatedAt) : 0,
        };
        const ttl = Number(p.ttlMs);
        if (Number.isFinite(ttl) && ttl > 0) out.ttlMs = ttl;
        return out;
      }),
  };
}
// 供真机验收直接检查同一份导出内容（下载按钮也用这个函数）。
window.__dfBuildConsentPolicyExport = buildConsentPolicyExport;

// 逐条严格校验：坏 host / 未知 mode / TTL 越界都必须"拒绝这一条"，
// 不能像 sanitizePolicy 那样把越界值夹紧后照单放行。
function validateImportedConsentPolicy(raw, api) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, reason: 'bad_item' };
  const host = api.normalizeHost(raw.host);
  if (!host) return { ok: false, reason: 'bad_host' };
  if (typeof raw.mode !== 'string' || !api.MODES.includes(raw.mode)) return { ok: false, reason: 'bad_mode' };
  let ttlMs;
  if (raw.ttlMs !== undefined && raw.ttlMs !== null) {
    const ttl = Number(raw.ttlMs);
    if (!Number.isFinite(ttl) || ttl < api.TTL_MIN_MS || ttl > api.TTL_MAX_MS) {
      return { ok: false, reason: 'bad_ttl' };
    }
    ttlMs = ttl;
  }
  let updatedAt;
  if (raw.updatedAt !== undefined && raw.updatedAt !== null) {
    if (!Number.isFinite(Number(raw.updatedAt)) || Number(raw.updatedAt) < 0) {
      return { ok: false, reason: 'bad_updated_at' };
    }
    updatedAt = Number(raw.updatedAt);
  }
  return {
    ok: true,
    policy: { host, mode: raw.mode, includeSubdomains: raw.includeSubdomains === true, ttlMs, updatedAt },
  };
}

// 返回 { ok, error?, imported, rejected, total, reasons }。
async function importConsentPoliciesFromJson(text) {
  const api = consentApi();
  if (!api) return { ok: false, error: 'no_policy_api', imported: 0, rejected: 0 };
  let parsed = null;
  try { parsed = JSON.parse(String(text == null ? '' : text)); }
  catch { return { ok: false, error: 'bad_json', imported: 0, rejected: 0 }; }
  const rawList = Array.isArray(parsed)
    ? parsed
    : (parsed && typeof parsed === 'object' && Array.isArray(parsed.policies) ? parsed.policies : null);
  if (!rawList) return { ok: false, error: 'bad_shape', imported: 0, rejected: 0 };
  if (rawList.length > CONSENT_POLICY_IMPORT_MAX) {
    return { ok: false, error: 'too_many', imported: 0, rejected: 0, count: rawList.length };
  }
  const valid = [];
  const reasons = {};
  let rejected = 0;
  for (const raw of rawList) {
    const v = validateImportedConsentPolicy(raw, api);
    if (!v.ok) {
      rejected++;
      reasons[v.reason] = (reasons[v.reason] || 0) + 1;
      continue;
    }
    valid.push(v.policy);
  }
  if (!valid.length) {
    return { ok: false, error: rejected ? 'all_rejected' : 'empty', imported: 0, rejected, reasons };
  }
  // 合并：同 host 覆盖、其余保留。先在内存里合完，超上限就整体拒绝，一条都不写。
  let merged = Array.isArray(consentPoliciesState) ? [...consentPoliciesState] : [];
  for (const p of valid) {
    merged = api.upsertPolicy(merged, p);
    // 保留文件里的 updatedAt，让"导出 -> 导入"可以逐字段复现；文件里没有才用导入时刻。
    if (Number.isFinite(p.updatedAt)) {
      const idx = merged.findIndex((x) => x && x.host === p.host);
      if (idx >= 0) merged[idx] = { ...merged[idx], updatedAt: p.updatedAt };
    }
  }
  if (merged.length > CONSENT_POLICY_IMPORT_MAX) {
    return { ok: false, error: 'merge_exceeds_limit', imported: 0, rejected, total: merged.length };
  }
  const validated = api.validatePolicies(merged);
  if (!validated.ok) {
    return { ok: false, error: 'invalid_merge', imported: 0, rejected, errors: validated.errors.slice(0, 3) };
  }
  await chrome.storage.local.set({ consentSitePolicies: validated.policies });
  consentPoliciesState = validated.policies;
  renderConsentPolicies();
  return { ok: true, imported: valid.length, rejected, total: validated.policies.length, reasons };
}
window.__dfImportConsentPolicies = importConsentPoliciesFromJson;

const CONSENT_IO_ERROR_TEXT = {
  bad_json: '不是合法 JSON',
  bad_shape: '结构不对：需要 {"policies":[...]} 或纯数组',
  too_many: '条数超过上限 200，已整体拒绝',
  all_rejected: '没有一条通过校验，存储未改动',
  empty: '文件里没有策略条目',
  merge_exceeds_limit: '合并后超过 200 条上限，已整体拒绝（存储未改动）',
  invalid_merge: '合并结果未通过校验，存储未改动',
  no_policy_api: '策略模块未加载',
};

// 统一提示：成功显示"N 条已导入 / M 条被拒"，失败给出明确原因。
function reportConsentIo(result) {
  const el = document.getElementById('consent-io-msg');
  let text = '';
  let kind = '';
  if (result && result.ok) {
    text = `${result.imported} 条已导入` + (result.rejected ? ` / ${result.rejected} 条被拒` : '');
    if (result.rejected) {
      const why = Object.entries(result.reasons || {})
        .map(([k, v]) => `${k}${v}`).join('、');
      if (why) text += `（${why}）`;
    }
    text += `；当前共 ${result.total} 条`;
    kind = 'ok';
  } else {
    const base = CONSENT_IO_ERROR_TEXT[result && result.error] || ('导入失败：' + ((result && result.error) || '未知错误'));
    text = base + (result && result.rejected ? `（${result.rejected} 条被拒）` : '');
    kind = 'error';
  }
  if (el) { el.textContent = text; el.className = 'msg' + (kind ? ' ' + kind : ''); }
  setConsentStatus(text, kind);
  return text;
}

async function exportConsentPoliciesJson() {
  const btn = document.getElementById('consent-export-json');
  const old = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = '生成中'; }
  try {
    const payload = buildConsentPolicyExport();
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domain-firewall-consent-policies-${new Date().toISOString().replace(/[:.]/g, '-')}.json`;
    a.click();
    URL.revokeObjectURL(url);
    const msg = `已导出 ${payload.policies.length} 条策略`;
    const el = document.getElementById('consent-io-msg');
    if (el) { el.textContent = msg; el.className = 'msg ok'; }
    setConsentStatus(msg, 'ok');
    if (btn) { btn.textContent = '已导出'; setTimeout(() => { btn.textContent = old; }, 1500); }
    return payload;
  } catch (e) {
    const msg = '导出失败：' + (e && e.message ? e.message : String(e));
    const el = document.getElementById('consent-io-msg');
    if (el) { el.textContent = msg; el.className = 'msg error'; }
    setConsentStatus(msg, 'error');
    if (btn) { btn.textContent = old; }
    return null;
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function importConsentPoliciesText(text) {
  const result = await importConsentPoliciesFromJson(text);
  reportConsentIo(result);
  if (result && result.ok) await refreshConsentSessions();
  return result;
}

async function importConsentPoliciesFile(file) {
  if (!file) return { ok: false, error: 'no_file', imported: 0, rejected: 0 };
  let text = '';
  try { text = await file.text(); }
  catch (e) { return { ok: false, error: 'read_failed', imported: 0, rejected: 0 }; }
  return importConsentPoliciesText(text);
}

async function exportConsentHtml() {
  const btn = document.getElementById('consent-export');
  const old = btn ? btn.textContent : '';
  if (btn) { btn.disabled = true; btn.textContent = '生成中…'; }
  try {
    await refreshConsentSessions();
    const sessionRows = [
      ...consentActiveSessions.map((s) => ({ s, active: true })),
      ...consentHistorySessions.map((s) => ({ s, active: false })),
    ];
    const policyRows = consentPoliciesState.map((p) => `<tr>
      <td class="cell-wrap">${esc(p.host)}</td><td>${esc(consentModeLabel(p.mode))}</td>
      <td>${p.includeSubdomains ? '含子域名' : '精确 host'}</td>
      <td>${Math.round(Number(p.ttlMs || 0) / 60000)} 分钟</td></tr>`).join('');
    const summaryRows = sessionRows.map(({ s, active }) => {
      const stats = consentFindingStats(s);
      return `<tr>
        <td class="cell-wrap">${esc(s.pageHost || '-')}</td>
        <td>${esc(consentModeLabel(s.mode))}</td>
        <td>${esc(consentRejectLabel(s))}</td>
        <td>${active ? '进行中' : esc(CONSENT_END_REASON_LABELS[s.endReason] || s.endReason || '已结束')}</td>
        <td>${esc(fmtTime(s.startedAt))}</td>
        <td>${esc(active ? fmtTime(s.expiresAt) + ' 到期' : fmtTime(s.endedAt))}</td>
        <td>${stats.total}</td><td>${stats.cookie} / ${stats.auth}</td></tr>`;
    }).join('');
    const details = sessionRows.map(({ s, active }) => {
      const findings = Array.isArray(s.findings) ? s.findings : [];
      const rows = findings.map((f) => `<tr>
        <td>${esc(fmtTime(f.at))}</td>
        <td class="cell-wrap">${esc(f.requestHost || '-')}</td>
        <td>${esc(f.resourceType || '-')}</td>
        <td>${f.cookieHeaderPresent ? '是' : '否'}</td>
        <td>${f.authHeaderPresent ? '是' : '否'}</td></tr>`).join('');
      return `<details><summary>${esc(s.pageHost || '-')} · ${esc(consentModeLabel(s.mode))} · ${esc(consentRejectLabel(s))} · ${active ? '进行中' : '已结束'} · ${findings.length} 条请求</summary>
        <div class="table-wrap"><table class="fixed-table"><thead><tr><th style="width:20%">时间</th><th style="width:34%">请求主机</th><th style="width:16%">资源类型</th><th style="width:15%">带 Cookie</th><th style="width:15%">带 Authorization</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5">无观察记录</td></tr>'}</tbody></table></div></details>`;
    }).join('');
    const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<title>Domain Firewall Consent Guard 报告</title>
<style>
body{font:13px/1.5 system-ui,sans-serif;margin:24px;color:#222}
h1{font-size:20px}h2{font-size:15px;margin-top:24px}
table{border-collapse:collapse;width:100%;margin:8px 0 16px}
th,td{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:top}
th{background:#f4f4f4}details{margin:8px 0}
.fixed-table{table-layout:fixed}.cell-wrap{overflow-wrap:anywhere;word-break:break-word}
.table-wrap{max-height:min(420px,42vh);overflow:auto}.table-wrap thead th{position:sticky;top:0;z-index:2}
.note{color:#666;font-size:12px}
</style></head><body>
<h1>Domain Firewall · Consent Guard 观察报告</h1>
<p class="note">生成时间：${esc(new Date().toLocaleString())}；守卫：${consentGuardEnabledState ? '启用' : '关闭'}；默认策略：${esc(consentModeLabel(consentDefaultModeState))}</p>
<p class="note">只包含主机名、资源类型与 Cookie / Authorization 是否存在；不包含 Cookie 值、完整 URL 或请求体。</p>
<h2>站点策略（${consentPoliciesState.length}）</h2>
<div class="table-wrap"><table class="fixed-table"><thead><tr><th style="width:38%">站点</th><th style="width:18%">策略</th><th style="width:18%">范围</th><th style="width:26%">会话时长</th></tr></thead><tbody>${policyRows || '<tr><td colspan="4">无</td></tr>'}</tbody></table></div>
<h2>会话（${sessionRows.length}）</h2>
<div class="table-wrap"><table class="fixed-table"><thead><tr><th style="width:20%">站点</th><th style="width:10%">策略</th><th style="width:12%">拒绝确认</th><th style="width:10%">状态</th><th style="width:12%">开始</th><th style="width:12%">结束 / 到期</th><th style="width:8%">请求</th><th style="width:16%">Cookie / Auth</th></tr></thead><tbody>${summaryRows || '<tr><td colspan="8">无</td></tr>'}</tbody></table></div>
<h2>请求明细</h2>
${details || '<p class="note">无</p>'}
</body></html>`;
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domain-firewall-consent-${new Date().toISOString().replace(/[:.]/g, '-')}.html`;
    a.click();
    URL.revokeObjectURL(url);
    if (btn) { btn.textContent = '已导出'; setTimeout(() => { btn.textContent = old; }, 1500); }
  } catch (e) {
    console.error('[Domain Firewall options] 导出同意报告失败', e);
    if (btn) { btn.textContent = '导出失败'; setTimeout(() => { btn.textContent = old; }, 2000); }
  } finally {
    if (btn) btn.disabled = false;
  }
}

function bindConsentEvents() {
  const enabledEl = document.getElementById('consent-enabled');
  if (enabledEl) {
    enabledEl.onchange = async () => {
      await chrome.storage.local.set({ consentGuardEnabled: enabledEl.checked });
      setConsentStatus(
        enabledEl.checked
          ? '已启用；已打开的页面需刷新后才会自动识别弹窗（也可用弹窗按钮手动触发）'
          : '已关闭',
        enabledEl.checked ? 'ok' : '',
      );
    };
  }
  const defaultEl = document.getElementById('consent-default-mode');
  if (defaultEl) {
    defaultEl.onchange = async () => {
      const api = consentApi();
      const mode = api ? api.normalizeMode(defaultEl.value) : 'ask';
      await chrome.storage.local.set({ consentGuardDefaultMode: mode });
      setConsentStatus('默认策略已保存：' + consentModeLabel(mode), 'ok');
    };
  }
  const addBtn = document.getElementById('consent-add');
  if (addBtn) addBtn.onclick = addConsentPolicy;
  const hostEl = document.getElementById('consent-host');
  if (hostEl) {
    hostEl.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); addConsentPolicy(); }
    });
  }
  const refreshBtn = document.getElementById('consent-refresh');
  if (refreshBtn) refreshBtn.onclick = refreshConsentSessions;
  const exportBtn = document.getElementById('consent-export');
  if (exportBtn) exportBtn.onclick = exportConsentHtml;

  // ---- 2.8.4：站点策略 JSON 导出 / 导入 ----
  const exportJsonBtn = document.getElementById('consent-export-json');
  if (exportJsonBtn) exportJsonBtn.onclick = exportConsentPoliciesJson;
  const importPanel = document.getElementById('consent-import-panel');
  const importFileEl = document.getElementById('consent-import-file');
  const importTextEl = document.getElementById('consent-import-text');
  const showImportPanel = (show) => {
    if (importPanel) importPanel.hidden = !show;
    if (show && importTextEl) setTimeout(() => importTextEl.focus(), 0);
  };
  const pickBtn = document.getElementById('consent-import-pick');
  if (pickBtn && importFileEl) {
    pickBtn.onclick = () => {
      showImportPanel(true);
      // 只有在有用户手势时才允许点原生文件选择框；headless 验收直接走 DOM.setFileInputFiles。
      try { importFileEl.click(); } catch { /* 忽略：退化为文本框 */ }
    };
  }
  if (importFileEl) {
    importFileEl.onchange = async () => {
      const file = importFileEl.files && importFileEl.files[0] ? importFileEl.files[0] : null;
      const result = await importConsentPoliciesFile(file);
      importFileEl.value = '';
      return result;
    };
  }
  const toggleTextBtn = document.getElementById('consent-import-text-toggle');
  if (toggleTextBtn) toggleTextBtn.onclick = () => showImportPanel(importPanel ? importPanel.hidden : true);
  const applyBtn = document.getElementById('consent-import-apply');
  if (applyBtn) {
    applyBtn.onclick = async () => {
      if (!importTextEl) return;
      const text = importTextEl.value;
      if (!text.trim()) { setConsentStatus('请先粘贴策略 JSON', 'error'); return; }
      const result = await importConsentPoliciesText(text);
      if (result && result.ok) { importTextEl.value = ''; showImportPanel(false); }
    };
  }
  const cancelBtn = document.getElementById('consent-import-cancel');
  if (cancelBtn) cancelBtn.onclick = () => {
    if (importTextEl) importTextEl.value = '';
    showImportPanel(false);
  };
  const clearBtn = document.getElementById('consent-clear-history');
  if (clearBtn) {
    clearBtn.onclick = async () => {
      if (!confirm('清空已结束会话历史？进行中的会话不受影响。')) return;
      await chrome.storage.local.set({ consentHistory: [] });
      await refreshConsentSessions();
      setConsentStatus('已清空会话历史', 'ok');
    };
  }
}

// ============================================================================
// 初始化
// ============================================================================
async function init() {
  bindStaticEvents();
  bindStorageListeners();
  setupBatchImport();

  await Promise.all([
    loadLogs(),
    loadPickerRules(),
    loadBudgetConfig(),
    loadTtlConfig(),
    loadRulesets(),
    loadCustomData(),
    loadSecurity(),
    loadWhitelistReadonly(),
    loadCoreRuleStatus(),
    loadStreamingGateConfig(),
    loadMediaGrants(),
    loadAudit(),
    loadPrivacy(),
    loadConsent(),
  ]);

  await Promise.all([
    refreshBudgetSnapshot(),
    checkProgressBanner(),
  ]);
}

init().catch(e => {
  console.error('[Domain Firewall options] 初始化失败', e);
  const el = document.getElementById('count');
  if (el) el.textContent = '初始化失败：' + e;
});