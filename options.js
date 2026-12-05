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

// ============================================================================
// 工具函数
// ============================================================================
function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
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
      if (s.length > 120) s = s.slice(0, 120) + '…';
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
      <td class="mono">${esc(site)}</td>
      <td>${esc(auditDetailText(e))}</td>
      <td>${rules}</td>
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
      <td class="mono">${esc(site)}</td>
      <td>${esc(auditDetailText(e))}</td>
      <td class="mono">${esc(rules)}</td>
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
${events.length ? `<table>
<thead><tr><th>时间</th><th>类别</th><th>动作</th><th>结果</th><th>站点 / 域名</th><th>说明</th><th>规则 ID</th></tr></thead>
<tbody>${rows}</tbody></table>` : '<p class="muted">没有审计事件。</p>'}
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
      '<td class="mono">' + esc(g.host || '') + kindTag + '</td>' +
      '<td>' + expires + '</td>' +
      '<td>' + esc(reason) + '</td>' +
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
      <td class="url">${esc(log.url)}</td>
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
      <td class="mono">${esc(r.selector)}</td>
      <td class="mono">${r.url ? esc(r.url) : '<span class="muted">—</span>'}</td>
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
  box.innerHTML = Object.entries(RULESET_META).map(([id, meta]) => {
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
    <td class="mono">${esc(r.text)}</td>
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
  });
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
    loadStreamingGateConfig(),
    loadMediaGrants(),
    loadAudit(),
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