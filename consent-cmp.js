// Consent Guard CMP 识别：纯文本/选择器逻辑，DOM 操作留给 content script。
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.ConsentCmp = api;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  const CMP_SELECTORS = Object.freeze({
    onetrust: ['#onetrust-banner-sdk', '#onetrust-reject-all-handler', '.ot-pc-refuse-all-handler'],
    cookiebot: ['#CybotCookiebotDialog', '#CybotCookiebotDialogBodyButtonDecline'],
    didomi: ['.didomi-popup-container', '#didomi-notice-disagree-button'],
    quantcast: ['.qc-cmp2-container', '[data-testid="reject-all"]'],
    usercentrics: ['#usercentrics-root'],
    sourcepoint: ['iframe[id^="sp_message_iframe_"]'],
  });

  const REJECT_TEXTS = Object.freeze([
    'reject all', 'reject', 'deny', 'decline', 'decline all', 'refuse all', 'refuse',
    'necessary only', 'only necessary', 'disagree',
    '拒绝', '拒绝全部', '拒绝所有', '不允许', '仅必要', '只允许必要', '不同意', '不接受',
    'rifiuta', 'ablehnen', 'refuser', 'rechazar',
    'solo i cookie necessari', 'solo necessari', 'nur notwendige', 'tout refuser',
    'uniquement nécessaires', 'solo necesarias',
  ]);

  // 这些短语优先级高于 accept：CMP 常用 “Accept only necessary” 这类按钮。
  const NEGATIVE_OVERRIDES = Object.freeze([
    'necessary only', 'only necessary', 'solo i cookie necessari', 'solo necessari',
    'nur notwendige', 'uniquement nécessaires', 'solo necesarias',
    '仅必要', '只接受必要',
  ]);

  const ACCEPT_TEXTS = Object.freeze([
    'accept all', 'accept', 'agree', 'allow all', 'consent',
    '同意全部', '接受全部', '允许全部', '同意', '接受',
  ]);

  const ACCEPT_HINTS = Object.freeze(['accept', 'agree', 'allow all', '同意', '接受', '允许全部']);

  // 打开二级设置本身不代表同意；找到拒绝按钮后再点。
  const PREFERENCES_TEXTS = Object.freeze([
    'more options', 'options', 'customize', 'customise', 'manage preferences',
    'preferences', 'settings', 'cookie settings', 'privacy settings',
    '选项', '设置', '偏好设置', '自定义', '管理偏好',
    'optionen', 'einstellungen', 'préférences', 'paramètres', 'opciones', 'configuración',
  ]);

  function normalize(text) {
    return String(text == null ? '' : text).replace(/\s+/g, ' ').trim().toLowerCase();
  }

  // ASCII 短语按“整词”匹配（前后不能紧挨着字母）：避免 "deny" 命中更长的无关词。
  // 含 CJK / 带重音字母的短语仍用子串匹配（\b 对它们不适用）。
  function containsPhrase(s, phrase) {
    if (!/^[a-z0-9 '\-]+$/.test(phrase)) return s.includes(phrase);
    let from = 0;
    for (;;) {
      const i = s.indexOf(phrase, from);
      if (i < 0) return false;
      const before = i === 0 ? '' : s[i - 1];
      const after = s[i + phrase.length] || '';
      if (!/[a-z]/.test(before) && !/[a-z]/.test(after)) return true;
      from = i + 1;
    }
  }

  function classifyText(text) {
    const s = normalize(text);
    if (!s) return null;
    // "disagree" 含子串 "agree"：先去掉负向词再判 accept，否则 "I disagree" 会被当成同意。
    const forAccept = s
      .replace(/\bdisagree\b/g, '')
      .replace(/不同意/g, '')
      .replace(/不接受/g, '');
    if (NEGATIVE_OVERRIDES.some((r) => s.includes(r))) return 'reject';
    const hasReject = REJECT_TEXTS.some((r) => containsPhrase(s, r));
    const hasAccept = ACCEPT_TEXTS.some((a) => forAccept.includes(a));
    // 同一段文字同时出现接受/拒绝时不动，宁可漏点也不误点。
    if (hasReject && hasAccept) return null;
    if (hasReject) return 'reject';
    if (hasAccept) return 'accept';
    return null;
  }

  function pickReject(candidates) {
    if (!Array.isArray(candidates)) return null;
    for (const c of candidates) {
      if (classifyText(c) === 'reject') return c;
    }
    return null;
  }

  function hasAcceptHint(text) {
    const s = normalize(text);
    if (/(disagree|decline|reject|refuse|不同意|不接受)/.test(s)) return false;
    return ACCEPT_HINTS.some((a) => s.includes(a));
  }

  function isPreferencesText(text) {
    const s = normalize(text);
    return PREFERENCES_TEXTS.some((p) => s.includes(p));
  }

  return {
    CMP_SELECTORS, REJECT_TEXTS, ACCEPT_TEXTS, PREFERENCES_TEXTS,
    normalize, classifyText, pickReject, hasAcceptHint, isPreferencesText, containsPhrase,
  };
});
