// Consent Guard 会话状态：纯函数；不读写存储、不碰 DNR。
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.ConsentSession = api;
})(typeof globalThis !== 'undefined' ? globalThis : self, function () {
  'use strict';

  const MODES = Object.freeze(['observe', 'quarantine']);
  const REJECT_STATES = Object.freeze(['attempted', 'verifying', 'confirmed', 'unconfirmed', 'unobserved']);
  const DEFAULT_TTL_MS = 5 * 60 * 1000;
  const MIN_TTL_MS = 60 * 1000;
  const MAX_TTL_MS = 30 * 60 * 1000;

  function normalizeTtl(raw) {
    const n = Number(raw);
    if (!Number.isFinite(n)) return DEFAULT_TTL_MS;
    return Math.max(MIN_TTL_MS, Math.min(MAX_TTL_MS, Math.round(n)));
  }

  function createSession(input, now = Date.now()) {
    const mode = MODES.includes(input && input.mode) ? input.mode : 'observe';
    const ttlMs = normalizeTtl(input && input.ttlMs);
    return {
      id: 'cg_' + now + '_' + Math.random().toString(36).slice(2, 8),
      tabId: Number.isInteger(input && input.tabId) ? input.tabId : -1,
      pageHost: typeof input.pageHost === 'string' ? input.pageHost : '',
      mode,
      startedAt: now,
      expiresAt: now + ttlMs,
      status: 'active',
      rejectState: 'attempted',
      rejectEvidence: null,
      attemptCount: Number.isInteger(input && input.attemptCount) ? Math.max(0, input.attemptCount) : 0,
      lastAttemptAt: now,
      confirmedAt: null,
      verificationDeadline: 0,
      blockedCount: 0,
      findings: [],
    };
  }

  function sanitizeRejectState(raw, fallback = 'unconfirmed') {
    return REJECT_STATES.includes(raw) ? raw : fallback;
  }

  // 只描述“拒绝动作”的确认进度，不改会话生命周期（active/ended/expired）。
  function applyRejectState(session, state, evidence = null, now = Date.now()) {
    if (!session || !REJECT_STATES.includes(state)) return session;
    session.rejectState = state;
    session.rejectEvidence = typeof evidence === 'string' ? evidence.slice(0, 40) : null;
    if (state === 'confirmed') session.confirmedAt = now;
    if (state === 'attempted' || state === 'verifying') session.confirmedAt = null;
    return session;
  }

  function isExpired(session, now = Date.now()) {
    return !session || session.status !== 'active' || !Number.isFinite(session.expiresAt) || session.expiresAt <= now;
  }

  function endSession(session, reason = 'ended', now = Date.now()) {
    if (!session) return null;
    return { ...session, status: reason === 'expired' ? 'expired' : 'ended', endedAt: now };
  }

  function sanitizeFinding(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const requestHost = typeof raw.requestHost === 'string' ? raw.requestHost.slice(0, 253) : '';
    if (!requestHost) return null;
    return {
      requestHost,
      resourceType: typeof raw.resourceType === 'string' ? raw.resourceType.slice(0, 40) : null,
      cookieHeaderPresent: raw.cookieHeaderPresent === true,
      authHeaderPresent: raw.authHeaderPresent === true,
      knownTracker: raw.knownTracker === true,
      at: Number.isFinite(raw.at) ? raw.at : Date.now(),
    };
  }

  return {
    MODES, REJECT_STATES, DEFAULT_TTL_MS, MIN_TTL_MS, MAX_TTL_MS,
    normalizeTtl, createSession, isExpired, endSession, sanitizeFinding,
    sanitizeRejectState, applyRejectState,
  };
});
