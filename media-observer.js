// Domain Firewall  流媒体播放观察器（2.6）
// 运行在每一个 http/https frame（all_frames: true）。只做三件事：
//   1. 只有浏览器真实发起的 play/playing 事件 + 真实播放状态/进度，才建立该 frame 的媒体会话；
//   2. 播放中每 60 秒（TTL 更短时按 TTL/2 缩短）发 heartbeat，避免长视频/直播被空闲 TTL 错误收回；
//   3. play 后从 performance 资源条目里提取媒体 hostname 线索（只报 host，不报完整 URL）。
// 注意：这里绝对不能注册 chrome.runtime.onMessage  content.js 的 pingpong 依赖唯一响应者。
(function () {
  'use strict';
  if (window.__dfMediaObserverLoaded) return;
  window.__dfMediaObserverLoaded = true;

  const MEDIA_EXT_RE = /(\.m3u8|\.mpd|\.ts|\.m4s|\.mp4|\.m4a|\.aac)(\?|#|$)/i;
  const START_THROTTLE_MS = 1000;
  const HINT_THROTTLE_MS = 2000;
  const HEARTBEAT_MIN_GAP_MS = 1000;
  const MAX_HINT_HOSTS = 20;
  const DEFAULT_HEARTBEAT_MS = 60 * 1000;
  const DEFAULT_TTL_MS = 10 * 60 * 1000;

  let lastStartAt = 0;
  let lastHintAt = 0;
  let lastHeartbeatAt = 0;
  let heartbeatMs = DEFAULT_HEARTBEAT_MS;
  let heartbeatTimer = null;
  let hasReportedPlay = false;
  const activeMedia = new Set();
  const playbackSamples = new WeakMap();
  const waitingForStart = new WeakSet();

  function send(message) {
    try {
      const p = chrome.runtime.sendMessage(message);
      if (p && typeof p.catch === 'function') p.catch(() => {});
    } catch {
      // 扩展重载 / 上下文失效时静默
    }
  }

  function isMediaElement(target) {
    const tag = target && target.tagName;
    return tag === 'VIDEO' || tag === 'AUDIO';
  }

  function computeHeartbeatMs(ttlMs) {
    const ttl = Number(ttlMs);
    if (!Number.isFinite(ttl) || ttl <= 0) return DEFAULT_HEARTBEAT_MS;
    // 默认 TTL 10 分钟  60 秒；测试/用户把 TTL 调短时按 TTL/2 缩短，
    // 保证心跳永远早于空闲回收。生产默认仍是 60 秒。
    return Math.max(1000, Math.min(DEFAULT_HEARTBEAT_MS, Math.floor(ttl / 2)));
  }

  function loadHeartbeatConfig() {
    try {
      chrome.storage.local.get({ mediaGrantTtlMs: DEFAULT_TTL_MS }, (v) => {
        if (chrome.runtime.lastError) return;
        heartbeatMs = computeHeartbeatMs(v && v.mediaGrantTtlMs);
        if (heartbeatTimer) {
          clearInterval(heartbeatTimer);
          heartbeatTimer = null;
          ensureHeartbeat();
        }
      });
    } catch { /* ignore */ }
  }

  function stopHeartbeat() {
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
    }
  }

  function ensureHeartbeat() {
    if (heartbeatTimer || !hasReportedPlay) return;
    heartbeatTimer = setInterval(() => sendHeartbeat(false), heartbeatMs);
  }

  function hasPlayingMedia() {
    for (const el of [...activeMedia]) {
      if (!el || el.ended || el.paused) activeMedia.delete(el);
    }
    for (const el of activeMedia) {
      if (!el.paused && !el.ended) return true;
    }
    return false;
  }

  // 心跳进度校验：连续两个周期 currentTime 没有变化（且未暂停）就不发心跳，
  // 防止假装在播的页面无限续期。循环音频用绝对差值判断，不要求单调递增。
  function collectProgress() {
    let progressed = false;
    for (const el of [...activeMedia]) {
      if (!el || el.ended || el.paused) {
        activeMedia.delete(el);
        continue;
      }
      const sample = playbackSamples.get(el) || { lastTime: Number(el.currentTime) || 0, stagnant: 0 };
      const current = Number(el.currentTime) || 0;
      if (Math.abs(current - sample.lastTime) > 0.01) {
        sample.lastTime = current;
        sample.stagnant = 0;
        progressed = true;
      } else {
        sample.stagnant += 1;
        if (sample.stagnant >= 2) activeMedia.delete(el);
      }
      playbackSamples.set(el, sample);
    }
    return progressed;
  }

  function sendHeartbeat(force) {
    if (!hasReportedPlay) return;
    if (!force && !collectProgress()) {
      if (!hasPlayingMedia()) stopHeartbeat();
      return;
    }
    const now = Date.now();
    if (now - lastHeartbeatAt < HEARTBEAT_MIN_GAP_MS) return;
    lastHeartbeatAt = now;
    send({ type: 'media-session', phase: 'heartbeat' });
  }

  function isReallyPlaying(el) {
    if (!el || el.ended || el.paused) return false;
    if (Number(el.readyState) < 2) return false;
    return Number(el.currentTime) > 0 || Number(el.duration) > 0 || Number(el.videoWidth) > 0;
  }

  function beginRealPlayback(el) {
    if (!isReallyPlaying(el)) return false;
    const already = activeMedia.has(el);
    activeMedia.add(el);
    hasReportedPlay = true;
    if (!playbackSamples.has(el)) {
      playbackSamples.set(el, { lastTime: Number(el.currentTime) || 0, stagnant: 0 });
    }
    ensureHeartbeat();
    if (!already) {
      notifyStart();
      sendHeartbeat(true);
    }
    return true;
  }

  // play/playing 事件本身可能早于 metadata/第一帧；挂一次性 timeupdate，真起播后再上报。
  function armStartWhenReal(el) {
    if (waitingForStart.has(el)) return;
    waitingForStart.add(el);
    const onTimeUpdate = () => {
      if (!isReallyPlaying(el)) return;
      waitingForStart.delete(el);
      el.removeEventListener('timeupdate', onTimeUpdate, true);
      beginRealPlayback(el);
    };
    el.addEventListener('timeupdate', onTimeUpdate, true);
  }

  function sendHints() {
    const now = Date.now();
    if (now - lastHintAt < HINT_THROTTLE_MS) return;
    lastHintAt = now;
    let entries;
    try { entries = performance.getEntriesByType('resource'); }
    catch { return; }
    const hosts = [];
    const seen = new Set();
    for (const entry of entries || []) {
      const name = entry && entry.name;
      if (!name || !MEDIA_EXT_RE.test(name)) continue;
      let host;
      try { host = new URL(name).hostname; } catch { continue; }
      if (!host || seen.has(host)) continue;
      seen.add(host);
      hosts.push(host);
      if (hosts.length >= MAX_HINT_HOSTS) break;
    }
    if (hosts.length) send({ type: 'media-hints', hosts });
  }

  function notifyStart() {
    const now = Date.now();
    if (now - lastStartAt < START_THROTTLE_MS) return;
    lastStartAt = now;
    send({ type: 'media-session', phase: 'start' });
    // 播放刚开始时资源条目可能还没出现，稍等一拍再读；随后再补一次。
    setTimeout(sendHints, 60);
    setTimeout(sendHints, 2800);
  }

  function onMediaEvent(event) {
    if (!isMediaElement(event.target)) return;
    const target = event.target;
    const type = event.type;
    if (type === 'play' || type === 'playing') {
      // 页面 dispatchEvent(new Event('play')) 的 isTrusted=false，直接丢弃。
      if (event.isTrusted !== true) return;
      if (isReallyPlaying(target)) {
        beginRealPlayback(target);
      } else {
        armStartWhenReal(target);
      }
    } else if (type === 'pause' || type === 'emptied') {
      const wasActive = activeMedia.has(target);
      activeMedia.delete(target);
      // 只对"真的播放过、且这个标签页已经没有别的在播元素"的情况上报 stop：
      // 失败/被移除的 <video> 也会发 emptied；多元素页面暂停一个也不该收回全部放行。
      if (wasActive && !hasPlayingMedia()) send({ type: 'media-session', phase: 'stop' });
      if (!hasPlayingMedia()) stopHeartbeat();
    } else if (type === 'ended') {
      activeMedia.delete(target);
      send({ type: 'media-session', phase: 'ended' });
      if (!hasPlayingMedia()) stopHeartbeat();
    }
  }

  const opts = { capture: true, passive: true };
  for (const type of ['play', 'playing', 'pause', 'emptied', 'ended']) {
    document.addEventListener(type, onMediaEvent, opts);
  }
  window.addEventListener('pagehide', () => {
    // 页面卸载  暂停：刷新 / 导航后必须撤销这一 tab 的临时持有。
    stopHeartbeat();
    send({ type: 'media-session', phase: 'unload' });
  }, { capture: true });

  try {
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area !== 'local' || !changes.mediaGrantTtlMs) return;
      heartbeatMs = computeHeartbeatMs(changes.mediaGrantTtlMs.newValue);
      if (heartbeatTimer) {
        clearInterval(heartbeatTimer);
        heartbeatTimer = null;
        ensureHeartbeat();
      }
    });
  } catch { /* ignore */ }

  loadHeartbeatConfig();
})();