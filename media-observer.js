// Domain Firewall  流媒体播放观察器（2.6）
// 运行在每一个 http/https frame（all_frames: true）。只做三件事：
//   1. 只有浏览器真实发起的 play/playing 事件 + 真实播放状态/进度，才建立该 frame 的媒体会话；
//      静音自动播放若本 frame 没有用户激活：<video> 可查标签页级可信互动，<audio> 必须拒绝；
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

  let lastStartAt = 0;
  let lastHintAt = 0;
  let lastHeartbeatAt = 0;
  let heartbeatMs = DEFAULT_HEARTBEAT_MS;
  let heartbeatTimer = null;
  let hasReportedPlay = false;
  const activeMedia = new Set();
  const playbackSamples = new WeakMap();
  const waitingForStart = new WeakSet();

  // 心跳间隔由后台在 media-session 的响应里下发（取决于当前安全档位的 TTL）。
  // 内容脚本不再读取 storage：storage 对任意网页里的脚本环境应当是不可见的。
  function send(message) {
    try {
      const p = chrome.runtime.sendMessage(message);
      if (p && typeof p.then === 'function') p.then(applyHeartbeatFromBackground, () => {});
    } catch {
      // 扩展重载 / 上下文失效时静默
    }
  }

  function applyHeartbeatFromBackground(res) {
    const ms = Number(res && res.heartbeatMs);
    if (!Number.isFinite(ms) || ms <= 0) return;
    const next = Math.max(1000, Math.min(DEFAULT_HEARTBEAT_MS, Math.floor(ms)));
    if (next === heartbeatMs) return;
    heartbeatMs = next;
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
      heartbeatTimer = null;
      ensureHeartbeat();
    }
  }

  function isMediaElement(target) {
    const tag = target && target.tagName;
    return tag === 'VIDEO' || tag === 'AUDIO';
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

  // 可信度：只有像用户在看 / 在听的播放才建立媒体会话。
  // 页面脚本可用静音自动播放的小 <video> 触发 play 事件，再配合媒体请求骗临时放行。
  // 两层放宽范围必须保持区别：
  //   1. 有声播放、本 frame 的真实用户操作对 <video>/<audio> 都有效；
  //   2. 顶层页面已上报的标签页级激活只能兜底 <video>；静音 <audio> 仍必须有声或本框互动；
  //   3. <video> 还必须有可见尺寸；<audio> 不看尺寸。
  // 暂时不可信的元素放进 pendingMedia，用户点击 / 按键 / 取消静音后再重新判断。
  const MIN_VIDEO_WIDTH = 64;
  const MIN_VIDEO_HEIGHT = 36;
  const pendingMedia = new Set();
  const credibilityChecks = new Set();

  function userHasInteracted() {
    try { return !!(navigator.userActivation && navigator.userActivation.hasBeenActive); }
    catch { return false; }
  }

  // 3 秒超时、失败关闭：后台没回答时不把静音播放视为可信。
  function queryTabActivated() {
    return new Promise((resolve) => {
      let settled = false;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(value === true);
      };
      const timer = setTimeout(() => finish(false), 3000);
      try {
        const p = chrome.runtime.sendMessage({ type: 'media-tab-activated' });
        if (p && typeof p.then === 'function') {
          p.then((res) => finish(!!(res && res.ok === true && res.activated === true)), () => finish(false));
        } else {
          finish(false);
        }
      } catch {
        finish(false);
      }
    });
  }

  async function isCredibleMedia(el) {
    const audible = !el.muted && Number(el.volume) > 0;
    if (!audible && !userHasInteracted()) {
      // 标签页级激活只对 <video> 兜底。跨域 <audio> 不能借用顶层页面的点击，
      // 否则任意静音音频都能把标签页激活扩大成媒体域名放行。
      if (el.tagName !== 'VIDEO') return false;
      const tabActivated = await queryTabActivated();
      if (!tabActivated) return false;
    }
    if (el.tagName === 'VIDEO') {
      try {
        const r = el.getBoundingClientRect();
        if (r.width < MIN_VIDEO_WIDTH || r.height < MIN_VIDEO_HEIGHT) return false;
        const st = getComputedStyle(el);
        if (st.visibility === 'hidden' || st.display === 'none' || Number(st.opacity) === 0) return false;
      } catch { return false; }
    }
    return true;
  }

  async function tryBeginPlayback(el) {
    if (!isReallyPlaying(el)) { armStartWhenReal(el); return; }
    if (credibilityChecks.has(el)) return;
    credibilityChecks.add(el);
    let credible = false;
    try {
      credible = await isCredibleMedia(el);
    } finally {
      credibilityChecks.delete(el);
    }
    if (!credible) {
      if (el.isConnected && !el.paused && !el.ended) pendingMedia.add(el);
      return;
    }
    // 等待后台答复期间元素可能已经暂停/结束，建立会话前重新验证真实播放状态。
    if (!isReallyPlaying(el)) {
      armStartWhenReal(el);
      return;
    }
    pendingMedia.delete(el);
    beginRealPlayback(el);
  }

  async function recheckPending() {
    for (const el of [...pendingMedia]) {
      if (!el.isConnected || el.paused || el.ended) { pendingMedia.delete(el); continue; }
      if (credibilityChecks.has(el)) continue;
      credibilityChecks.add(el);
      let credible = false;
      try {
        credible = await isCredibleMedia(el);
      } finally {
        credibilityChecks.delete(el);
      }
      if (credible) {
        pendingMedia.delete(el);
        if (isReallyPlaying(el)) beginRealPlayback(el);
      }
    }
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
      tryBeginPlayback(el);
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
      tryBeginPlayback(target);
    } else if (type === 'volumechange') {
      // 取消静音后，之前不可信的在播元素可能变得可信。
      if (pendingMedia.has(target)) recheckPending();
    } else if (type === 'pause' || type === 'emptied') {
      pendingMedia.delete(target);
      const wasActive = activeMedia.has(target);
      activeMedia.delete(target);
      // 只对"真的播放过、且这个标签页已经没有别的在播元素"的情况上报 stop：
      // 失败/被移除的 <video> 也会发 emptied；多元素页面暂停一个也不该收回全部放行。
      if (wasActive && !hasPlayingMedia()) send({ type: 'media-session', phase: 'stop' });
      if (!hasPlayingMedia()) stopHeartbeat();
    } else if (type === 'ended') {
      pendingMedia.delete(target);
      activeMedia.delete(target);
      // 后台收到 ended 会结束整个标签页的会话并收回所有放行，所以只有这个 frame 里
      // 已经没有别的在播元素时才上报；否则一个短音效 / 预览片段播完，会让主视频的后续分片被拦。
      // 注意：正常播完时浏览器先发 pause 再发 ended，所以这里不能再要求元素“曾经活跃”。
      if (!hasPlayingMedia()) {
        send({ type: 'media-session', phase: 'ended' });
        stopHeartbeat();
      }
    }
  }

  const opts = { capture: true, passive: true };
  for (const type of ['play', 'playing', 'volumechange', 'pause', 'emptied', 'ended']) {
    document.addEventListener(type, onMediaEvent, opts);
  }
  // 当前 frame 用户真实操作后（浏览器此时已更新粘性用户激活状态），重新判断之前不可信的元素。
  for (const type of ['pointerdown', 'keydown', 'touchstart']) {
    document.addEventListener(type, (event) => {
      if (event.isTrusted === true && pendingMedia.size) setTimeout(recheckPending, 0);
    }, opts);
  }
  window.addEventListener('pagehide', () => {
    // 页面卸载  暂停：刷新 / 导航后必须撤销这一 tab 的临时持有。
    stopHeartbeat();
    send({ type: 'media-session', phase: 'unload' });
  }, { capture: true });

})();
