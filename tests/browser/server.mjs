// Domain Firewall 2.8.3  浏览器验收用本地 HTTP 服务
// 单进程按 Host 头区分 page.test / frame.test / cdn*.test；只监听 127.0.0.1。
// 这个文件不会进成品包（scripts/build-dist.mjs 的 FORBIDDEN 会拒绝 tests/）。
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL, fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const TEST_VERSION = JSON.parse(fs.readFileSync(path.join(ROOT, 'manifest.json'), 'utf8')).version;

export const PORT = Number(process.env.DF_TEST_PORT || 18080);

export function makeWav() {
  const sampleRate = 8000;
  const seconds = 1;
  const samples = sampleRate * seconds;
  const dataSize = samples * 2;
  const buf = Buffer.alloc(44 + dataSize);
  buf.write('RIFF', 0, 'ascii');
  buf.writeUInt32LE(36 + dataSize, 4);
  buf.write('WAVE', 8, 'ascii');
  buf.write('fmt ', 12, 'ascii');
  buf.writeUInt32LE(16, 16);
  buf.writeUInt16LE(1, 20);          // PCM
  buf.writeUInt16LE(1, 22);          // mono
  buf.writeUInt32LE(sampleRate, 24);
  buf.writeUInt32LE(sampleRate * 2, 28);
  buf.writeUInt16LE(2, 32);
  buf.writeUInt16LE(16, 34);
  buf.write('data', 36, 'ascii');
  buf.writeUInt32LE(dataSize, 40);
  // 静音：后续字节保持 0
  return buf;
}

const WAV = makeWav();
const PLS = '#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:2\n#EXTINF:2.0,\nsegment.ts\n#EXT-X-ENDLIST\n';
const TS = Buffer.alloc(188 * 4, 0x47);
const MP4 = Buffer.concat([Buffer.from([0, 0, 0, 0x18, 0x66, 0x74, 0x79, 0x70]), Buffer.alloc(64, 0x20)]);
const AAC = Buffer.concat([Buffer.from([0xff, 0xf1, 0x50, 0x80]), Buffer.alloc(64, 0x00)]);

function hostOf(req) {
  const raw = String(req.headers.host || '');
  return raw.replace(/:\d+$/, '').toLowerCase();
}

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,HEAD,OPTIONS',
    'Access-Control-Allow-Headers': '*',
    'Access-Control-Expose-Headers': '*',
    'Cross-Origin-Resource-Policy': 'cross-origin',
    'Cache-Control': 'no-store',
  };
}

function pageBase(host) {
  return `http://${host}:${PORT}`;
}

function pageHtml(scenario, host) {
  const base = pageBase(host);
  const s = JSON.stringify(scenario);
  return `<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>DF ${TEST_VERSION} test  ${scenario}</title></head>
<body>
<h1>Domain Firewall test: ${scenario}</h1>
<div id="hide-me">hide me</div>
${scenario === 'consent' || scenario === 'consent-stuck' || scenario === 'consent-retry' ? '<header id="site-header" style="position:fixed;top:0;left:0;right:0"><button id="header-reject" type="button">Reject notifications</button></header><button id="content-reject" type="button">Reject newsletter</button><div id="cookie-banner" role="dialog"><button id="cmp-accept" type="button">Accept all</button><button id="cmp-reject" type="button">Reject all</button></div>' : ''}
<audio id="tone" src="${base}/tone.wav" preload="auto" loop></audio>
<script>
window.__dfTest = { scenario: ${s}, results: {}, actions: [], errors: [] };
window.addEventListener('message', (event) => {
  const data = event && event.data;
  if (!data || data.source !== 'df-test') return;
  if (!Array.isArray(window.__dfTest.iframeMessages)) window.__dfTest.iframeMessages = [];
  window.__dfTest.iframeMessages.push(data);
});
document.addEventListener('DOMContentLoaded', () => {
  const b = document.getElementById('cmp-reject');
  if (b) b.addEventListener('click', () => {
    window.__dfTest.results.autoClicked = true;
    const scenario = window.__dfTest.scenario;
    let clicks = Number(window.__dfTest.results.rejectClicks) || 0;
    clicks += 1;
    window.__dfTest.results.rejectClicks = clicks;
    const hide = scenario === 'consent' || (scenario === 'consent-retry' && clicks >= 2);
    // 正常场景模拟 CMP 接受拒绝并关闭横幅；consent-stuck 保留横幅，模拟“点击后仍未确认”的反例。
    if (hide) {
      const banner = document.getElementById('cookie-banner');
      if (banner) banner.style.display = 'none';
    }
  });
  const a = document.getElementById('cmp-accept');
  if (a) a.addEventListener('click', () => { window.__dfTest.results.acceptClicked = true; }, { once: true });
  const c = document.getElementById('content-reject');
  if (c) c.addEventListener('click', () => { window.__dfTest.results.contentRejectClicked = true; }, { once: true });
  const h = document.getElementById('header-reject');
  if (h) h.addEventListener('click', () => { window.__dfTest.results.headerRejectClicked = true; }, { once: true });
}, { once: true });
function sleep(ms){ return new Promise(r => setTimeout(r, ms)); }
async function dfFetch(url, label){
  const t0 = performance.now();
  try {
    const r = await fetch(url, { cache: 'no-store' });
    const b = await r.arrayBuffer();
    window.__dfTest.results[label] = { ok: true, status: r.status, bytes: b.byteLength, ms: Math.round(performance.now()-t0) };
    return true;
  } catch (e) {
    window.__dfTest.results[label] = { ok: false, error: String(e), ms: Math.round(performance.now()-t0) };
    return false;
  }
}
async function dfRetryFetch(url, label){
  const first = await dfFetch(url, label);
  window.__dfTest.results[label + '_firstOk'] = first;
  if (first) return true;
  await sleep(500);
  return await dfFetch(url, label + '_retry');
}
function appendScript(url, label){
  return new Promise(resolve => {
    const s = document.createElement('script');
    s.src = url;
    s.onload = () => { window.__dfTest.results[label] = { blocked: false, loaded: true }; resolve(true); };
    s.onerror = () => { window.__dfTest.results[label] = { blocked: true, loaded: false }; resolve(false); };
    document.head.appendChild(s);
  });
}
async function playTone(){
  try {
    const a = document.getElementById('tone');
    a.muted = true;
    await a.play();
    window.__dfTest.actions.push('play');
    return true;
  } catch (e) {
    window.__dfTest.actions.push('play-failed');
    window.__dfTest.errors.push('play: ' + String(e));
    return false;
  }
}
// A6 的跨域 iframe 正例必须用 <video>：静音音频不得借用标签页级激活。
async function playMutedVideo(){
  try {
    const v = document.createElement('video');
    v.muted = true; v.loop = true; v.preload = 'auto'; v.playsInline = true;
    v.style.cssText = 'width:640px;height:360px;display:block;background:#000';
    v.src = '${base}/tone.wav';
    document.body.appendChild(v);
    await v.play();
    window.__dfTest.actions.push('video-play');
    return true;
  } catch (e) {
    window.__dfTest.actions.push('video-play-failed');
    window.__dfTest.errors.push('video-play: ' + String(e));
    return false;
  }
}
// 直接由 <video> 发起的媒体文件请求（resourceType=media），用于验证严格档位只放行 media 的情形。
function tryVideo(host, label, timeoutMs){
  return new Promise((resolve) => {
    const v = document.createElement('video');
    v.muted = true; v.preload = 'auto'; v.style.display = 'none';
    let done = false;
    const finish = (ok) => {
      if (done) return;
      done = true;
      window.__dfTest.results[label] = { ok: !!ok, loaded: !!ok };
      try { v.remove(); } catch {}
      resolve(!!ok);
    };
    v.addEventListener('loadeddata', () => finish(true), { once: true });
    v.addEventListener('error', () => finish(false), { once: true });
    v.src = 'http://' + host + '.test:${PORT}/media/direct.mp4';
    document.body.appendChild(v);
    try { v.load(); } catch {}
    setTimeout(() => finish(false), timeoutMs || 2500);
  });
}
window.addEventListener('load', () => setTimeout(runScenario, 500));
async function runScenario(){
  const sc = window.__dfTest.scenario;
  try {
    if (sc === 'playlist') {
      await playTone(); await sleep(500);
      await dfRetryFetch('http://cdn-a.test:${PORT}/media/playlist.m3u8', 'playlist');
      await sleep(150);
      appendScript('http://cdn-a.test:${PORT}/a.js?case=during-grant', 'script_during_grant');
      await sleep(250);
      await dfFetch('http://cdn-a.test:${PORT}/a.js?case=xhr-during-grant', 'xhr_js');
      await dfFetch('http://cdn-a.test:${PORT}/media/segment.ts', 'segment');
    } else if (sc === 'tabclose' || sc === 'twotabs') {
      await playTone(); await sleep(500);
      await dfRetryFetch('http://cdn-a4.test:${PORT}/media/playlist.m3u8', 'playlist');
    } else if (sc === 'ended') {
      await playTone(); await sleep(500);
      await dfRetryFetch('http://cdn-a3.test:${PORT}/media/playlist.m3u8', 'playlist');
      window.__dfReadyForEnded = true;
      while (!window.__dfEndedTrigger) await sleep(100);
      const a = document.getElementById('tone');
      try { a.pause(); } catch {}
      a.dispatchEvent(new Event('ended'));
      window.__dfTest.actions.push('ended-dispatched');
    } else if (sc === 'switchoff') {
      await playTone(); await sleep(500);
      await dfRetryFetch('http://cdn-a5.test:${PORT}/media/playlist.m3u8', 'playlist');
    } else if (sc === 'iframe') {
      const f = document.createElement('iframe');
      f.src = 'http://frame.test:${PORT}/iframe.html?scenario=iframeinner';
      f.style.width = '640px'; f.style.height = '360px';
      document.body.appendChild(f);
      window.__dfTest.actions.push('iframe-added');
    } else if (sc === 'iframeinner') {
      await playMutedVideo(); await sleep(500);
      await dfRetryFetch('http://cdn-a6.test:${PORT}/media/playlist.m3u8', 'playlist');

    } else if (sc === 'iframeaudio') {
      // A9.4：顶层真实点击只产生标签页激活；静音音频在跨域 iframe 内且本框无互动。
      const f = document.createElement('iframe');
      f.src = 'http://frame.test:${PORT}/iframe.html?scenario=silentaudio';
      f.style.width = '640px'; f.style.height = '360px';
      document.body.appendChild(f);
      window.__dfTest.actions.push('audio-iframe-added');
    } else if (sc === 'audio') {
      await playTone(); await sleep(500);
      await dfRetryFetch('http://cdn-a6b.test:${PORT}/media/playlist.m3u8', 'playlist');
      await sleep(200);
      await dfFetch('http://cdn-a6b.test:${PORT}/media/audio.m4a', 'm4a');
    } else if (sc === 'silentaudio') {
      // 静音音频真实播放；本框没有任何用户互动，只有顶层标签页被点击。
      await playTone(); await sleep(500);
      await dfFetch('http://cdn-audio.test:${PORT}/media/playlist.m3u8', 'silent_playlist');
    } else if (sc === 'picker') {
      await playTone(); await sleep(500);
      await dfFetch('http://cdn-a7a.test:${PORT}/media/picker-lock.m3u8', 'picker_first');
      await sleep(800);
      await dfFetch('http://cdn-a7a.test:${PORT}/media/picker-lock.m3u8', 'picker_second');
    } else if (sc === 'adpriority') {
      await playTone(); await sleep(500);
      await dfRetryFetch('http://cdn-a7b.test:${PORT}/media/playlist.m3u8', 'playlist');
      await sleep(300);
      await dfFetch('http://cdn-a7b.test:${PORT}/media/ad101.ts', 'ad101');
      await dfFetch('http://cdn-never.test:${PORT}/x.ts', 'never_granted');
    } else if (sc === 'staticp2') {
      await playTone(); await sleep(500);
      await dfRetryFetch('http://cdnpri.test:${PORT}/media/-ad-manager/list.m3u8', 'staticp2');
    } else if (sc === 'heartbeat') {
      await playTone(); await sleep(500);
      await dfRetryFetch('http://cdn-a8.test:${PORT}/media/playlist.m3u8', 'playlist');
      for (let i = 1; i <= 5; i++) {
        await sleep(5000);
        await dfFetch('http://cdn-a8.test:${PORT}/media/beat' + i + '.ts', 'beat' + i);
      }
    } else if (sc === 'hostlimit') {
      await playTone(); await sleep(500);
      for (let i = 1; i <= 9; i++) {
        await dfRetryFetch('http://cdn-limit' + i + '.test:${PORT}/media/playlist.m3u8', 'limit' + i);
      }
    } else if (sc === 'hostlimitmedia') {
      // 用 <video> 直接请求媒体文件（resourceType=media）来测每档域名上限：
      // 第一次被拦会触发自动放行，第二次重试应成功（封闭档位两次都失败）。
      await playTone(); await sleep(500);
      for (let i = 1; i <= 9; i++) {
        await tryVideo('cdn-limit' + i, 'limit' + i);
        await sleep(900);
        await tryVideo('cdn-limit' + i, 'limit' + i + '_retry');
      }
    } else if (sc === 'tiercheck') {
      // 2.8 档位冒烟：同一页里跑关键判定（清单 / 分片 / 脚本 / XHR / 直接媒体 / 收回）
      await playTone(); await sleep(500);
      await dfRetryFetch('http://cdn-tier.test:${PORT}/media/playlist.m3u8', 'playlist');
      await sleep(150);
      appendScript('http://cdn-tier.test:${PORT}/a.js?case=tier', 'script_during_grant');
      await sleep(250);
      await dfFetch('http://cdn-tier.test:${PORT}/a.js?case=tier-xhr', 'xhr_js');
      await dfFetch('http://cdn-tier.test:${PORT}/media/segment.ts', 'segment');
      await tryVideo('cdn-tier2', 'direct');
      await sleep(900);
      await tryVideo('cdn-tier2', 'direct_retry');
    } else if (sc === 'whitelist') {
      await dfFetch('http://cdn-whitelist.test:${PORT}/a.js?case=whitelist', 'whitelist');
    } else if (sc === 'record') {
      await dfFetch('http://cdn-a.test:${PORT}/a.js?case=record', 'record');
    } else if (sc === 'custom') {
      await sleep(100);
    } else if (sc === 'consent') {
      // Consent Guard：等内容脚本点“Reject all”，再等后台建会话/装隔离规则后发一次请求。
      let waited = 0;
      while (!window.__dfTest.results.autoClicked && waited < 20000) {
        await sleep(100);
        waited += 100;
      }
      window.__dfTest.results.autoClickedAt = waited;
      await sleep(1500);
      try {
        const r = await fetch('http://cdn-cg.test:${PORT}/cg.ts?case=after-reject', {
          cache: 'no-store',
          headers: { Authorization: 'Bearer cg-test' },
        });
        const b = await r.arrayBuffer();
        window.__dfTest.results.after_reject = { ok: true, status: r.status, bytes: b.byteLength };
      } catch (e) {
        window.__dfTest.results.after_reject = { ok: false, error: String(e) };
      }
    } else if (sc === 'priority') {
      await sleep(200);
      await dfFetch('http://cdn-p.test:${PORT}/e1/x.ts', 'e1');
      await dfFetch('http://cdn-p.test:${PORT}/e2/x.ts', 'e2');
      await dfFetch('http://cdn-p.test:${PORT}/e3/x.ts', 'e3');
    }
    window.__dfTest.done = true;
  } catch (e) {
    window.__dfTest.errors.push(String(e));
    window.__dfTest.done = true;
  }
  window.__dfTest.userActivation = {
    hasBeenActive: !!(navigator.userActivation && navigator.userActivation.hasBeenActive),
    isActive: !!(navigator.userActivation && navigator.userActivation.isActive)
  };
  try {
    if (parent !== window) {
      parent.postMessage({
        source: 'df-test',
        scenario: sc,
        results: window.__dfTest.results,
        actions: window.__dfTest.actions,
        errors: window.__dfTest.errors,
        userActivation: window.__dfTest.userActivation
      }, '*');
    }
  } catch {}
}
</script>
</body>
</html>`;
}

function handle(req, res) {
  const host = hostOf(req);
  const url = new URL(req.url, `http://${host}`);
  const pathname = decodeURIComponent(url.pathname);
  if (req.method === 'OPTIONS') {
    res.writeHead(204, corsHeaders());
    res.end();
    return;
  }
  const headers = { ...corsHeaders() };

  if (host === 'page.test' || host === 'frame.test' || host === 'www.page.test') {
    if (pathname === '/tone.wav') {
      headers['Content-Type'] = 'audio/wav';
      res.writeHead(200, headers);
      res.end(WAV);
      return;
    }
    if (host === 'frame.test' && pathname === '/iframe.html') {
      const scenario = url.searchParams.get('scenario') || 'iframeinner';
      headers['Content-Type'] = 'text/html; charset=utf-8';
      res.writeHead(200, headers);
      res.end(pageHtml(scenario, host));
      return;
    }
    if (pathname === '/' || pathname === '/index.html') {
      const scenario = url.searchParams.get('scenario') || 'baseline';
      let html = pageHtml(scenario, host);
      if (scenario === 'baseline') {
        html = html.replace('</head>', `<script src="http://cdn.test:${PORT}/a.js?case=baseline"></script>
</head>`);
      }
      headers['Content-Type'] = 'text/html; charset=utf-8';
      res.writeHead(200, headers);
      res.end(html);
      return;
    }
  }

  // CDN（cdn*.test）
  if (host.endsWith('.test')) {
    if (/\.m3u8($|\?)/i.test(pathname)) {
      headers['Content-Type'] = 'application/vnd.apple.mpegurl';
      res.writeHead(200, headers);
      res.end(PLS);
      return;
    }
    if (/\.(ts|m4s)($|\?)/i.test(pathname)) {
      headers['Content-Type'] = 'video/mp2t';
      res.writeHead(200, headers);
      res.end(TS);
      return;
    }
    if (/\.mp4($|\?)/i.test(pathname)) {
      headers['Content-Type'] = 'video/mp4';
      res.writeHead(200, headers);
      res.end(MP4);
      return;
    }
    if (/\.m4a($|\?)/i.test(pathname)) {
      headers['Content-Type'] = 'audio/mp4';
      res.writeHead(200, headers);
      res.end(MP4);
      return;
    }
    if (/\.aac($|\?)/i.test(pathname)) {
      headers['Content-Type'] = 'audio/aac';
      res.writeHead(200, headers);
      res.end(AAC);
      return;
    }
    if (/\.js($|\?)/i.test(pathname)) {
      headers['Content-Type'] = 'application/javascript; charset=utf-8';
      res.writeHead(200, headers);
      res.end('window.__dfCdnLoaded = (window.__dfCdnLoaded || 0) + 1;\n');
      return;
    }
    headers['Content-Type'] = 'text/plain; charset=utf-8';
    res.writeHead(200, headers);
    res.end('ok from ' + host + pathname + '\n');
    return;
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', ...corsHeaders() });
  res.end('not found: host=' + host + ' path=' + pathname + '\n');
}

export function createServer() {
  return http.createServer(handle);
}

export async function startServer(port = PORT) {
  const server = createServer();
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });
  return {
    server,
    port,
    async close() {
      // Chrome 会保留 keep-alive 连接；只调 server.close() 会一直等回调，验收进程看起来像卡死。
      // 先强制断开所有连接，再关闭监听。
      try { if (typeof server.closeAllConnections === 'function') server.closeAllConnections(); } catch { /* ignore */ }
      await new Promise(resolve => server.close(resolve));
    },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const srv = await startServer();
  console.log('[df-test-server] listening on http://127.0.0.1:' + srv.port);
  console.log('[df-test-server] page.test / frame.test / cdn*.test via Host header');
}