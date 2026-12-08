# Domain Firewall 2.8  浏览器验收装置

一套装置，覆盖 A1–A9 真机验收、DNR 优先级实验、日常回归、安全策略/审计/信任边界验收（S1–S6），以及隐私审计 / Consent Guard 验收（privacy / consent1）。

## 前置条件

- Node **v24.22.0**（使用内置 `fetch` / `WebSocket`）。
- 本机 Chrome（用 `DF_CHROME` 指定可执行文件；默认取 PATH 里的 `chrome.exe`）。
- 已构建扩展：`node scripts/build-dist.mjs --target chrome`。
- Windows 上会打开一个独立 Chrome 窗口；使用 `.dsh-dev/chrome-profile-<随机>` 临时 profile，跑完删除，不碰日常浏览器配置。
- 受限会话（例如低完整性沙箱）里本进程可能无法直接 spawn Chromium：可先自行启动 Chrome 并暴露 CDP 端口，然后设 `DF_CDP_PORT=9222` 让测试复用；`DF_TEST_PORT` 可改本地 HTTP 服务端口（默认 18080）。
- **Windows 受限沙箱实测**：直接 spawn Chrome 会立刻被系统掐掉（退出码 `0xffff0001`）；真机验收需要在放开权限的会话里跑（例如 `danger-full-access`）。

> Chrome 158 实测：`--load-extension` 命令行开关在本机被忽略。因此 `run.mjs` 使用 CDP 的
> `Extensions.loadUnpacked` 加载同一个 `dist/chrome` 解压扩展，效果等价。冒烟断言要求
> `/json/list` 里出现**本扩展自己的 id** 的 `chrome-extension://<id>/background.js`；
> Chrome 自带的 Hangouts / Gemini in Chrome / Google Network Speech 不算。

## 运行

```bash
# 全量（默认 --phase=all；会先跑 chrome / firefox 两个构建）
node tests/browser/run.mjs --extension dist/chrome

# 全量 + 静态 EasyList p2 block vs 动态 allow p2 连跑 5 次
node tests/browser/run.mjs --extension dist/chrome --repeat=5

# 只跑 S1–S6（安全策略 / 审计 / 信任边界）
node tests/browser/run.mjs --extension dist/chrome --phase=sec

# 只跑 2.8 隐私真机（7/7）
node tests/browser/run.mjs --extension dist/chrome --phase=privacy

# 只跑 2.8 Consent 真机（20/20）
node tests/browser/run.mjs --extension dist/chrome --phase=consent1

# 只跑 DNR 优先级实验 E1–E3，写 .dsh-dev/experiments/dnr-priority.md
node tests/browser/run.mjs --extension dist/chrome --phase=priority

# 只跑 F4 消息来源校验（调试用）
node tests/browser/run.mjs --extension dist/chrome --phase=f4
```

> 2.8 当前口径：`--repeat=1` 全量为 **58/58**；`--repeat=5` 为 62 条；`--phase=privacy` 7/7；`--phase=consent1` 20/20；`--phase=sec` 为 14 条（SMOKE + S1.table + 四档 S1 + S2–S5 + 四档 S6）。

退出码：全部 PASS 为 0，否则为 1。结果同时写入 `tests/browser/last-run.json` 并打印摘要。

## 装置结构

- `server.mjs`：单进程 HTTP 服务（默认 127.0.0.1:18080），按 `Host` 头区分
  `page.test` / `frame.test` / `cdn*.test`；提供测试页面、`.m3u8`、`.ts`、`.m4a`、`.mp4`、`a.js` 与 tone.wav。
- `run.mjs`：启动 Chrome、加载扩展、开 CDP page target 采集
  `Network.requestWillBeSent` / `Network.loadingFailed` / `Network.responseReceived` /
  `Network.loadingFinished`，并用扩展自己的 options 页读取 `getDynamicRules()`、
  `storage.local` / `storage.session` 与 `security-policy` / `media-grants-list`。
- `last-run.json`：最近一次运行的结构化结果（每条断言、详情、错误）。
- `.dsh-dev/qa/audit-report-2.8.html`：S4 生成的审计导出样例。
- `.dsh-dev/experiments/dnr-priority.md`：优先级实验的实测结论。

## A1–A9 覆盖

| 组 | 覆盖 |
|---|---|
| A1 | 拦截基线：`<script>` 触发 `net::ERR_BLOCKED_BY_CLIENT` |
| A2 | 首个 .m3u8 被拦  页面 500ms 重试成功；.ts 200 且 body>0；DNR allow 规则；mediaGrants；options 行文案 |
| A3 | 放行生效期间 `<script>` 仍拦；同 URL 的 `fetch`（xmlhttprequest）允许（有意放宽） |
| A4 | 关闭标签页 / ended / 跨标签页 holders / TTL sweep / 刷新页面五条回收路径；A4.6 用短 TTL 验证心跳续期 |
| A5 | 关闭流媒体总开关 2 秒内清场，刷新后媒体请求恢复被拦 |
| A6 | iframe 内播放器与 `<audio>`（.m4a）触发放行 |
| A7 | picker block priority 5000 仍生效；广告 block priority 101 仍生效；未出现清单的第三方 /x.ts 不放行 |
| F2-2 | 宽松档位 8 域名上限：前 8 个正常，第 9 个被拦并记录 `limit_reached` |
| F4.repeat | `--repeat=N` 连跑静态 EasyList p2 block vs 动态 allow p2 |
| A8 | 白名单、拾取隐藏、记录模式日志、自定义规则批量导入、Chrome/Firefox 构建与 Firefox content_scripts、popup 摘要 |
| A9.1–A9.3 | 合成 play 不建会话；只发 media-hints 不建会话；真实播放仍正常放行 |
| F4.1–F4.3 | 消息来源校验：未知 `type`、`cosmetic-get` 不采信 `hostname`、`picker-add` 无 `sender.tab` |

## S1–S6：2.8 安全策略 / 审计 / 信任边界

| 组 | 覆盖 |
|---|---|
| S1.table | `security-policy` 返回的四档策略表与设计定稿逐字段一致（上限 / TTL / resourceTypes / autoGrant） |
| S1.lenient / standard / strict | `hostlimitmedia`：用 `<video>` 直接请求媒体文件逐个 host 触发放行；active host 数 8/5/2；allow 规则 resourceTypes 与档位一致；grant TTL 与策略表一致；第 N+1 个 host 记 `limit_reached` |
| S1.closed | 所有 host 被拦、无 active 自动放行、`mediaOffers` 出现 `manual_required`；`manual-grant` 后出现 `kind='manual'`、TTL≈60 秒的 allow 规则 |
| S2 | `securityEnabled:false` 后 2 秒内清空；重载页面媒体仍被拦；无新自动放行 / 无 offer；审计出现 `security_config` |
| S3 | 严格档位播放中 `pause()`，10 秒内规则消失、审计 `media_revoke` reason=`pause` |
| S4 | 触发四类审计；设置页审计区和安全策略卡渲染；`__dfBuildAuditHtml()` 生成 >3000 字符、含策略表/事件表/四类标签、无 `<script>` 的单文件 HTML，并写盘；事件 JSON 不含 http(s) URL |
| S5 | 6 种非法消息返回 `bad_message` 且无副作用；注入 2 条孤儿 TRANSIENT 规则后 `reconcile-now` 清理并记账；坏 storage 经 `validate-storage` 修回安全形状 |
| S6.lenient / standard / strict / closed | `tiercheck`：清单 / 分片 / `<script>` / XHR / 直接媒体 / 关页收回；宽松/标准全放行，严格仅直接媒体，封闭全拦 |

## 判定口径

- 被拦：用 `Network.requestWillBeSent.requestId` 对齐 URL 后，
  `Network.loadingFailed.errorText === "net::ERR_BLOCKED_BY_CLIENT"`。
- 放行成功：HTTP 200 且页面 `arrayBuffer().byteLength > 0`；直接媒体（假 MP4 不一定能解码）
  以 CDP 看到 HTTP 200 响应为准。
- 规则消失：连续 3 次（间隔 2 秒）`getDynamicRules()` 都不含该 id（S3 用 10 秒内消失）。
- 触发：先有被拦事件，后有成功响应；测试页自己 `fetch` 失败后 500ms 重试一次。
- A4.6 心跳：`mediaGrantTtlMs` 设为 10 秒时 `media-observer` 按 TTL/2=5 秒发 heartbeat；
  持续播放 25 秒并中途 `sweep-now`，规则必须保持 active，5 个 `.ts` 首次都 200。
  （2.8 起该键只是 QA 覆盖，生产由档位策略表决定。）
- `--repeat=N` 控制 F4 场景的连跑次数（默认 1）。

## 2.8 调试提示

- `chrome.storage.local.auditEvents`：最近 500 条审计；S4 会导出样例到 `.dsh-dev/qa/`。
- 控制页发 `{type:'reconcile-now'}` 可手动对账；发 `{type:'validate-storage'}` 可手动修存储形状。
- 控制页发 `{type:'security-policy'}` 可看当前档位与四档策略表。
- 测试用的 `mediaGrantTtlMs` 覆盖仍然生效，但设置页不再暴露；迁移后的正常状态不应存在该键。
