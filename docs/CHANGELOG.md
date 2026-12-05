# 变更记录

## 2.7

安全策略（总开关 + 四档严格度）、可导出审计报告、信任边界。

- **安全策略（A/B/C 中的 C）**：新增两个正交控件 `securityEnabled`（总开关）与 `securityLevel`（宽松/标准/严格/封闭）。放行的资源类型、每标签页域名上限、保留时长、暂停是否即收全部由 `SECURITY_POLICY_TABLE` 驱动，媒体放行引擎不再写死特例：
  - 宽松 8 域名 / 10 分钟 / media+xhr+other；
  - 标准（默认）5 / 5 分钟 / media+xhr（限媒体扩展名）；
  - 严格 2 / 2 分钟 / 仅 media，暂停即收回；
  - 封闭不自动放行，只保留弹窗里的“手动放行单域名 1 分钟单次”。
- **换档纪律**：更新内存策略 → 收回全部旧放行 → 写审计；收回失败时把设置回滚到上一档并记 `security_rollback`，不会出现“档位变了、规则还是旧的”。总开关关掉 2 秒内清空全部媒体 allow 规则，之后不再自动放行、也不提供手动入口。
- **直接媒体放行**：`<video>/<audio>` 自己发起的媒体文件请求（resourceType=media）现在也能作为放行理由（`direct_media`），因此严格档位仍能播放直接 `src` 的 mp4；HLS 需要 XHR，严格档位下按设计不可用。
- **手动放行**：封闭档位 / 达上限时，后台记录 `mediaOffers`（storage.session），popup 显示被拦域名并可“临时放行 1 分钟”；只允许后台真的记录过的 host，单次、单标签页、不续期、暂停/关页即收。
- **审计报告（A）**：`storage.local.auditEvents` 环形 500 条，四类事件 `policy / grant / boundary / maintenance`；设置页审计区可筛选，可导出自带样式的单文件 HTML（策略表、类别统计、事件表、数据摘要；无外链、无新增权限、不落完整 URL）。
- **信任边界（B）**：
  - 所有 `runtime.onMessage` / `batch` 端口消息先过形状白名单；已知 type 字段不合法返回 `bad_message`，未知 type 仍返回 `unknown_type`，均无副作用并记 boundary 审计；
  - 启动与按需 `validate-storage` 校验 `mode / whitelist / pickerRules / customRules / customBatches / mediaGrants / logs / security` 等形状，修回安全值并记 `storage_repaired`；
  - 启动与按需 `reconcile-now` 对账动态规则与 storage：删除无归属的 CUSTOM / TRANSIENT 孤儿规则，把“记录有、规则没了”的拾取/自定义条目修正或标 stale，成功与数量写 `reconcile` 审计。
- **迁移**：首次 2.7 启动写入 `dfSchemaVersion=2.7`，删除旧的自定义 `mediaGrantTtlMs`（改由策略表），并收回 2.6 遗留的媒体规则（类型/时长与新档位不一致）；该键仅保留为 QA/调试覆盖，设置页不再暴露。
- **UI**：options 新增安全策略卡（总开关 + 四档卡片）与审计报告卡；流媒体卡改为显示当前档位策略，不再可编辑 TTL；popup 新增策略摘要、被拦域名的手动放行入口。
- **测试**：`tests/browser` 新增 S1.table / S1.lenient / S1.standard / S1.strict / S1.closed / S2 / S3 / S4 / S5 / S6.lenient / S6.standard / S6.strict / S6.closed 共 13 条；Chrome 158 下全量 `--repeat=5` **62/62**（现有 49 条回归 + 新增 13 条），退出码 0。审计导出实测写入 `.dsh-dev/qa/audit-report-2.7.html`。
- **2.7 版本声明**：实现与发布维护 **DeepSeek（DSH Agent）**；开发参与 **m0hv1217、DeepSeek、Claude、ChatGPT**。架构升级建议书由 **ChatGPT（GPT-6）** 撰写，2.7 的审计 / 信任边界 / 四档严格度由 DeepSeek 落地。
- **本次发布仍不提供 Firefox 版本**：Firefox 正式版只安装 Mozilla 签名的 `.xpi`（需开发者证书），未签名包无法安装；源码与 `--target firefox` / `--release --with-firefox` 入口保留。

## 2.6

流媒体临时放行（Streaming Gate MVP）。

- **临时放行**：页面真的在播放时，才允许这一页、这次播放用到的媒体域名；清单类（.m3u8 / .mpd）先放行，分片（.ts / .m4s / .mp4 / .m4a / .aac）必须命中同 host 已放行的清单。
- **回收路径**：播放 ended、关闭标签页、刷新页面（pagehide 转 unload）、空闲 TTL 到期（最多滞后 5 分钟）、设置页 / popup 手动撤销、关闭总开关立即清场。
- **优先级纪律**：媒体 allow 用 priority 2（> CORE 1、< 101）；元素拾取 priority 5000 与广告规则集的高优先级 block 仍压得住；未出现清单的第三方域 /x.ts 不会被放行。
- **类型限定**：放行只含 media / xmlhttprequest / other；<script> 仍被拦。xmlhttprequest 是有意放宽（.m3u8 只能通过 XHR 取），已写入已知限制。
- **审计与界面**：storage.local.mediaGrants 记录域名 / 到期 / 原因（不落完整 URL）；popup 显示本页放行数量并可立即撤销；options 显示最近 50 条明细与开关 / 有效期。
- **测试**：新增 tests/browser/ 真机验收装置；Chrome 158 下 A1A8 + 静态 EasyList p2 block vs 动态 allow p2 连跑 5 次全过（断言条数随后续几轮增加到 49，见下）；DNR 优先级实验记录在 .dsh-dev/experiments/dnr-priority.md。
- **已知限制**：SW 唤醒代价、5 分钟回收滞后、XHR 有意放宽、priority 2 仍可能被 [3,100] 的广告规则压住、MSE blob 看不到真实 CDN、原生 <video src> 被拦后不重试、Firefox 未实机测试。
- **QA 修复（第 2 轮）**：长视频/直播播放中每 60 秒 heartbeat 续期（TTL 更短时按 TTL/2 缩短），`mediaGrantTtlMs` 语义改为「停播后保留时长」；新增 `limit_reached` 原因码与「每标签页 8 个域名上限」文案/文档；清理 `dist/` 下 2.5 旧商店包。Chrome 158 验收 A1A8 + A4.6 + F2-2 + F4 连跑5次 共 45/45。
- **本次发布不提供 Firefox 版本**：Firefox 正式版只安装 Mozilla 签名的 `.xpi`（需要开发者证书），未签名包无法正常安装。源码与 `--target firefox` 单构建入口保留；办证后执行 `node scripts/build-dist.mjs --release --with-firefox` 即可产出。`npm run release` 默认只出 Chrome / Edge / Opera；`dist/` 里上一轮的 Firefox 残留不作为本次发布物。
- **消息来源校验（2.6 安全基础）**：`onMessage` / `onConnect` 先同步校验 `sender.id`；`cosmetic-get` 与 `picker-add` 只按 sender 的源判断站点（顺序 `sender.origin → sender.url → sender.tab.url`），不再采信 `msg.hostname`；需要标签页的 `media-session` / `media-hints` / `picker-add` 缺 `sender.tab` 返回 `no_tab`；未知 `type` 返回 `unknown_type`。新增 F4.1 / F4.2 / F4.3 真机断言（Chrome 158 最终验收：`--repeat=5` 49/49、`--repeat=3` 47/47，退出码 0）。
- **QA 修复（第 1 轮）**：文档纠正 `--load-extension` 不生效；移除 `segment_blocked` 死档；`pagehide` 改为 `unload` 立即收回；会话首写立即落盘 + init 并集合并；新增 `--repeat=N` 连跑；清理 `dist/chromium` 旧残留。
- **安全收紧（第 3 轮 QA 后）**：`media-observer.js` 只接受浏览器真实发起的播放事件（`isTrusted === true` + 真实播放状态），页面合成 `dispatchEvent(new Event('play'))` 不再能开会话；心跳加播放进度校验（`currentTime` 不前进就不续期）；`media-hints` **不再兜底建立会话**（无会话时 `ignored`）；终态记录写 `endedAt`，设置页显示「已结束 + 实际结束时间」。新增验收 A9.1 / A9.2 / A9.3。

## 2.5

跨浏览器、规则模型重构、隐私与可靠性。

- **拦截规则**：CORE 改用 `domainType: 'thirdParty'`，按发起页判断同站，不再依赖当前标签页；白名单按输入粒度生效；规则未变时跳过写入。
- **公共后缀**：`psl.js` 换成官方 PSL 数据 + 规范算法；新增 `scripts/build-psl.mjs`。
- **记录模式**：唤醒源 `main_frame` 监听器；请求体 / 头 / URL 查询参数自动脱敏；新增 `recordRequestBody`、`redactUrl` 开关。
- **可靠性**：`releaseIdsFromPool` 失败关闭；批次恢复边界校验；CUSTOM 规则保留转换器优先级；拾取 urlFilter 加锚点。
- **界面**：元素拾取支持匹配数量警告与二次确认；popup 全部改用页内提示；跨浏览器样式补齐。
- **构建**：新增 `manifest.firefox.json` 与 `scripts/build-dist.mjs`；`npm run release` 生成四浏览器整包。
- **文档**：`docs/LLM-HANDOFF.txt` 重写，加入使用、构建、交接三部分；详细文档移入 `docs/`。

## 2.4

基线版本。

---

完整说明见 [LLM-HANDOFF.txt 第 32 节](LLM-HANDOFF.txt#32-变更记录)。