<img width="48" height="48" alt="icon48" src="https://github.com/user-attachments/assets/76f5e406-4cce-47ae-b2bd-0374c12ae73d" />
# Domain Firewall

> **以当前页面域名为基准的浏览器反向白名单防火墙。**  
> 默认只允许网页与「它自己所属的站点」通信，其余第三方子资源一律阻断。

📖 [English](README-EN.md) | 简体中文 · [完整文档](docs/index.md) · [变更记录](docs/CHANGELOG.md)

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-green.svg)](https://developer.chrome.com/docs/extensions/develop/migrate/what-is-mv3)
[![Browsers](https://img.shields.io/badge/Browsers-Chrome%20%7C%20Edge%20%7C%20Opera-lightgrey.svg)](#-支持的浏览器)

---

## 👥 作者

本项目由 **m0hv1217** 与 **DeepSeek**、**Claude**、**ChatGPT** 联合完成：

| 角色 | 参与方 |
|---|---|
| 产品定位、需求定义、功能取舍 | m0hv1217 |
| 2.7 安全策略 / 审计报告 / 信任边界实现与发布维护 | DeepSeek（DSH Agent） |
| 架构设计、代码实现、问题排查 | m0hv1217 × DeepSeek × Claude × ChatGPT |
| 文档撰写、测试方案、跨浏览器适配 | m0hv1217 × DeepSeek × Claude × ChatGPT |
| 2.7 架构升级建议与安全评审 | ChatGPT（GPT-6） |
| 方案评审、边界情况讨论、已知坑梳理 | m0hv1217 × DeepSeek × Claude × ChatGPT |

> **2.7 版本声明**：2.7 版本由 **DeepSeek（DSH Agent）** 实现并维护；开发参与方为 **m0hv1217、DeepSeek、Claude、ChatGPT**。架构升级建议书由 ChatGPT 撰写，2.7 的 A（审计）/ B（信任边界）/ C（四档严格度）由 DeepSeek 落地并通过 62/62 真机验收。

整个项目是在多轮对话中逐步成型的：从最初的「反向白名单」设想，到预算管理、元素拾取、批量导入、跨浏览器打包，每一步都由 m0hv1217 提出方向、多个模型给出实现方案并相互审阅。LLM-HANDOFF.txt 第 27 节里那 30 多条「已知坑」，基本都来自这个协作过程里踩过的真实问题。

---

## 这是什么

多数拦截工具是**黑名单**：先放行一切，再按规则阻断已知的广告/跟踪器。

Domain Firewall 反过来——它是**白名单**：

> 一个网页，默认只被允许与**它自己的站点**（含所有子域名）以及**你显式加入白名单的域名**通信。其他第三方的脚本、图片、样式、字体、XHR、WebSocket、iframe……全部阻断。

举例：你在访问 `www.example.com`

| 请求目标 | 结果 |
|---|---|
| `static.example.com/app.js` | ✅ 放行（同站子域名） |
| `cdn.other.com/lib.js` | 🚫 阻断（第三方） |
| `cdn.other.com/lib.js`，且你把 `other.com` 加入白名单 | ✅ 放行 |
| 点击链接跳到 `other.com`（顶层导航） | ✅ 放行（顶层导航永不拦） |

代价也很直接：依赖第三方 CDN / 统计脚本 / 字体的网站可能显示不全。**这是设计如此**——用白名单加回你信任的域名即可。

---

## ✨ 主要特性

### 🛡️ 基于 PSL 的精确根域判断
用浏览器内核的 `domainType: 'thirdParty'` 判定，按**发起请求的页面**的可注册域名（eTLD+1）判断同站，不再受「当前标签页」影响——多标签页、跨域跳转、后台标签页都不会误判。

### 🎯 元素拾取 + 网络拦截联动
像开发者工具那样点选页面元素并隐藏。高级模式下，可以**同时**为它的 URL 生成一条带有效期的网络拦截规则。拾取面板显示选择器匹配数量，匹配多个时会给出警告。

### 📊 规则预算管理
浏览器的动态 DNR 规则有 30,000 条上限。插件把它分成四个池管理：

| 池 | 用途 | 默认份额 |
|---|---|---|
| `CORE` | 域名防火墙 | 15% |
| `CUSTOM` | 用户导入的 EasyList 规则 | 15% |
| `TRANSIENT` | 拾取产生的临时规则（带 TTL） | 30% |
| `RESERVE` | 硬预留，绝不分配 | 40% |

份额可在设置页调整，避免某一类规则把额度占光。

### 📝 记录模式 + 隐私脱敏
不拦截、只观察。所有落盘数据在写入前自动脱敏：
- URL 查询参数里的 `token` / `code` / `key` / `sig` 等敏感值；
- `Authorization` / `Cookie` / `Set-Cookie` 等敏感请求头；
- 请求体里的密码、会话、JWT 等字段（JSON / 表单 / 兜底正则三层）。

### 🧩 静态广告规则集 + 自定义规则导入
内置 EasyList / AdGuard Base 两个静态规则集。设置页支持**批量导入 EasyList 语法规则**，逐行转换、跨批次去重、预算准入、可中断、可恢复。

### 🧭 安全策略：总开关 + 四档严格度（2.7）

两个正交控件，不互相捆绑：

- **总开关** `安全策略`：关掉 = 回到“只认白名单”，不自动放行、也不提供手动放行。
- **严格度**四档，放行的资源类型 / 每标签页域名上限 / 保留时长 / 暂停是否即收全部由同一张策略表驱动：

| 档位 | 自动放行 | 每页域名上限 | 保留时长 | 放行类型 | 暂停即收 |
|---|---|---|---|---|---|
| 宽松 | 是 | 8 | 10 分钟 | media + XHR + other | 否 |
| 标准（默认） | 是 | 5 | 5 分钟 | media + XHR（限媒体扩展名） | 否 |
| 严格 | 是 | 2 | 2 分钟 | 仅 media（直接播放的媒体文件） | 是 |
| 封闭 | 否 | 仅手动 | 手动单次 1 分钟 | 仅 media | 是 |

- 换档走同一条通道：更新策略 → 收回旧放行 → 记审计；收回失败会把设置回滚到上一档，不会留下“档位变了但规则还是旧的”。
- 严格档位不自动放行 XHR，所以 HLS（`.m3u8` 通过 XHR 取）在严格档位下不可用；直接 `<video src="*.mp4">` 仍可放行。需要看 HLS 请用标准/宽松档位。
- 封闭档位只提供手动入口：弹窗会列出“本页被拦的媒体域名”，点一次放行 1 分钟，只对这一个域名、单次生效。

### 🧾 可导出的审计报告（2.7）

所有关键决策都落本地审计（最多 500 条，环形）：

- **策略变更**：模式、白名单、安全档位/总开关、流媒体开关、TTL、规则集、预算、隐私开关；
- **放行与收回**：媒体放行、手动放行、撤销、到期、失败/达上限；
- **信任边界**：非法消息、端口消息、存储形状修复；
- **自动对账**：启动/按需规则对账、孤儿清理、导入失败等。

设置页的审计区可按类别筛选，并**导出一个自带样式的单文件 HTML**（无外链、无需新增权限）。报告包含四档策略表、按类别统计、事件表和数据摘要，不落完整 URL / 请求头 / 请求体。

### 🛡️ 信任边界（2.7）

- 消息先过**形状白名单**：已知 `type` 但字段形状不对 → `bad_message`，未知 `type` → `unknown_type`，都不产生存储/规则副作用，并记审计；
- 启动与按需**校验存储形状**：白名单、拾取记录、自定义规则、媒体放行、预算、安全设置被写坏时自动修回安全形状；
- 启动与按需**对账动态规则**：清掉没有 storage 归属的 CUSTOM / TRANSIENT 孤儿规则，并把“记录有、规则没了”的条目修正/标记，全部记入维护审计。

### 🎬 流媒体临时放行（2.6，2.7 起由策略表驱动）

看视频 / 听歌时，播放器要的播放清单（`.m3u8` / `.mpd`）与分片（`.ts` / `.m4s` / `.mp4` / `.m4a` / `.aac`）可以在**这一页、这次播放**内临时放行，不用把整个 CDN 加进白名单。

- 只有页面真的播放（`play` / `playing`）后才建立会话；iframe 内的播放器也支持。
- 清单 / 直接媒体先放行；分片必须命中**同一个 host 已放行的清单**，防止「放个静音音频骗整域放行」。
- 放行的资源类型、每页域名上限、保留时长都由上方安全策略表决定；脚本、样式始终按原规则拦截。
- 播放中每 60 秒心跳续期（保留时长更短时按 TTL/2 缩短），所以长视频/直播不会被误判为空闲。
- 播放到末尾、关闭标签页、刷新页面、播完超过保留时长、手动撤销、关闭总开关，都会收回放行；严格/封闭档位暂停即收回。
- popup 能看到「本页播放中：临时放行 N 个域名」；设置页能看到每条记录的域名 / 到期时间 / 原因（含手动放行）。

###  跨浏览器
Chrome / Edge / Opera 使用 service worker，Firefox 使用事件页。同一套源码，按浏览器分别打包：Chrome / Edge / Opera 三个包内容相同，Firefox 使用独立的 manifest；**本次发布只提供 Chrome / Edge / Opera 三个包**（Firefox 需要 Mozilla 签名，见下）。

---

## 📦 支持的浏览器

| 浏览器 | 最低版本 | 说明 |
|---|---|---|
| Chrome | 121+ | 主开发目标，端到端测试过 |
| Edge | 121+ | 包内容与 Chrome 相同，未实机测试 |
| Opera | 100+ | 包内容与 Chrome 相同，未实机测试 |
| Firefox | 140+ | 使用事件页 + 独立 manifest，未实机测试；**本次发布不提供** |

> **本次发布不包含 Firefox 版本**：Firefox 正式版只安装 Mozilla 签名的 `.xpi`（需要开发者证书），未签名包无法正常安装。Firefox 的源码与构建入口保留，办证后执行 `node scripts/build-dist.mjs --release --with-firefox` 即可产出。

为什么 Chrome 要 121+：动态规则上限从 120 的 5,000 提升到 121 的 30,000，预算管理按 30k 计算。

---

## ⬇️ 下载与校验（GitHub Release）

本版本（2.7）的安装包、商店上传包、源码包与 SHA-256 清单都在
[Releases · v2.7](https://github.com/m0hv1217/domain-firewall/releases/tag/v2.7)：

| 文件 | 用途 |
|---|---|
| `domain-firewall-2.7-chrome-package.zip` | Chrome 整包：解压后按 `INSTALL.txt` 加载 |
| `domain-firewall-2.7-edge-package.zip` | Edge 整包 |
| `domain-firewall-2.7-opera-package.zip` | Opera 整包 |
| `domain-firewall-2.7-chrome.zip` / `-edge.zip` / `-opera.zip` | 商店上传用的纯扩展包（manifest 在 zip 根目录） |
| `domain-firewall-2.7-source.zip` | 源码包（不含 `node_modules/`、过滤列表、构建产物） |
| `SHA256SUMS-v2.7.txt` | 以上文件的 SHA-256 清单 |
| `RELEASE.txt` | 本次构建摘要（含 Firefox 不发布说明） |

校验方法（任选其一）：

```bash
# Windows（cmd / PowerShell）
certutil -hashfile domain-firewall-2.7-chrome-package.zip SHA256

# macOS / Linux
shasum -a 256 domain-firewall-2.7-chrome-package.zip

# 下载 SHA256SUMS-v2.7.txt 后批量校验
sha256sum -c SHA256SUMS-v2.7.txt        # macOS: shasum -a 256 -c SHA256SUMS-v2.7.txt
```

**校验值不一致的文件不要安装。** 发布页上的清单与 `SHA256SUMS-v2.7.txt` 来自同一份构建产物。

> **本次发布不包含 Firefox 版本**：Firefox 正式版只安装 Mozilla 签名的 `.xpi`（需要开发者证书），未签名包无法正常安装。源码与 `--with-firefox` 构建入口保留。

---

## 🚀 安装

### 方式一：加载已构建的包（推荐新手）

1. 从 [Releases](../../releases) 下载对应浏览器的整包 `domain-firewall-<版本>-<浏览器>-package.zip`；
2. 解压到固定位置（**不要移动**，浏览器会一直从这里读）；
3. Chrome：地址栏输入 `chrome://extensions` → 开启「开发者模式」→「加载已解压的扩展程序」→ 选 `extension/` 文件夹；
4. Edge / Opera 类似：`edge://extensions` / `opera://extensions`；
5. Firefox：**本次发布不包含 Firefox 版本**（正式版只安装 Mozilla 签名的 `.xpi`）；如需自行构建，见 `docs/LLM-HANDOFF.txt` 第 12.7 节。临时试用可在 `about:debugging` →「此 Firefox」→「临时载入附加组件」中选择 `manifest.json`，重启浏览器后失效。

### 方式二：从源码构建

```bash
# 1. 安装依赖
npm install

# 2. 下载过滤列表（构建静态规则集的原料，只需一次）
mkdir filters
curl -L -o filters/easylist.txt      https://easylist.to/easylist/easylist.txt
curl -L -o filters/adguard-base.txt  https://filters.adtidy.org/extension/chromium/filters/2.txt

# 3. 构建 + 分包（默认三浏览器；Firefox 需加 --with-firefox）
npm run release
```

> `--target chromium` 只是 `chrome,edge,opera` 的别名，不会生成 `dist/chromium/`；实际构建目录只有
> `dist/chrome|edge|opera|firefox` 四个。`npm run release` 默认只产出 Chrome / Edge / Opera 三个发布包；
> 需要 Firefox 时执行 `node scripts/build-dist.mjs --release --with-firefox`。自动化验收用
> `node tests/browser/run.mjs --extension dist/chrome --repeat=5`（2.7 起为 62 条：现有 49 条回归
> + S1–S6 安全策略/审计/信任边界 13 条）。
>
> 本机 Chrome 158 的 `--load-extension` 命令行开关不生效；验收装置使用 CDP
> `Extensions.loadUnpacked` 加载 `dist/chrome`，并以 `/json/list` 里出现**本扩展自己的 id**
> 作为冒烟断言（Chrome 自带的 Hangouts / Gemini in Chrome / Google Network Speech 不算）。

详细的构建流程、过滤列表来源、Firefox 签名步骤见 [docs/LLM-HANDOFF.txt](docs/LLM-HANDOFF.txt) 第二部分。

---

## 🏗️ 技术架构

```
domain-firewall/
├── manifest.json          Chromium 版配置
├── manifest.firefox.json  Firefox 版补丁（事件页 + gecko 设置）
├── background.js          核心逻辑：规则生成、监听器、预算、CUSTOM、批次
├── budget-manager.js      规则预算账本
├── psl.js                 Public Suffix List（只给 popup 用）
├── content.js             元素拾取 + cosmetic 注入
├── media-observer.js      流媒体播放观察（all_frames）
├── popup.* / options.*    UI
├── scripts/               构建脚本
├── filters/               原始过滤列表（不提交）
└── rules/                 静态规则集（构建产物）
```


**核心设计：**

- **反向白名单**：`excludedRequestDomains` = 白名单，`action: block` + `domainType: 'thirdParty'`；
- **不拦截 `main_frame`**：顶层导航放行，只拦子资源；
- **所有 DNR 写操作串行化**：`dnrQueue` + 合并，避免规则重建竞态；
- **账本从 DNR 对账重建**：SW 休眠不丢状态，唤醒时 `getDynamicRules()` 重建。

---

## ⚠️ 已知限制

1. **PSL 是精选列表**：`psl.js` 覆盖常见多级后缀，非常见后缀回退为 `slice(-2)`。真正判断同站的是浏览器内核。
2. **日志有丢失窗口**：批量写入（100 ms debounce），SW 休眠时未 flush 的缓冲最多丢 ~50 条。
3. **顶层导航永不拦截**：设计如此，防跳转广告不在范围内。
4. **两个静态规则集不能同时启用**：合计超 30,000，浏览器会拒绝。
5. **Firefox 未实机测试，且本次发布不提供 Firefox 版本**：未签名的 `.xpi` 无法在正式版安装；事件页 + WASM 转换器只在模拟环境验证过。
6. **被 DNR 拦截的 `<img>` 会被浏览器折叠**：之后选不中，想拾取需先加白名单。
7. **流媒体放行有意放宽 `xmlhttprequest`**：`.m3u8` 只能通过 XHR 取，否则播放不了；`<script>` / `<stylesheet>` 仍然被拦。严格档位的类型集合只有 `media`，因此 HLS 在严格档位不可用（设计如此，需要 HLS 请用标准/宽松）。
8. **原生 `<video src="*.mp4">` 被首次拦掉后不会自己重试**：这类页面需要刷新一次；停播后保留时长到期回收最多滞后 5 分钟（后台 alarm 周期）。
9. **暂停是否撤销取决于档位**：宽松/标准只续期不撤销；严格/封闭暂停即收回。刷新页面始终按页面卸载处理，立即撤销该标签页的临时放行（其它标签页仍持有则保留规则）。
10. **放行有效期的语义是「停播后保留时长」**：播放中心跳续期，停播后才开始计时；到期 sweep 最多滞后 5 分钟。**播放中会持续续期、不设总时长上限**（长视频/长音频不会中途断流）；只有停播、播放到末尾、刷新页面或关闭标签页才开始计时回收。
11. **每标签页域名上限随档位变化**：宽松 8 / 标准 5 / 严格 2；超出的媒体域名保持被拦、记录显示「达上限」，需要用户手动加入白名单。封闭档位不自动放行，只能手动放行 1 分钟。

完整清单见 [docs/LLM-HANDOFF.txt 第 27 节](docs/LLM-HANDOFF.txt)。

---

## 🤝 贡献

欢迎 issue / PR。提交前请：

1. 阅读 [docs/LLM-HANDOFF.txt 第 20 节（跨浏览器兼容设计）](docs/LLM-HANDOFF.txt)；
2. 遵守 20.4 的七条规则（只用 `chrome.*` Promise 形式、`importScripts` 必须 `CAN_IMPORT_SCRIPTS` 保护、需要唤醒 SW 的监听器顶层同步注册……）；
3. 改动后跑一遍 [docs/LLM-HANDOFF.txt 第 29 节验证清单](docs/LLM-HANDOFF.txt)。

---

## 📄 许可证

本项目采用 **GNU General Public License v3.0** 授权。

之所以选 GPLv3，是因为本项目依赖 `@adguard/dnr-converter`（GPLv3），按 GPLv3 的传染条款，整体分发必须采用兼容许可证。分发本项目（含修改版）时，需同样以 GPLv3 提供对应源码。

- 完整许可证文本见 [LICENSE](LICENSE)；
- 上游版权声明请参见 `node_modules/@adguard/dnr-converter/LICENSE`。

---

## 🙏 致谢

- [`@adguard/dnr-converter`](https://github.com/AdguardTeam/dnr-converter)：EasyList → DNR 规则转换；
- [`@adguard/re2-wasm`](https://github.com/AdguardTeam/re2-wasm)：正则验证；
- [EasyList](https://easylist.to/) / [AdGuard](https://adguard.com/)：过滤列表；
- [Public Suffix List](https://publicsuffix.org/)：公共后缀数据。

---

<p align="center">
  <sub>Built with ☕ and a healthy distrust of third-party scripts.</sub>
</p>
