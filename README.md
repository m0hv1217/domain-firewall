<img width="48" height="48" alt="icon48" src="https://github.com/user-attachments/assets/76f5e406-4cce-47ae-b2bd-0374c12ae73d" />
# Domain Firewall

> **以当前页面域名为基准的浏览器反向白名单防火墙。**
> 默认只允许网页与「它自己所属的站点」通信，其余第三方子资源一律阻断。

📖 [English](README-EN.md) | 简体中文

**版本：`2.8.7`（已发布到 GitHub Release）**；Chrome / Edge / Opera 包在 Release 附件，Firefox 通过 AMO 分发已签名版本

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-green.svg)](https://developer.chrome.com/docs/extensions/develop/migrate/what-is-mv3)
[![Browsers](https://img.shields.io/badge/Browsers-Chrome%20%7C%20Edge%20%7C%20Opera%20%7C%20Firefox-lightgrey.svg)](docs/使用与安装.md)

> **2.8.7 新增**：Firefox 162.0 真机能力矩阵扩到 7/7，新增元素拾取端到端（真实鼠标点击 -> 拾取浮层 -> `pickerRules` + DNR block -> 刷新后元素隐藏且同页对照元素不误伤）。本轮无产品代码改动，仅测试与文档；Chrome 全阶段与单元测试零回归。

---

## 文档（3 个）

| 文档 | 内容 |
|---|---|
| [使用与安装](docs/使用与安装.md) | 功能、安装、Firefox 三种安装路径与能力矩阵、下载校验、使用说明、已知限制、English quick start |
| [开发与维护](docs/开发与维护.md) | 架构、规则/预算、安全策略、威胁模型、Consent/Privacy、构建、红线、常见坑、测试入口 |
| [发布与验收](docs/发布与验收.md) | 版本状态、构建/发布流程、测试矩阵、真实 CMP、GVL、变更记录、发布检查清单 |

所有项目文档都在 [`docs/`](docs/) 下；根目录 README 只保留入口和项目概况。

---

## 这是什么

多数拦截工具是黑名单；Domain Firewall 是白名单：

> 一个网页，默认只被允许与**它自己的站点**（含子域名）以及**你显式加入白名单的域名**通信。其他第三方子资源全部阻断。

访问 `www.example.com` 时：

| 请求目标 | 结果 |
|---|---|
| `static.example.com/app.js` | 放行（同站子域名） |
| `cdn.other.com/lib.js` | 阻断（第三方） |
| `cdn.other.com/lib.js`，且白名单有 `other.com` | 放行 |
| 跳到 `other.com` 的顶层导航 | 放行（顶层导航永不拦） |

代价：依赖第三方 CDN/统计/字体的网站可能显示不全。用白名单加回你信任的域名。

---

## 快速开始

```bash
npm install
npm run dist:chrome
npm test
```

- 安装：从 GitHub Release 下载 2.8.7 整包或商店包；Firefox 直接从 AMO 安装（已签名）：https://addons.mozilla.org/zh-CN/firefox/addon/domain-firewall/
- 当前公开版本：[Releases - v2.8.7](https://github.com/m0hv1217/domain-firewall/releases/tag/v2.8.7)；Firefox 已上架 AMO
- Firefox 2.8.7：**已通过 AMO 审核并签名上架**（https://addons.mozilla.org/zh-CN/firefox/addon/domain-firewall/）；离线安装包见 Release 的 `domain-firewall-2.8.7-firefox-signed.xpi`（SHA256 `0af1c3c0ebac5a473f88645efee0e787568072c0d8fef35e292a071e12b9bd56`）

详细步骤见 [使用与安装](docs/使用与安装.md)。

---

## 当前限制

- CMP 兼容性有限（不公开具体对象与逐项结果）：部分跨域 iframe 不支持、部分合成点击不被接受、部分实现有间歇性。
- Consent 的 `confirmed` 只表示 CMP 横幅消失，不表示读取了 CMP 内部 consent state。
- Privacy Intelligence 的 GVL 厂商映射为空，结论只能是“疑似”。
- Firefox 2.8.7 未签名包只用于测试；正式分发必须等 AMO 签名。
- 弹窗「本页策略」只对 http(s) 页面生效（`chrome://`、扩展页会提示不支持且不写策略）；改完策略后已打开的页面需刷新才按新策略处理。
- 站点策略 JSON 导入上限 200 条（单次与合并后都是），超限整体拒绝，存储不会只写一半。
- 隔离拦当前标签页全部第三方请求，不豁免白名单/媒体；首次请求无法追回。
- 媒体临时放行按“发起站点 + 目标域名”生效，不按标签页隔离：放行期间同一站点的其他标签页也会被放行；到期由后台回收，最多比到期时间晚约 30 秒。
- 静音自动播放且用户还没操作过页面的媒体、尺寸很小或不可见的 `<video>` 不会触发媒体放行。标签页里别处的点击可兜底静音 `<video>`，但静音 `<audio>` 必须在音频所在 frame 自己发生真实点击或取消静音后才会放行。
- 启用广告规则集时，规则集中的例外规则（@@）优先级高于防火墙的拦截规则，可能让匹配的第三方请求绕过防火墙；自定义规则导入已拒绝例外规则。

完整限制见 [使用与安装](docs/使用与安装.md) 与 [发布与验收](docs/发布与验收.md)。

---

## 隐私 / Privacy

本扩展不收集、不上传、不出售或共享个人数据；没有遥测、分析、远程配置或远程代码。所有网页请求元数据、审计记录、隐私发现和同意策略只保存在本机浏览器存储中，用户可清空或导出。

记录模式会在本机保存请求的 URL（查询参数里 token、code、key 等敏感值已遮蔽）、方法、资源类型、状态码，以及请求/响应头（Cookie、Authorization 等敏感头的值已遮蔽）；请求体默认不保存。遮蔽按字段名匹配，属于尽力而为，不保证覆盖所有自定义字段。这些数据只用于本地展示和审计，不会上传，可随时清空或导出。`<all_urls>` 用于反向白名单判定，`webRequest` 只读观察，`tabs` 用于当前标签页，`storage`/`unlimitedStorage` 保存设置与日志，`alarms` 用于临时规则到期回收。Firefox 商店包不联网拉取规则或代码。

This extension does not collect, upload, sell, or share personal data. There is no telemetry, analytics, remote configuration, or remote code. Request metadata, audit records, privacy findings, and consent policies stay in local browser storage and can be cleared or exported by the user. Record mode keeps, on this device only, each request's URL (values of sensitive query parameters such as token, code and key are masked), method, resource type, status code, and request/response headers (values of Cookie, Authorization and similar headers are masked). Request bodies are not saved by default. Masking matches field names on a best-effort basis and may miss custom field names. The data is used only for local display and auditing, is never uploaded, and can be cleared or exported at any time.

---

## 作者

产品定位、需求定义、功能取舍：**m0hv1217**。架构、实现与维护：**m0hv1217** 与 **DeepSeek**、**Claude**、**ChatGPT**。

---

## English

Domain Firewall is a reverse-allowlist browser firewall: a page may talk only to its own site (including subdomains) plus domains you explicitly whitelist. It also provides read-only privacy auditing and a Consent Guard that auto-clicks Reject only for sites explicitly set to `observe` or `quarantine`.

See [Usage and installation](docs/使用与安装.md) for the English quick start; development and release details are in [Development](docs/开发与维护.md) and [Release & acceptance](docs/发布与验收.md).

---

## License

GPLv3. See [LICENSE](LICENSE).
