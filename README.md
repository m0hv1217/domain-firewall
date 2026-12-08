<img width="48" height="48" alt="icon48" src="https://github.com/user-attachments/assets/76f5e406-4cce-47ae-b2bd-0374c12ae73d" />
# Domain Firewall

> **以当前页面域名为基准的浏览器反向白名单防火墙。**
> 默认只允许网页与「它自己所属的站点」通信，其余第三方子资源一律阻断。

📖 English | 简体中文

**版本：`2.8`（重新整理发布）** · Firefox 包待 AMO 审核

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-green.svg)](https://developer.chrome.com/docs/extensions/develop/migrate/what-is-mv3)
[![Browsers](https://img.shields.io/badge/Browsers-Chrome%20%7C%20Edge%20%7C%20Opera%20%7C%20Firefox-lightgrey.svg)](docs/使用与安装.md)

---

## 文档（3 个）

| 文档 | 内容 |
|---|---|
| [使用与安装](docs/使用与安装.md) | 功能、安装、Firefox AMO、下载校验、使用说明、已知限制、English quick start |
| [开发与维护](docs/开发与维护.md) | 架构、规则/预算、安全策略、Consent/Privacy、构建、红线、常见坑、测试入口 |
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

- 安装：下载对应浏览器整包，解压后在扩展管理页加载 `extension/`；Firefox 2.8 需等 AMO 签名。
- 当前公开版本：[Releases · v2.8](https://github.com/m0hv1217/domain-firewall/releases/tag/v2.8)
- Firefox 2.8 上传包：`release/store/domain-firewall-2.8-firefox.zip`（待 AMO）

详细步骤见 [使用与安装](docs/使用与安装.md)。

---

## 当前限制

- CMP 兼容性有限（不公开具体对象与逐项结果）：部分跨域 iframe 不支持、部分合成点击不被接受、部分实现有间歇性。
- Consent 的 `confirmed` 只表示 CMP 横幅消失，不表示读取了 CMP 内部 consent state。
- Privacy Intelligence 的 GVL 厂商映射为空，结论只能是“疑似”。
- Firefox 2.8 待 AMO 审核；未签名 `.xpi` 不分发。
- 隔离拦当前标签页全部第三方请求，不豁免白名单/媒体；首次请求无法追回。

完整限制见 [使用与安装](docs/使用与安装.md) 与 [发布与验收](docs/发布与验收.md)。

---

## 隐私 / Privacy

本扩展不收集、不上传、不出售或共享个人数据；没有遥测、分析、远程配置或远程代码。所有网页请求元数据、审计记录、隐私发现和同意策略只保存在本机浏览器存储中，用户可清空或导出。

记录模式读取请求主机名、资源类型、是否带 Cookie/Authorization 等元数据，仅用于本地展示和审计；不会上传，不保存完整 URL、请求体或凭据。`<all_urls>` 用于反向白名单判定，`webRequest` 只读观察，`tabs` 用于当前标签页，`storage`/`unlimitedStorage` 保存设置与日志，`alarms` 用于临时规则到期回收。Firefox 商店包不联网拉取规则或代码。

This extension does not collect, upload, sell, or share personal data. There is no telemetry, analytics, remote configuration, or remote code. Request metadata, audit records, privacy findings, and consent policies stay in local browser storage and can be cleared or exported by the user. Record mode reads host names, resource types, and whether Cookie/Authorization headers are present for local display only; it does not upload data and does not store full URLs, request bodies, or credentials.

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
