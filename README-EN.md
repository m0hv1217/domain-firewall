<img width="48" height="48" alt="icon48" src="https://github.com/user-attachments/assets/76f5e406-4cce-47ae-b2bd-0374c12ae73d" />
# Domain Firewall

> **A reverse-allowlist browser firewall keyed to the current page origin.**
> By default, a page may talk only to its own site; all other third-party subresources are blocked.

📖 English | [简体中文](README.md)

**Version: `2.8` (reorganized release)** · Firefox package awaits AMO review

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-green.svg)](https://developer.chrome.com/docs/extensions/develop/migrate/what-is-mv3)
[![Browsers](https://img.shields.io/badge/Browsers-Chrome%20%7C%20Edge%20%7C%20Opera%20%7C%20Firefox-lightgrey.svg)](docs/使用与安装.md)

---

## Documentation (3 guides)

| Guide | Contents |
|---|---|
| [Usage & installation](docs/使用与安装.md) | Features, install, Firefox AMO, checksums, usage, limitations, English quick start |
| [Development & maintenance](docs/开发与维护.md) | Architecture, rules/budget, security tiers, Consent/Privacy, build, red lines, pitfalls |
| [Release & acceptance](docs/发布与验收.md) | Version status, build/release, tests, compatibility policy, GVL, changelog |

All project documentation lives under [`docs/`](docs/); the root README is the repository entry point.

---

## What it is

Most blockers are blacklists. Domain Firewall is a whitelist:

> A page may talk only to **its own site** (including subdomains) plus domains you explicitly whitelist. Other third-party subresources are blocked.

| Request | Result |
|---|---|
| `static.example.com/app.js` | Allowed (same-site subdomain) |
| `cdn.other.com/lib.js` | Blocked (third party) |
| `cdn.other.com/lib.js` with `other.com` whitelisted | Allowed |
| Top-level navigation to `other.com` | Allowed (navigation is never blocked) |

Sites that depend on third-party CDNs, analytics, or fonts may render incompletely. Add trusted domains to the whitelist.

---

## Quick start

```bash
npm install
npm run dist:chrome
npm test
```

- Install: download the browser package, extract it, and load the `extension/` folder from the extension manager; Firefox 2.8 needs AMO signing.
- Current release: [Releases · v2.8](https://github.com/m0hv1217/domain-firewall/releases/tag/v2.8)
- Firefox 2.8 upload package: `release/store/domain-firewall-2.8-firefox.zip` (pending AMO)

See [Usage & installation](docs/使用与安装.md) for full steps.

---

## Current limitations

- CMP compatibility is limited; specific test targets and per-site results are not published. Some cross-origin iframes are unsupported, some synthetic clicks are not accepted, and some implementations are intermittent.
- Consent `confirmed` only means the CMP banner disappeared; it is not the CMP's internal consent state.
- Privacy Intelligence's GVL vendor map is empty, so findings are only “suspected”.
- Firefox 2.8 awaits AMO review; unsigned `.xpi` is not distributed.
- Quarantine blocks all third-party requests in the tab, without whitelist/media exemptions; earlier requests cannot be recalled.

Full limitations: [Usage & installation](docs/使用与安装.md) and [Release & acceptance](docs/发布与验收.md).

---

## Privacy

This extension does not collect, upload, sell, or share personal data. There is no telemetry, analytics, remote configuration, or remote code. Request metadata, audit records, privacy findings, and consent policies stay in local browser storage and can be cleared or exported by the user.

Record mode reads host names, resource types, and whether Cookie/Authorization headers are present for local display only; it does not upload data and does not store full URLs, request bodies, or credentials. `<all_urls>` is used for reverse-allowlist decisions, `webRequest` for read-only observation, `tabs` for the current tab, `storage`/`unlimitedStorage` for settings and logs, and `alarms` for temporary-rule expiry. The Firefox package does not fetch rules or code from the network.

---

## Authors

Product direction, requirements, and feature trade-offs: **m0hv1217**. Implementation and maintenance: **m0hv1217** with **DeepSeek**, **Claude**, and **ChatGPT**.

---

## License

GPLv3. See [LICENSE](LICENSE).
