<img width="48" height="48" alt="icon48" src="https://github.com/user-attachments/assets/76f5e406-4cce-47ae-b2bd-0374c12ae73d" />
# Domain Firewall

> **A reverse-allowlist browser firewall keyed to the current page origin.**
> By default, a page may talk only to its own site; all other third-party subresources are blocked.

📖 English | [简体中文](README.md)

**Version: `2.8.7` (released on GitHub; Firefox published on AMO with Mozilla signature)**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-green.svg)](https://developer.chrome.com/docs/extensions/develop/migrate/what-is-mv3)
[![Browsers](https://img.shields.io/badge/Browsers-Chrome%20%7C%20Edge%20%7C%20Opera%20%7C%20Firefox-lightgrey.svg)](docs/使用与安装.md)

> **New in 2.8.7**: the real Firefox 162.0 capability matrix now passes 7/7 checks, adding element-picker end-to-end coverage (real mouse click -> picker overlay -> `pickerRules` + DNR block -> hidden after reload without hiding a same-type control). This round changes tests and docs only; Chrome's full test phases and unit tests remain green.

---

## Documentation (3 guides)

| Guide | Contents |
|---|---|
| [Usage & installation](docs/使用与安装.md) | Features, install, three Firefox paths and capability matrix, checksums, usage, limitations, English quick start |
| [Development & maintenance](docs/开发与维护.md) | Architecture, rules/budget, security tiers, threat model, Consent/Privacy, build, red lines, pitfalls |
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

- Install: the local 2.8.7 packages are under `release/packages/`; extract and load the `extension/` folder from the extension manager. The public release is still 2.8.1 on GitHub Releases.
- Current public release: [Releases - v2.8.1](https://github.com/m0hv1217/domain-firewall/releases/tag/v2.8.1); local 2.8.7 awaits review and is not pushed to GitHub.
- Firefox 2.8.7: **approved and signed on AMO** - install from https://addons.mozilla.org/zh-CN/firefox/addon/domain-firewall/ (auto-updates); offline signed package `domain-firewall-2.8.7-firefox-signed.xpi` is attached to the GitHub release (SHA256 `0af1c3c0ebac5a473f88645efee0e787568072c0d8fef35e292a071e12b9bd56`)

See [Usage & installation](docs/使用与安装.md) for full steps.

---

## Current limitations

- CMP compatibility is limited; specific test targets and per-site results are not published. Some cross-origin iframes are unsupported, some synthetic clicks are not accepted, and some implementations are intermittent.
- Consent `confirmed` only means the CMP banner disappeared; it is not the CMP's internal consent state.
- Privacy Intelligence's GVL vendor map is empty, so findings are only “suspected”.
- Unsigned Firefox builds are for local testing only; end users should install the AMO-signed version.
- The popup "this page" policy only works on http(s) pages (`chrome://` and extension pages report unsupported and write nothing); already-open pages need a refresh before a new policy applies.
- A site-policy JSON import is capped at 200 entries (per import and after merge); an over-cap import is rejected as a whole, so storage never ends up half-written.
- Quarantine blocks all third-party requests in the tab, without whitelist/media exemptions; earlier requests cannot be recalled.
- Temporary media grants apply per initiator site and target domain, not per tab: other tabs of the same site are also allowed while a grant lasts. Expiry is enforced by the background worker, up to about 30 seconds late.
- Muted autoplay media before any user interaction, and very small or invisible `<video>` elements, do not trigger a media grant . A trusted click elsewhere in the tab may vouch for muted `<video>`, but a muted `<audio>` requires a trusted click inside its own frame or must be unmuted.
- With an ad ruleset enabled, exception rules (@@) in the ruleset have higher priority than the firewall's block rule and may let matching third-party requests through; custom-rule import rejects exception rules.

Full limitations: [Usage & installation](docs/使用与安装.md) and [Release & acceptance](docs/发布与验收.md).

---

## Privacy

This extension does not collect, upload, sell, or share personal data. There is no telemetry, analytics, remote configuration, or remote code. Request metadata, audit records, privacy findings, and consent policies stay in local browser storage and can be cleared or exported by the user.

Record mode keeps, on this device only, each request's URL (values of sensitive query parameters such as token, code and key are masked), method, resource type, status code, and request/response headers (values of Cookie, Authorization and similar headers are masked). Request bodies are not saved by default. Masking matches field names on a best-effort basis and may miss custom field names. The data is used only for local display and auditing, is never uploaded, and can be cleared or exported at any time. `<all_urls>` is used for reverse-allowlist decisions, `webRequest` for read-only observation, `tabs` for the current tab, `storage`/`unlimitedStorage` for settings and logs, and `alarms` for temporary-rule expiry. The Firefox package does not fetch rules or code from the network.

---

## Authors

Product direction, requirements, and feature trade-offs: **m0hv1217**. Implementation and maintenance: **m0hv1217** with **DeepSeek**, **Claude**, and **ChatGPT**.

---

## License

GPLv3. See [LICENSE](LICENSE).
