<div align="center">

# SecretSweep

**Passive secret and endpoint discovery in every response: 54 rules, entropy filtering, redacted reporting.**

[![build](https://github.com/BegdeBekir/SecretSweep/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/SecretSweep/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/SecretSweep?label=release&color=orange)](https://github.com/BegdeBekir/SecretSweep/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

SecretSweep passively scans every response that passes through Burp — HTML, JavaScript bundles, JSON, source maps —
for **leaked credentials and API keys** and extracts **API endpoints and paths** from JavaScript. Entropy checks and placeholder
filtering keep false positives low; secrets are **redacted** in reports.

## Features

- **54 detection rules** including AWS access/secret keys, Google API & OAuth secrets, service-account keys, Firebase URLs, Stripe, Slack tokens & webhooks, Discord webhooks, GitHub (classic + fine-grained), GitLab, npm, OpenAI, Anthropic, Twilio, SendGrid, Mailgun, Mailchimp, Shopify, Square, Braintree, Heroku, Azure connection strings & SAS tokens, private keys, DB connection strings, basic-auth URLs, JWTs, generic `secret = "…"` assignments, internal IPs, source maps.
- **Entropy filter** and placeholder detection (`YOUR_API_KEY`, `xxxx`, `example` …).
- **Endpoint extraction** from JS: absolute URLs, `/api/...` paths, fetch/axios calls — "Copy all endpoints" in one click.
- **Passive scanner check** (Pro) + **Proxy recorder** that works in Community too.
- Context menu: scan selected responses or **the in-scope site map**.
- **Source map unpacking** (new in 1.4): a JavaScript source map (`.map`) that passes through Burp is unpacked and **every original file** in its `sourcesContent` is scanned for secrets and endpoints — config files, comments and server constants that minification removed. The *Found in* column names the map and the original file (`app.js.map → src/config/deploy.js`). Right-click → *unpack source maps of selected scripts* fetches the map a script points to; *Fetch source maps of in-scope scripts* does it automatically (off by default, so the passive mode sends no requests).
- **20 new rules in 1.2**: Telegram bot tokens, Sentry DSNs, Mapbox secret tokens, Algolia admin keys, Datadog, New Relic, Cloudinary, DigitalOcean, Dropbox, HashiCorp Vault, Postman, PyPI, Docker Hub, Linear, Atlassian, HubSpot, Hugging Face, Supabase service-role keys, Okta and Twilio SID + auth token pairs.
- **Reports & saved results** (new in 1.2.1): *Export report…* writes an HTML or Markdown report with the request/response evidence of every finding, and the results tables are saved in the Burp project file, so they are still there after a restart.

## Compared with similar extensions

Sensitive Discoverer, JS Miner and the TruffleHog / Gitleaks integrations also look for secrets. SecretSweep's emphasis is precision and zero set-up:

- **54 service-specific rules** with an entropy filter and placeholder detection to keep false positives down.
- **Endpoint extraction** from JavaScript in the same pass.
- **Source map unpacking**: the original files inside `.map` files are scanned one by one.
- No external binaries: everything runs inside the extension, offline.

## How it works

Each rule is a bounded regular expression (no catastrophic backtracking) with optional minimum entropy. Matches are
deduplicated per host, redacted (`AKIA****…WXYZ`) and listed with their location.

## Installation

### Prebuilt JAR (recommended)

1. Download **`SecretSweep.jar`** from the [latest release](https://github.com/BegdeBekir/SecretSweep/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **SecretSweep** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

Just browse — findings appear in the **SecretSweep** tab. For older traffic, right-click → **SecretSweep: scan the in-scope site map** (add the target to *Target → Scope* first).
To read the original sources of a bundle, right-click the script → **SecretSweep: unpack source maps of selected scripts**.

## Settings

| Setting | Description |
|---|---|
| In-scope traffic only | Limit the recorder to scope |
| Show informational findings | JWTs, internal IPs and source maps |
| Fetch source maps of in-scope scripts | Request the `.map` a script points to (one request per map, default off) |

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| *Rule* disclosed (SecretSweep) | High / Medium / Info depending on the rule |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| SecretSweep tab and context-menu actions | ✅ | ✅ |
| Automatic analysis of Proxy traffic (scans every response (and source maps)) | ✅ | ✅ |
| Passive scan check (secret rules on every response) | ✅ | — |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/SecretSweep.jar`.

```bash
git clone https://github.com/BegdeBekir/SecretSweep.git
cd SecretSweep
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/SecretSweep.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.secretsweep` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/SecretSweep/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/secretsweep/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [AuthGuard](https://github.com/BegdeBekir/AuthGuard) | Autorize-style IDOR / broken access control detection |
| [JWT-Forge](https://github.com/BegdeBekir/JWT-Forge) | JWT editor, cracker and automatic JWT attack scanner |
| [OAuth-Auditor](https://github.com/BegdeBekir/OAuth-Auditor) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| [ForbiddenBreaker](https://github.com/BegdeBekir/ForbiddenBreaker) | 401 / 403 access-restriction bypass tester |
| [ReflectScope](https://github.com/BegdeBekir/ReflectScope) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Hunter](https://github.com/BegdeBekir/SSRF-Hunter) | Out-of-band SSRF & open-redirect detection with Collaborator |
| [ParamPhantom](https://github.com/BegdeBekir/ParamPhantom) | Hidden parameter discovery & mass assignment |
| [HeaderHavoc](https://github.com/BegdeBekir/HeaderHavoc) | CORS misconfiguration & Host header injection scanner |
| [CachePoison-Probe](https://github.com/BegdeBekir/CachePoison-Probe) | Web cache poisoning & web cache deception |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Race condition / TOCTOU tester (single-packet attack) |
| [GraphQL-Auditor](https://github.com/BegdeBekir/GraphQL-Auditor) | GraphQL security testing & schema explorer |
| **SecretSweep** (this one) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadBreaker](https://github.com/BegdeBekir/UploadBreaker) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
