<div align="center">

# ChunkHunter

**Finds the JavaScript chunks a single-page app never loaded for you — admin, internal and feature-flagged code — and maps the routes, APIs and access checks inside them.**

[![build](https://github.com/BegdeBekir/ChunkHunter/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/ChunkHunter/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/ChunkHunter?label=release&color=orange)](https://github.com/BegdeBekir/ChunkHunter/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

ChunkHunter finds the **JavaScript chunks a single-page application never loaded in your browser**. Modern SPAs
split their code into chunks that are fetched on demand, and the bundler ships the **complete list of chunks to every
user** — including the code of routes your role never visits: admin panels, internal tools, feature-flagged features.
ChunkHunter reads that list from the bundler's runtime or build manifest (webpack chunk maps, Vite `manifest.json` and
preload lists, Next.js `_buildManifest.js`, Angular lazy routes), marks every chunk **loaded** or **unloaded**, fetches
the unloaded ones on request, and extracts the client routes, API endpoints, role / permission / feature-flag checks,
source maps and (masked) secrets they contain. A diff view shows what exists **only** in code the browser never loaded:
the hidden attack surface to test for broken access control.

## Features

- **Reconstructs the full chunk list** from the webpack runtime (`__webpack_require__.u`, `jsonpScriptSrc`, minified and automatic public paths), Vite `manifest.json`, `__vite__mapDeps` / `import()` lists, Angular lazy routes, and the Next.js `_buildManifest.js` / `_ssgManifest.js` (with the page route each chunk serves).
- **Loaded vs unloaded**: every chunk is compared with what passed through the Proxy (and the site map), so you see exactly which code your session never received.
- **Fetches only the unloaded chunks**, from the context menu or as an **active scan check**: same origin as the chunk map only (CDN / other-origin entries are never requested), in scope, with a request budget and delay, each chunk once per project; fetched chunks are added to the site map.
- **Built on Burp's scanner**: a passive scan check reads chunk maps from captured traffic (no requests), an active scan check fetches the unloaded chunks, and Burp handles scope, scheduling and issue de-duplication. The context-menu action runs the same engine on demand and also works in Burp Community.
- **Extraction per chunk**: client routes from router definitions, API endpoints and URLs, role / permission / feature-flag strings and route-guard names, source-map references, and secrets (built-in secret rules with entropy and confidence checks, always masked).
- **Diff view — "Only in unloaded chunks"**: routes, endpoints and checks that appear in no script the browser loaded.
- **Chunk map tree**: manifest → chunk (loaded / unloaded / fetched / other origin) → findings.
- Optional probing of the same-origin build manifests the app points to (Vite `manifest.json`, Next.js `_buildManifest.js`), Burp issues, HTML / Markdown report export, everything saved in the project.

## Compared with similar extensions

JS Miner, JS Link Finder, JSpector, JavaScript secret scanners and Burp's own passive checks analyse the JavaScript that **already passed through the proxy**. In a code-split single-page application that is only the code of the routes your session visited. ChunkHunter is built for the rest:

- It **reconstructs the complete chunk list** from the bundler's runtime or build manifest (webpack, Vite, Next.js, Angular) and shows which chunks the browser **never loaded**; none of the rivals reads chunk maps.
- It **fetches only those unloaded chunks**, same origin and in scope, with a budget — rivals never request code that was not loaded.
- Its **diff view** separates attack surface that exists **only** in unloaded code (admin routes, internal APIs, role and feature-flag names) from what the loaded code already exposes.

## How it works

1. **Passive** — while you browse, ChunkHunter notes which URLs the browser loaded through the Proxy. Its passive scan check reads captured JavaScript / HTML / JSON responses for chunk maps; the chunks they list are compared with Proxy traffic: **LOADED** (the browser requested it) or **UNLOADED** (it never did). Chunks on another origin are marked **OTHER ORIGIN** and never fetched. No request is sent. A never-loaded chunk that another Burp tool captured (Repeater, the crawler) is mined right away.
2. **Fetch** — right-click any request of the application → **ChunkHunter: fetch unloaded chunks of *origin***, or include the application in an **active scan**. ChunkHunter optionally probes the build manifests the app points to, then requests each unloaded same-origin chunk once (your session's cookie and User-Agent, budget and delay applied). Chunks found inside fetched chunks are followed. The context-menu action also reads the origin's site map for chunk maps, so it works without the passive scanner (Burp Community).
3. **Extract & diff** — each fetched chunk is mined for routes, API endpoints, access checks, source maps and secrets. A finding is **only in unloaded** when the value appears in no script the browser loaded.

| Chunk state | Meaning |
|---|---|
| **LOADED** | The browser requested this chunk (seen in Proxy / site map). |
| **UNLOADED** | Listed in the chunk map, never requested — the interesting ones. |
| **FETCHED (WAS UNLOADED)** | ChunkHunter downloaded it on your request. |
| **OTHER ORIGIN** | Listed but hosted on another origin (e.g. a CDN): never fetched. |
| **OUT OF SCOPE** | Outside Burp's target scope: never fetched. |

## Installation

### Prebuilt JAR (recommended)

1. Download **`ChunkHunter.jar`** from the [latest release](https://github.com/BegdeBekir/ChunkHunter/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **ChunkHunter** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Add the target to **Target → Scope** and browse the application through Burp with your (low-privileged) account.
2. Open the **ChunkHunter** tab: the **Chunk map** tree lists each chunk map found and its chunks, loaded or unloaded.
3. Right-click any request of the application → **ChunkHunter: fetch unloaded chunks of *origin*** (or press **Fetch unloaded chunks (all origins)**). In Burp Suite Professional an active scan of the application does the same.
4. Review **Only in unloaded chunks**: routes and API endpoints that exist only in code you were never served. Replay them with your session (Repeater) to test access control. **All findings** lists everything, with the chunk as evidence.
5. Traffic captured before the extension was loaded: select the app's HTML / JavaScript responses → **ChunkHunter: find chunk maps in selected responses**.

## Settings

- **In-scope only (read and fetch)** — on by default; only in-scope responses are read and only in-scope chunks fetched.
- **Probe for build manifests** — when fetching (context menu or active scan), request the same-origin Vite `manifest.json` / Next.js `_buildManifest.js` the app points to (once each).
- **Report Burp issues** — Info issue per chunk map with new routes/endpoints; Medium/High (Low tentative) issues for secrets.
- **Max requests per run** (default 100; per context-menu run or per scanned request) and **Delay between requests** (default 150 ms).

The passive and active scan checks and Burp issues need Burp Suite Professional; in Community the context-menu action discovers chunk maps from the site map and fetches the unloaded chunks, and the tables, the tree and report export all work.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

- **Unloaded application chunks reveal N routes/endpoints** (Information) — the chunk map lists chunks the browser never loaded; fetched, they reveal routes, API endpoints and access checks that appear in no loaded script.
- ***Secret type* in unloaded JavaScript chunk** (High / Medium; Low tentative) — a secret (masked) in a chunk the application never loaded for the user.

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| ChunkHunter tab and context-menu actions | ✅ | ✅ |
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
compiles, runs the self-tests and writes `build/ChunkHunter.jar`.

```bash
git clone https://github.com/BegdeBekir/ChunkHunter.git
cd ChunkHunter
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/ChunkHunter.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.chunkhunter` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/ChunkHunter/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/chunkhunter/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [WriteProof](https://github.com/BegdeBekir/WriteProof) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map what exists behind a 401/403 and find children where access control is missing |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Second-order sink mapper: where stored input resurfaces, for stored XSS and CSV injection |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Mass assignment proven by read-back; data exposure judged against the app's client code |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| **ChunkHunter** (this one) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit the stored upload: who can read it, guessable names, serving headers, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
