# Web Security Scanner 🛡️

> **Modular Web & Source-Code Security Auditing Suite**  
> Passive reconnaissance • Deep static analysis (SAST + AST/Taint) • Controlled active exploitation • Evidence-verified AI Red Teaming • Autonomous Strix Pentesting  
> Core server runs on Python 3 standard library. Optional Docker & Strix sandbox integration.

[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-orange?style=for-the-badge)](https://melihkarasu.github.io/web-security-scanner/)
[![Local Mode](https://img.shields.io/badge/Local%20Mode-Python%203%20Stdlib-00b86b?style=for-the-badge)](#-quick-start)
[![Docker Ready](https://img.shields.io/badge/Docker-Supported-2496ed?style=for-the-badge)](#option-3-docker-mode-containerized)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue?style=for-the-badge)](LICENSE)
[![Design: Mistral AI](https://img.shields.io/badge/Design-Mistral%20AI-fa520f?style=for-the-badge)](https://mistral.ai)

---

## Why This Exists

Most security tools force a trade-off between **convenient but shallow** online header checkers and **powerful but heavy** enterprise suites.

Web Security Scanner bridges that gap with a **Unified Single-Input Command Center** that scales across three execution tiers:

1. **Browser-Only Preview (GitHub Pages):** Instant DNS & email security posture checks (DMARC, SPF, DNSSEC, CAA, IPv6) via DNS-over-HTTPS (DoH) with zero installation.
2. **Core Local Mode (`python3 server.py`):** Runs on the Python 3 standard library with zero required `pip` or `npm` packages. Unlocks live HTTP header proxying, deep passive reconnaissance, local directory SAST (regex + Python AST + JS taint + entropy + Google OSV CVEs + **Reachability Correlation** + **IaC/CI-CD Audit**), ethics-gated active scanning (**18 modules**, adaptive WAF backoff, SQLite WAL checkpoint/resume, target AI/LLM DAST, OpenAPI/WebSocket/SSE), local self-hosted OOB canary listener, multi-role BOLA/BFLA auth matrix, verified auto-remediation SARIF `fixes`, `wss-policy.toml` CI gates, and evidence-verified AI Red Team orchestration.
3. **Full Autonomous Pentest Mode (Local + Strix / Docker):** Integrates the [Strix](https://github.com/usestrix/strix) multi-agent CLI as a managed subprocess executing real proof-of-concept (PoC) exploits inside an isolated Docker sandbox. Optional add-ons: Strix on an isolated TLS `docker:dind` daemon instead of the host Docker socket, and a real headless-Chromium browser in a hardened sidecar.

---

## ✨ Capability Matrix

| Capability | GitHub Pages (Browser Mode) | Local / Docker Mode (`server.py`) |
|------------|-----------------------------|-----------------------------------|
| **DNS & Email Security** (DMARC, SPF, DNSSEC, CAA, IPv6, MX) | ✅ Live via Cloudflare/Google DoH | ✅ Live via Cloudflare/Google DoH |
| **HTTP Security Headers** (CSP, HSTS, XFO, X-Content-Type-Options, Referrer-Policy, Permissions-Policy) | ❌ (CORS restricted in browser) | ✅ Automatic server-side fetch |
| **Subpath / URL Directory Scanning** (`example.com/app/login?id=1`) | ⚠️ Domain-level DNS only | ✅ Full path & query preservation |
| **Deep Passive Scan** (Cookie flags, TLS/Cert expiry & SAN, `robots.txt` exposure, Mixed Content, Tech Fingerprint) | ❌ | ✅ |
| **SAST — Local Directory Code Audit** (192 static regex rules across 7 languages + Python AST + JS taint + Shannon entropy + 8-ecosystem Google OSV CVEs + **SAST–SCA–DAST Reachability Correlation** (`reachability_engine.py`: Flask/FastAPI/Django/Express/Next.js/Laravel/Symfony/Spring route mapping + priority DAST targets) + **IaC / Container / CI-CD Auditor** (`iac_cicd_auditor.py` + DAST port cross-correlation) + **Supply Chain & Dependency Confusion Auditor** + **AI/LLM, CI/CD, JWT/OAuth & K8s rules** + **Framework-Specific Audits** (Next.js Server Actions, SSRF, Dec 15 2026 `16.5.2`/`15.5.31` & unsafe `distDir` `NEXT-ADV-001..008`, `pnpm` `CVE-2026-145650`, Laravel Eloquent & Blade `LARAVEL-001..003`, Spring Boot Actuator `FW-001`, ASP.NET ViewState MAC `FW-002`, SAML SSO Signature `FW-003`, Deserialization `FW-004`) + **AI & RAG Security** (`AI-SEC-001..014` incl. AI-to-SQLi, RAG prompt injection & unrestricted MCP tool schemas) + **Cloud IAM & IaC** (`CLOUD-001..005`) + **Cryptographic Timing** (`CRYPTO-006..007`) + **WordPress & Plugin CVE-2026-134481** + **PHP 2026 Advisories (`php2shell` + `PHP-ADV-001..035`, `8.2.36`..`8.6.0` + Dec 17 2026 critical watch)** + **Node.js Oct/Dec 2026 Security Releases (`NODE-ADV-001..014`, incl. `26.15.0`/`24.24.0`/`22.24.0`, `CVE-2026-143941..143948`, `CVE-2026-111497`)** + **Oracle MySQL CPU Advisories (`MYSQL-ADV-001/002`)** + Git Diff mode + 4-phase AI Code Audit + 6-artifact `security-check` suite) | ❌ | ✅ (Standalone or hybrid with URL) |
| **Active Security Testing** (**18 modules**: SQLi, NoSQLi, SSTI, XSS, CSRF, SSRF, Open Redirect, IDOR, Active CORS, Live JWT & OAuth 2.0/OIDC, Active GraphQL, HPP & Cache Poisoning, **Target GenAI/LLM/MCP DAST (`ai_app`)**, **OpenAPI/Swagger/Postman + RFC 6455 WebSocket CSWSH + SSE (`api_ws`)**, Ports, Deep Headers, Browser Sim, Business Logic + 2-pass verification + **Adaptive WAF Backoff** + **SQLite WAL Checkpoint/Resume**) | ❌ | ✅ (Ethics-gated + rate-limited) |
| **Self-Hosted OOB Canary Listener** (`oob_canary.py`: zero-dependency loopback HTTP & UDP DNS callback server with HMAC-SHA256 correlation tokens and SQLite WAL hit persistence for Blind SSRF/XXE/XSS) | ❌ | ✅ (`POST /api/oob/start`, `GET /api/oob/hits`) |
| **Multi-Role Auth Matrix & Session Jar** (`auth_matrix_engine.py`: concurrent `Admin` / `User-A` / `User-B` / `Anonymous` replay with structural JSON similarity and auto-refresh hooks to prove BOLA/IDOR & BFLA) | ❌ | ✅ (`POST /api/auth-matrix`) |
| **Verified Auto-Remediation Loop** (`auto_remediation.py`: deterministic/LLM `unified diff`, Strix security review, AST/JSON syntax validation, temp SAST re-scan closure proof + SARIF 2.1.0 `fixes`) | ❌ | ✅ (`POST /api/remediate-verify`, MCP) |
| **Policy-as-Code & Baseline Gate** (`policy_checkpoint.py`: `wss-policy.toml` (`tomllib`) thresholds + `wss-baseline.json` suppression + CISA KEV exit gate) | ❌ | ✅ (`POST /api/policy-evaluate`, MCP) |
| **Passive Offline HAR Auditing** (`har_analyzer.py`: zero-traffic offline audit of browser/proxy .har files for missing CSP/HSTS/XFO/XCTO headers, weak cookie flags, CORS with credentials, query/body secrets, shadow/debug endpoints, 5xx stack traces) | ❌ | ✅ (MCP / CLI Python API, offline) |
| **7-Question Validation Gate & Compound Risk Chains** (`ai_orchestrator.py` & `report_exporter.py`: deterministic 7-point validation score + automated correlation of compound risk chains like OAuth+Redirect ATO, CORS+Weak Session, SSRF+IMDSv1) | ❌ | ✅ (Multi-engine triage + MCP/CLI export) |
| **Local Defensive MCP Server** (`mcp_server.py` v2.2.0: **10 tools** over JSON-RPC 2.0 stdio — `wss_sast_scan`, `wss_cve_check`, `wss_analyze_har`, `wss_scan_history`, `wss_triage_and_report`, `wss_rules_lookup`, `wss_reachability`, `wss_iac_audit`, `wss_verify_remediation`, `wss_policy_evaluate`) | ❌ | ✅ (Zero-dependency stdio server) |
| **Fail-Closed Scope Policy & PII Hygiene** (`safety_guard.py` & `redaction.py`: `ScopePolicy` parsing `scope.json` and `scope.md` with strict allow/deny rules + comprehensive PII redaction for emails, phones, SSNs, cards, national IDs, and IBANs) | ❌ | ✅ Code-enforced fail-closed |
| **AI Red Team Orchestration** (Scout → Strategist → Analyst → Reporter, evidence-verified findings only) | ❌ | ✅ OpenAI-compatible / NVIDIA NIM (`build.nvidia.com`) / Anthropic Claude / Azure OpenAI / AWS Bedrock / Gemini / Vertex AI / OpenRouter / Ollama |
| **Strix Autonomous AI Pentest** (100% CLI flag & env parity + Docker sandbox PoC generation + live sub-agent tree + `coverage.json` + SARIF 2.1.0/CSV/MD) | ❌ | ✅ (Requires `strix-agent` + Docker) |
| **Real Browser Mode** (opt-in headless Chromium: SPA discovery + XSS execution proof with screenshot, scope-locked proxy) | ❌ | ✅ (isolated `wss-browser` sidecar) |
| **Strix on Isolated Docker** (TLS `docker:dind`, no host socket, non-root scanner, read-only source mirrors) | ❌ | ✅ |
| **Scan History & Diff + Regression Hunting** (local SQLite, secrets masked, 30-day retention, new / fixed / persisting / `REGRESSION (Reopened)` vs. previous scans) | ❌ | ✅ |
| **Threat Intelligence** (opt-in: version banners & JS libraries → NVD / OSV / CISA KEV, always *needs validation*) | ❌ | ✅ |
| **Security Assistant** (read-only chat that explains this scan's findings & fixes, no actions) | ❌ | ✅ |
| **Editable Agent Prompts** (customize each agent's instructions; safety enforced in code) | ❌ | ✅ |
| **Cloudflare Audit Lifecycle & Unified Coverage Ledger** (`Confirmed` / `Needs Validation` / `Hardening Notes` / `Rejected` + cross-engine Coverage Ledger) | ✅ (Passive/DNS) | ✅ Full across all engines |
| **Exportable Reports** (Web UI: Markdown, JSON, HTML, SARIF 2.1.0, CSV, `SECURITY-REPORT.md`, `architecture.md`, `coverage-ledger.md`, `findings.json`; MCP/CLI via `report_exporter.py`: Bugcrowd VRT P1–P5 & HackerOne Markdown, Executive Markdown Roadmap) | Basic (DNS/Score) | ✅ Full multi-engine report |

> **Live Mode Indicator:** The top navigation bar and Command Center display live status badges (`🟢 Local Mode: Active` / `🔍 Deep Scan & SAST: Active` vs. `🟡 Static Mode`) so you always know which capabilities are available.

---

## 🚀 Quick Start — Choose Your Edition (`Lite` vs `Full`)

Web Security Scanner offers **two installation & runtime editions** from the same codebase, plus a zero-install browser preview. You can also switch between **⚡ Lite** and **🚀 Full (AI)** views at any time from the top navigation bar:

| Edition | Footprint & Dependencies | Included Capabilities | Best For |
|---------|--------------------------|-----------------------|----------|
| **⚡ Web Security Scanner Lite** *(Fast Install)* | **~2 MB**, Python 3 stdlib only, **0 pip packages (local mode), 0 Docker requirement, 0 LLM keys** | **All Deterministic Analyses:** HTTP Headers, DNS/Email, Deep Passive, 192-Rule 7-Language SAST + Reachability + IaC/CI-CD Auditor + 8-Ecosystem OSV CVEs + Local OOB Canary + Multi-Role Auth Matrix + All 18 Active DAST Modules + Verified Auto-Remediation + `wss-policy.toml` | Instant local/CI auditing in 2 seconds with zero setup |
| **🚀 Web Security Scanner Full** *(Comprehensive AI & Sandbox)* | Python 3 + `strix-agent` CLI + `strix-sandbox` Docker image (~6 GB) + LLM API key / local Ollama | **All 10 Analyses:** Everything in Lite **+** AI Red Team Orchestration, 4-Phase AI Semantic Code Audit, and Autonomous Container Sandbox Pentest (PoC + SARIF 2.1.0 + PR Fix) | Deep AI-driven red teaming and autonomous PoC validation |

### Option 1: Zero-Install Browser Preview (GitHub Pages)
Open **[melihkarasu.github.io/web-security-scanner](https://melihkarasu.github.io/web-security-scanner/)** in your browser.  
Performs passive DNS and email security auditing via DoH.

### Option 2: One-Command Install (`Lite` or `Full` — Local Workstation or Server)
Run either edition with a **single command** on your computer or remote server:
```bash
# ⚡ 1) Fast Install — Web Security Scanner Lite (Zero pip/Docker dependencies, no LLM setup, ready in ~2s):
curl -fsSL https://raw.githubusercontent.com/melihkarasu/web-security-scanner/main/install.sh | bash -s -- --lite

# 🚀 2) Comprehensive Install — Web Security Scanner Full (AI Red Team + 4-Phase AI SAST + Strix CLI + Chromium):
curl -fsSL https://raw.githubusercontent.com/melihkarasu/web-security-scanner/main/install.sh | bash -s -- --full

# Interactive installer menu (prompts you for 1=Local Lite, 2=Local Full, or 3=Docker):
curl -fsSL https://raw.githubusercontent.com/melihkarasu/web-security-scanner/main/install.sh | bash

# Manual git clone & run (Linux / macOS / Windows):
git clone https://github.com/melihkarasu/web-security-scanner.git && cd web-security-scanner
python3 server.py --lite   # or: python3 server.py --full
```
Your browser opens `http://127.0.0.1:8765` automatically (`NO_BROWSER=1` disables auto-open on headless servers).

### Option 3: One-Command Docker Install (`Lite` or `Full` — Docker Desktop & Servers)
```bash
# ⚡ Docker Lite — One Command (Lightweight, non-root, zero LLM/Chromium/Strix overhead):
curl -fsSL https://raw.githubusercontent.com/melihkarasu/web-security-scanner/main/install.sh | bash -s -- --docker-lite
# (or manually: INSTALL_CHROMIUM=0 INSTALL_STRIX=0 WSS_EDITION=lite docker compose up -d --build)

# 🚀 Docker Full — One Command (Bundles Strix CLI + Headless Chromium + Docker sandbox):
curl -fsSL https://raw.githubusercontent.com/melihkarasu/web-security-scanner/main/install.sh | bash -s -- --docker-full
# (or manually: docker compose -f docker-compose.yml -f docker-compose.browser.yml -f docker-compose.strix.yml up -d --build)

# 🪟 Windows PowerShell / Docker Desktop (One-Command Clone + Full Start):
# git clone https://github.com/melihkarasu/web-security-scanner.git; cd web-security-scanner; docker compose -f docker-compose.yml -f docker-compose.browser.yml -f docker-compose.strix.yml up -d --build

# 🔒 Full with Strix on an isolated TLS docker:dind instead of the host Docker socket:
# curl -fsSL https://raw.githubusercontent.com/melihkarasu/web-security-scanner/main/install.sh | bash -s -- --docker-full --with-strix-dind
```
Access the Web UI at **`http://localhost:8765`**.

#### 📂 Mounting Your Local Project Directory in Docker (`docker-compose.yml` / `.env`)
By default, Docker mounts your home directory (`~`) read-only to `/workspace` inside the container so SAST and AI audits can scan your local repositories. To point Docker to a custom project root (such as `C:/xampp/htdocs` on Windows or `/var/www/html` on Linux), use **either** method:

1. **Method A — Uncomment the Example Line in `docker-compose.yml`:**  
   Open `docker-compose.yml` under `volumes:`, uncomment one of the ready-made example lines, and comment out `- ${WSS_PROJECTS_DIR:-~}:/workspace:ro`:
   ```yaml
   volumes:
     - C:/xampp/htdocs:/workspace:ro                  # Windows (XAMPP / Wamp / Laragon example)
     # - C:/Users/Username/Projects:/workspace:ro     # Windows (Projects folder example)
     # - /var/www/html:/workspace:ro                  # Linux (Apache / Nginx web root example)
     # - /Users/username/Sites:/workspace:ro          # macOS (Local dev folder example)
     # - ${WSS_PROJECTS_DIR:-~}:/workspace:ro
   ```
2. **Method B — Set `WSS_PROJECTS_DIR` in `.env` (Recommended — zero `git pull` conflicts):**  
   Create or edit `.env` in the repository root (ignored by Git) and define `WSS_PROJECTS_DIR=C:/xampp/htdocs`.  
   Inside the Web UI's **Local Project Directory** input, simply enter the project folder name (e.g., `my-app` or `/workspace/my-app`).

> **Zero `.env` Setup Required for LLMs:** All LLM provider keys, endpoints, and model selections are configured directly inside the Web UI (**🤖 AI Settings** drawer), verified with the **⚡ Test Connection** button, and stored in your browser's `localStorage`.

---

## 🛡️ What You Get

### 1. Passive Reconnaissance — Zero Target Disruption
| Module | What It Checks |
|--------|----------------|
| **HTTP Security Headers** | `Content-Security-Policy` (flags `unsafe-inline`, `unsafe-eval`, wildcards), `Strict-Transport-Security` (max-age, `includeSubDomains`, `preload`), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` |
| **Information Leakage** | Flags version disclosure headers (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Runtime`) |
| **DNS & Email Hardening** | DMARC policy (`p=reject` / `quarantine` / `none`), SPF (`-all` / `~all`), DNSSEC (`AD` flag), CAA records, IPv6 (`AAAA`), MX records |
| **Grading & Remediation** | `A+` to `F` score with ready-to-copy Nginx, Apache, and Express.js hardening snippets |

### 2. Deep Passive Scan (Local / Docker Mode)
- **Cookie Security** — Inspects `Set-Cookie` headers for missing `HttpOnly`, `Secure`, and `SameSite=Strict/Lax` attributes.
- **TLS / Certificate** — Connects via Python `ssl` to verify TLS protocol version (flags TLS 1.0/1.1), certificate issuer, days until expiration, and SAN hostname matching.
- **`robots.txt` Exposure** — Detects sensitive disallowed paths (`/admin`, `/.env`, `/backup`, `/config`, `/db`, `/wp-admin`, `/api`).
- **Mixed Content** — Scans HTTPS HTML bodies for active (`<script>`, `<iframe>`) and passive (`<img>`, `<link>`) `http://` resource loads.
- **Technology Fingerprinting** — Identifies web servers, frameworks, CMSs, and CDNs (WordPress, Next.js, Angular, React, Laravel, PHP, Java, Express.js, Cloudflare, AWS) from headers, meta tags, script markers, and cookie names.
- **Scan History & Diff (local)** — Every active / AI scan is stored per target origin in a local SQLite file (secrets masked, 30-day retention, deletable from the UI or API). Results show **new / fixed (not seen again) / persisting** findings versus the previous scan of the same target and kind, also in the Markdown/HTML export.
- **Threat Intelligence (opt-in, off by default)** — Matches version banners (`Server`, `X-Powered-By`, `<meta name="generator">`) and JS library paths against the NVD CVE API 2.0, OSV (npm) and the CISA KEV catalogue. Only product + version leave your machine (never the target address); results are always marked *needs validation* because distributions backport fixes without changing banner versions.
- **Security Assistant (read-only chat)** — Ask questions about the current scan's findings ("what is the most critical issue?", "how do I fix this SQLi?"). The assistant only explains and advises from the scan context (masked before it reaches the LLM); it cannot start scans, send requests or change settings, and treats finding text as untrusted data (prompt-injection safe).
- **Editable Agent Prompts** — Customize each agent's instructions (Scout / Strategist / Analyst / Reporter / Mentor) from the AI settings drawer, with reset-to-default. A non-overridable safety suffix is always appended and the real guardrails (scope lock, destructive-payload rejection, operator confirmation for state-changing endpoints) are enforced in code, so editing prompts can never weaken safety.

### 3. SAST — Local Directory & Source Code Analysis (Local / Docker Mode)
Scan any local directory path (`/var/www/app`, `~/project`, `./src`) either **standalone** or **in parallel with a live URL** (hybrid white-box scan):

| Layer | Engine | Capabilities |
|-------|--------|--------------|
| **Pattern Rules (`sast_engine.py`)** | 42 regex rules across 10 code categories | Hardcoded secrets (11 rules: AWS, GitHub, GitLab, Slack, Google, OpenAI, JWT, DB URIs), SQLi (6), XSS sinks (5), SSRF (4), Path Traversal (2), Weak Crypto (2), TLS Verification (1), Dangerous Functions (6), Dockerfile / IaC Terraform (5) |
| **Structural AST, Taint & 2026 Runtime Advisories (`deep_sast_engine.py`)** | Python `ast` + JS taint + Shannon entropy + 150 extended rules (192 static regex total) | Python AST call-graph taint tracking (`eval`, `exec`, `pickle`, `subprocess`, SQL execution), multi-line JavaScript source-to-sink taint analysis, high-entropy secret string detection, **35 Official PHP 2026 Advisory rules (`PHP-ADV-001`…`035` — `php2shell` CVE-2026-109618 OOM RCE, CVE-2026-109619 Stale Global State RCE & CVE-2026-115560 Session Upload Progress RCE)**, **14 Official Node.js Oct/Dec 2026 & pnpm rules (`NODE-ADV-001`…`014` — `26.15.0`/`24.24.0`/`22.24.0`, `CVE-2026-143941..143948`, `CVE-2026-111497` Brotli RCE, `pnpm` `CVE-2026-145650` CVSS 10.0)**, **14 AI/RAG/MCP security rules (`AI-SEC-001`…`014`)**, and JWT/CORS/Kubernetes/Cloud/GraphQL checks |
| **Independent Verification Pass** | Two-pass file re-verification | Re-reads matched file lines to filter out comments, test fixtures, and false positives |
| **Live Dependency CVE Audit** | Google OSV API (`api.osv.dev`) | Parses 8 ecosystems (`package.json`/`package-lock.json`, `requirements.txt`, `go.mod`, `Cargo.toml`/`Cargo.lock`, `composer.json`/`composer.lock`, `Gemfile.lock`, `pom.xml`, `*.csproj`/`packages.config`) and queries Google OSV in batch for known CVEs |

### 4. Active Security Testing (Local / Docker Mode, Ethics-Gated)
Enforces a mandatory ethical confirmation gate (`POST /api/active-confirm` → `403 ETIK_ONAY_YOK` if unconfirmed), a 1.5-second delay between requests, a 60-request cap per scan, and strictly read-only/benign probes:

| Module | Technique |
|--------|-----------|
| **SQL Injection (`sqli`)** | Error-based (MySQL, PostgreSQL, MSSQL, Oracle, SQLite, SQLAlchemy signatures), Boolean-based (`AND 1=1` vs `AND 1=2` response similarity), Time-based (`SLEEP(2)`) |
| **NoSQL Injection (`nosqli`)** | MongoDB/Redis/CouchDB error signatures + `$ne` operator differential probes |
| **SSTI (`ssti`)** | Benign template math evaluation probes (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}`, `%{7*7}` → checks for rendered `49`) |
| **Node.js Oct 2026 Security Advisory Audit** | SAST & HTTP header detection for all 10 CVEs in the [21 Oct 2026 Node.js Security Releases](https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases) (`NODE-ADV-001`…`NODE-ADV-010`): checks unpatched/EOL Node.js versions (`< 26.12.1`, `< 24.22.1`, `< 22.23.4`, EOL `<= 20.x`) in `Dockerfile`/`.nvmrc`/`.node-version`, **CVE-2026-111497** (Brotli decoder OOB write RCE), **CVE-2026-105482** (`dns.resolve` NUL byte truncation), **CVE-2026-105483 / CVE-2026-106069 / CVE-2026-106072** (TLS fullwidth digit & non-canonical IPv4 hostname bypass), **CVE-2026-105481** (Keep-Alive socket early response smuggling), **CVE-2026-106074** (`crypto.randomUUID`/`randomInt` SEA & startup snapshot entropy reuse), **CVE-2026-106070 / CVE-2026-106071 / CVE-2026-106073** (`zlib` ZIP header cache & Permission Model wildcard/`fs.realpathSync` bypass), and vulnerable `undici` versions — with automated `Dockerfile`/`.nvmrc` remediation via `POST /api/node-advisory-remediate` |
| **PHP 2026 Security Advisory Audit (`php2shell`)** | SAST & HTTP header detection for **CVE-2026-109618** (OOM Corruption RCE) and **CVE-2026-109619** (Stale Global State RCE) and **CVE-2026-115560** (Session Upload Progress & Serialize Handler RCE) plus 2026 PHP advisories (`PHP-ADV-001`…`PHP-ADV-035`): checks unpatched PHP versions (`< 8.5.13`, `< 8.4.28`, `< 8.3.37`, `< 8.2.36` — 19 Kasım 2026 güvenlik sürümleri; PHP 8.2.36 makalesindeki 12 CVE'nin tamamı: CVE-2026-129538 CGI OOB, CVE-2026-129496 timezone UAF RCE, CVE-2026-129289 FPM smuggling, CVE-2026-129292 FPM status XSS, CVE-2026-129291 FPM epoll LPE, CVE-2026-128090 PHAR imza atlatma, CVE-2026-126714 session overwrite RCE, CVE-2026-115560 serializer RCE, CVE-2026-15353 SOAP bilgi ifşası, CVE-2026-129506 SOAP DTD UAF, CVE-2026-128064 mixed-case URL sızıntı, CVE-2026-127960 folded header DoS), `session.upload_progress.enabled`, `session.serialize_handler` runtime changes, PHP 8.5 `fatal_error_backtraces`, `memory_limit`/`post_max_size`/`RLIMIT_AS`, FPM pools, Apache/.htaccess, `ini_set()` misuse, and IOC webshell patterns — recommends official remediation per [php.net/archive/2026.php](https://www.php.net/archive/2026.php) (primary: upgrade PHP from official sources & full worker restart; secondary: official advisory config mitigations) |
| **Reflected & DOM XSS (`xss`)** | Benign reflection marker (`wzxqmk731`) followed by a harmless breakout probe (`'"><wzxtag>`): reported as XSS only when the tag or both quotes come back unencoded — reflected-but-encoded input is informational — plus a passive DOM sink regex scan |
| **CSRF (`csrf`)** | HTML `<form>` anti-CSRF token inspection + session cookie `SameSite` correlation |
| **SSRF (`ssrf`)** | Internal loopback probe (`127.0.0.1`) on URL-like query parameters (`url`, `redirect`, `next`, `uri`, `callback`) with differential response analysis |
| **Open Redirect (`open_redirect`)** | Non-redirecting HTTP check for external `Location` header injection on redirect parameters |
| **IDOR Indicators (`idor`)** | Flags numeric/UUID object reference parameters (`id`, `uid`, `user`, `account`, `doc`) requiring server-side ownership verification |
| **Browser Simulation (`browser_sim_engine.py`)** | Same-domain crawler (max 10 pages, depth 2), external `.js` file downloader & DOM source-to-sink taint analyzer, automatic form input probe injector, clickjacking frameability check, and session cookie rotation check |
| **Business Logic (`business_logic_engine.py`)** | Boundary numeric manipulation (negative/zero/overflow values on `price`/`qty`/`amount`), workflow/privilege parameter bypass probes (`role=admin`, `step=final`), and concurrent race-condition checks on `/race` or `/transfer` endpoints |
| **Target GenAI / LLM / MCP Security (`ai_app_security.py`)** | Checks `/v1/models`, `/v1/chat/completions`, `/api/chat`, and `/mcp` for unauthenticated exposure (`CWE-306`), unescaped HTML reflection (`CWE-79`), secret/key leakage (`CWE-200`), and missing rate-limit headers (`ai_app` module) |
| **API Schema & RFC 6455 WebSocket/SSE (`api_schema_ws.py`)** | Discovers/parses OpenAPI 3.x / Swagger 2.0 / Postman v2.1 schemas + producer-consumer chains, extracts frontend JS bundle endpoints, tests SSE CORS wildcard exposure, and checks RFC 6455 WebSockets for untrusted-Origin CSWSH (`api_ws` module) |
| **TCP Port Scan (`ports`)** | Connects to 24 common ports (`21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 1433, 1521, 2375, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017`) and highlights exposed database/infrastructure services |
| **Finding Correlation (`correlate_findings`)** | Chains multi-module findings into high-impact attack paths (e.g., *SSRF + Open DB Port → Internal Network Compromise*, *XSS + Weak CSP → Unblocked Script Execution*) |

**🖥️ Real Browser Mode (opt-in, off by default):** Tick **Gerçek Tarayıcı (headless Chromium)** in the Command Center (or send `real_browser=1` / `"real_browser": true` in `ai_config`). The scan then (a) renders the start page in headless Chromium so JavaScript-generated links and forms join the crawl map and the AI attack surface, and (b) re-tests every unencoded reflected XSS with a harmless marker that only edits our own browser's DOM: if it executes, the finding is **confirmed** with a screenshot of a red *WSS XSS PROOF* banner; if it does not (CSP, output context), it moves to *needs validation*. All browser traffic goes through a scope-locked local proxy: only the confirmed origin, only `GET/HEAD/OPTIONS` for http, at most 100 requests per scan, browser-side DNS disabled, WebRTC UDP blocked, a fresh profile per render. Natively Chromium's own sandbox stays on; in Docker the browser runs in a separate hardened `wss-browser` sidecar. Requires a Chromium *headless shell* (`chrome-headless-shell` or Debian `chromium-headless-shell`); a startup self-test reports a clear reason when it is unavailable.

### 5. AI Red Team Orchestration — Evidence-Verified Pipeline
Enable **🤖 AI Red Team Agents** in the Command Center to run a 3-stage, evidence-verified pipeline (`/api/ai-scan`). Every agent call uses provider JSON mode with deterministic repair plus a single fixer-retry, so a malformed LLM reply no longer silently drops a probe or verdict; the Strategist receives a prioritized, budgeted attack-surface summary (not a blind character cut), and each run returns an endpoint × parameter × vuln-class **coverage matrix**, honest per-round history, and per-agent **telemetry** (calls, latency, tokens): Scans run as **background jobs** with a live thought stream, a cancel button and operator **steering notes**. Before probing a state-changing endpoint (delete / logout / payment / transfer / reset …) or whenever the Strategist flags a probe as uncertain (`needs_confirmation`), the agent **asks you first** and skips the probe if you decline or do not answer within 120 s (max 3 questions per scan). Each agent (Scout / Strategist / Analyst / Reporter / Mentor) can use **its own model** on the same provider, and an optional **small / local model mode** adds an independent Mentor that redirects the Strategist after an unproductive round (PentAGI adviser analogue, max 2 extra calls).

| Stage / Agent | Role | How It Works |
|---------------|------|--------------|
| **Stage 1: Real Recon** | Baseline Discovery | Runs the crawler, form extractor, header fetcher, and baseline active modules to build a factual attack-surface state (`export_scan_state`) |
| **🔍 The Scout** | Attack Surface Analysis | Analyzes discovered URLs, form inputs, HTTP headers, technologies, and baseline findings to identify high-priority entry points |
| **🎯 The Strategist** | Hypothesis Generation | Proposes up to 4 non-duplicate, read-only probes per loop (up to 3 loops) in strict JSON format (`url`, `param`, `payload`, `vuln_class`). Each probe is **executed live** against the target via the shared rate-limited HTTP client (properly replacing/merging URL query parameters) |
| **🧠 The Analyst** | Strict Evidence Triage | Inspects the real HTTP status and response excerpt for each probe and returns a structured JSON verdict (`VULNERABLE`, `NOT_VULNERABLE`, `INCONCLUSIVE`, confidence, severity, CWE, and exact evidence quote). **Speculative findings are discarded** |
| **📋 The Reporter** | Executive Synthesis | Synthesizes both AI-verified findings and deterministic engine findings into an executive summary, attack chains, and prioritized remediation plan |

**Supported LLM Providers (`ai_connector.py`):**
- **OpenAI-Compatible Endpoints** — OpenAI, DeepSeek, Groq, Mistral, vLLM, LM Studio, LocalAI (includes automatic fallback for reasoning models that return output in `reasoning` / `reasoning_content` fields, plus 180s timeout and network retry).
- **NVIDIA NIM (`build.nvidia.com`)** — Native option in UI & Strix (`https://integrate.api.nvidia.com/v1`, `nvapi-...` key masking in `redaction.py`, LiteLLM `nvidia_nim/` prefix, reasoning_content support for DeepSeek-R1 / Nemotron / Qwen models).
- **Google Cloud Vertex AI** — Region: `global` (default) or regional endpoints; supports `gemini-3.1-pro`, `gemini-3.8-flash`, etc. via Vertex API Key or Service Account JSON (requires `cryptography` package for RS256 JWT signing).
- **Google Gemini API (Google AI Studio)** — Direct API key (`AIza...`).
- **OpenRouter** — Unified access to 100+ models.
- **Ollama (Local / Offline)** — Connects to `http://localhost:11434` (`gemma2`, `llama3.1`, `codellama`, etc.) for 100% offline inference.
- **Anthropic Claude (direct)** — Native Messages API (`claude-sonnet-5-5` etc.). The `anthropic-workspace-id` header is **not** sent unless you explicitly set a workspace id (a stray workspace header otherwise causes HTTP 404).
- **Azure OpenAI Service** — Your resource `endpoint` + `deployment` name (`api-version` configurable).
- **AWS Bedrock** — SigV4-signed (stdlib-only) Runtime access; defaults to the Anthropic Claude model family (`model_id`), supports temporary `session_token`.
- All 9 providers above are selectable in the AI settings drawer; in the Full edition Strix receives NVIDIA NIM / Claude / Azure / Bedrock settings through LiteLLM naming (`nvidia_nim/…`, `anthropic/…`, `azure/…`, `bedrock/…`) and the matching environment variables. If a provider rejects an optional parameter with HTTP 400 (`temperature` — e.g. Claude 5.x — or the `response_format` JSON mode), the connector drops it, retries once and remembers that for the rest of the scan; Bedrock requests are SigV4-signed with the AWS double-encoded canonical path (model IDs contain `:`).

### 6. Strix Autonomous AI Pentest — Subprocess & Docker Sandbox Integration
In addition to the built-in AI orchestrator, the **⚔️ Strix Pentest** tab manages the official **[Strix CLI](https://github.com/usestrix/strix)** (`strix_engine.py`) as a background subprocess:

- **Full CLI Flag Parity:** Supports scan modes (`quick`, `standard`, `deep`), custom instructions (`--instruction-file`), white-box multi-target scanning (`--target` repeatable + `--target-list`), turn/budget caps (`--max-turns`, `--max-budget`), CI severity threshold (`--fail-on`), code diff scoping (`--scope-mode`, `--diff-base`), custom CLI config (`--config`), MCP server configuration (`--mcp-config`, `--mcp-server`, `--mcp-exclude`), sandbox file injection (`--workspace-file`), past run discovery & resumption (`--resume`), and CLI self-update (`--update`).
- **Live Polling & PoC Extraction:** Polls `strix_runs/<run>/run.json` and `vulnerabilities.json` every 4 seconds, streaming `strix_output.log` and mapping Strix's CVSS 3.1 scores, CWE IDs, HTTP evidence, and executable PoC scripts directly into the UI and exportable reports.
- **Privacy & Safety:** Enforces the server-side ethical gate (including on `--resume` by resolving the original target hostname) and sets `STRIX_TELEMETRY=0` by default.
- **Isolated Docker (opt-in):** `docker-compose.strix-dind.yml` runs Strix sandboxes on a dedicated TLS `docker:dind` daemon instead of the host socket. The scanner runs as non-root and only shares the dind network namespace (Strix reaches sandboxes by container IP), sandbox networks use non-overlapping ranges (`10.213.0.0/24`, `10.214.0.0/16`), `host.docker.internal` still points to the real host (`172.17.0.1`), and white-box source paths are mirrored into dind **read-only** at the same path. The Strix panel shows the active Docker mode (🔒 isolated dind / ⚠️ host socket). Strix run data lives in a dedicated `strix_scans_dind` volume and the image pre-creates `/app/strix_scans` for the non-root scanner user, so both fresh dind installs and switching from socket mode work without manual permission fixes.

### 7. Closed-Loop AppSec Platform Extensions (`v2.2`)
Designed with zero external pip dependencies (Python 3 stdlib only):

- **SAST–SCA–DAST Reachability Correlation (`reachability_engine.py`):** Extracts HTTP routes and query/path parameters across Flask, FastAPI, Django, Express, Next.js (App & Pages Router), Laravel, Symfony, and Spring Boot, follows local import graphs, classifies SAST findings as `REACHABLE` / `INTERNAL_ONLY` / `UNREACHABLE_LEAD`, and produces prioritized DAST targets.
- **Self-Hosted OOB Canary Listener (`oob_canary.py`):** Loopback-bound HTTP & UDP DNS callback listener with HMAC-SHA256 correlation tokens (`<scan_id>.<module>.<param_hash>.<sig>`) persisted in SQLite WAL (`data/oob_canary.sqlite3`) for asynchronous Blind SSRF/XXE/XSS verification.
- **Multi-Role Auth Matrix & Session Jar (`auth_matrix_engine.py`):** Concurrent `Admin` / `User-A` / `User-B` / `Anonymous` replay across target endpoints with structural JSON key + `difflib` similarity analysis and automatic `401/403` token refresh hooks to prove BOLA/IDOR and BFLA while redacting all actor credentials.
- **IaC, Container & CI/CD Static Auditor (`iac_cicd_auditor.py`):** Audits GitHub Actions/GitLab CI (`pull_request_target`, unpinned actions, `write-all`), Dockerfiles/Compose (`privileged`, `docker.sock`, missing non-root `USER`, `0.0.0.0` DB/admin ports), and Kubernetes YAML (`hostPID`, `cluster-admin`, missing `NetworkPolicy`), with DAST open-port cross-correlation (`cross_correlate_iac_with_ports`).
- **Verified Auto-Remediation Loop (`auto_remediation.py` + `report_exporter.py`):** Generates minimal unified diffs, passes them through `validate_remediation_patch`, verifies Python AST / JSON syntax, re-scans in an isolated temp workspace to prove the finding is closed (`verified_closed`), and emits standard SARIF 2.1.0 `fixes`.
- **Adaptive WAF Backpressure, Checkpoint/Resume & Policy-as-Code (`active_scan_engine.py` & `policy_checkpoint.py`):** Detects `429`/`503` and WAF block signatures with bounded exponential backoff, stores per-module active scan progress in SQLite WAL for `--resume` checkpoint recovery, and evaluates `wss-policy.toml` thresholds + `wss-baseline.json` suppressions + CISA KEV blocks for CI/CD pipelines.

---

## ⚠️ Known Limitations & Architectural Trade-offs

We believe security tools should be transparent about their boundaries:

1. **Browser Mode (GitHub Pages) is Passive-Only:** Due to browser CORS policies and raw socket restrictions, the GitHub Pages demo can only query DNS/email records via DoH. Full HTTP header fetching, deep passive scanning, local directory SAST, active testing, AI Red Team, and Strix require running `server.py` locally or in Docker.
2. **Static HTML/JS Simulation by Default; Real Browser Is Opt-In:** `browser_sim_engine.py` crawls with Python's `HTMLParser` and regex/taint heuristics. The optional Real Browser Mode adds headless-Chromium rendering for SPAs and XSS execution proof, but it renders only the start page plus XSS proofs per scan (it is not a full JavaScript crawler), it needs a Chromium *headless shell* (full Chrome builds whose `--dump-dom` never returns are detected by the self-test and rejected), and for `https` targets the proxy tunnels TLS, so it enforces the origin but cannot inspect request methods.
3. **Conservative Active Scan Limits:** To prevent accidental denial-of-service, `active_scan_engine.py` enforces a 1.5-second minimum interval between requests and a hard cap of **60 HTTP requests per scan** (crawler capped at 10 pages / depth 2 / 5 JS files). The AI Red Team pipeline uses a separate client locked to the exact origin you confirmed and capped at 12 probes (`max_loops × max_tests_per_loop`), so one AI scan sends at most 60 discovery + 12 AI requests; if the target redirects to another origin (e.g. `http://` → `https://`), enter the final origin as the target.
4. **AI Thought Stream Delivery:** The web UI starts AI scans as background jobs (`POST /api/ai-scan` with `"async": true`) and polls `/api/ai-status` every ~1.5 s for incremental events, operator questions and the final result. Jobs live in server memory only (lost on restart), at most 2 run at the same time, and cancellation takes effect after the current step (the discovery stage can take up to ~90 s). Calling `/api/ai-scan` without `async` keeps the legacy synchronous response for scripts/CI; in that mode there is nobody to ask, so state-changing probes are skipped by default.
5. **External Network Calls When Configured:** While core local scanning keeps data on your machine, DNS audits query Cloudflare/Google DoH, dependency CVE checks query `api.osv.dev`, and cloud LLM providers send prompt context (headers, discovered URLs/forms, trimmed HTTP response excerpts) to your selected LLM API. Use **Ollama** if you require strictly air-gapped/local LLM inference. With threat intelligence enabled, product names and versions (never the target address) are sent to `services.nvd.nist.gov`, `api.osv.dev` and `www.cisa.gov`; responses are cached locally for 24 h.
6. **Docker + Strix Socket Privilege:** The default Strix override (`docker-compose.strix.yml`) mounts `/var/run/docker.sock` and runs as root, so a compromised scanner container means root on the host; Strix sandboxes also bind white-box source paths straight from the host, bypassing the scanner's `:ro` mount. Prefer `docker-compose.strix-dind.yml` (TLS `docker:dind`, non-root scanner, read-only mirrors). Caveats: the dind container itself must run `privileged` (far better than handing over the host socket, but not a hard boundary), the ~6 GB sandbox image is pulled again into dind's own store, and mirrored paths must not live under `/tmp` (dind mounts its own tmpfs there). When scanning services on your host from a Strix sandbox, target the Docker bridge IP (e.g., `http://172.17.0.1:3000`) in both modes.
7. **Banner-Based CVE Matching Is a Lead, Not a Verdict:** Threat-intelligence matches rely on advertised versions. Linux distributions backport security fixes without changing version strings, and servers can hide or fake banners, so every match is reported as *needs validation*. Without `NVD_API_KEY` the NVD API allows ~5 requests / 30 s, so each scan performs at most 6 NVD lookups spaced 6.5 s apart (cache hits are free).
8. **Scan History Is Local and Origin-Scoped:** History is a local SQLite file (directory 0700, file 0600) and is compared per target origin (`scheme://host:port`) and scan kind. Cancelled or failed scans are not recorded. For AI scans the LLM may choose different probes each run, so "fixed" there means *not seen again*, not *verified fixed*.
9. **Browser Sidecar Runs Chromium Without Its Internal Sandbox:** Docker's default seccomp profile blocks the namespace sandbox Chromium needs, so the `wss-browser` sidecar starts Chromium with `--no-sandbox` (`WSS_BROWSER_NO_SANDBOX=1`). Isolation is provided at container level instead: no mounted files, credentials or Docker socket, all Linux capabilities dropped, read-only root filesystem, `no-new-privileges`, memory/PID limits and a per-start shared key. When `docker-compose.browser.yml` is active (`WSS_BROWSER_SERVICE_URL=http://wss-browser:9230`), rendering is delegated to the isolated `wss-browser` sidecar (set `INSTALL_CHROMIUM=0` in `.env` if you do not need a fallback binary in the scanner container); native runs keep Chromium's own sandbox on.

---

## 🔒 Security Architecture

| Principle | Implementation |
|-----------|----------------|
| **Localhost-only binding** | `server.py` binds to `127.0.0.1:8765` by default (`0.0.0.0` only inside container) |
| **Mandatory ethics gate** | Active, AI, and Strix scans require explicit per-domain confirmation (`POST /api/active-confirm`); returns `403 ETIK_ONAY_YOK` otherwise |
| **Rate limiting & caps** | 1.5 s minimum delay between active requests, 60-request hard cap for discovery plus a separate, scope-locked 12-request budget for AI probes |
| **Local API protection** | No CORS headers, `Host` allowlist against DNS rebinding (`127.0.0.1`, `localhost`, `::1` + `WSS_ALLOWED_HOSTS`), per-launch session token (`X-WSS-Token`), cross-site `Origin`/`Sec-Fetch-Site` rejection, POST-only scan endpoints, static file allowlist (no source or `.git` exposure) |
| **AI probe guard (code-enforced)** | LLM-proposed probes must match the ethically confirmed target's exact origin (scheme + host + port); off-scope redirects are not followed; destructive SQL/OS commands, long sleeps/`BENCHMARK`, cloud-metadata endpoints and oversized payloads are rejected before sending (`safety_guard.py`) |
| **Secret masking before LLM calls** | Cookie values, `Authorization`, JWT payload/signature (header/`alg` kept), cloud/API keys, private keys, connection-string passwords and hardcoded secret literals are masked in every prompt sent to cloud or local LLMs — AI Red Team and SAST AI audit (`redaction.py`) |
| **Read-only probes** | No `INSERT`/`UPDATE`/`DELETE` payloads; SQLi/SSTI/XSS probes use benign markers |
| **Scope-locked real browser** | Opt-in headless Chromium reaches only the confirmed origin through a local proxy (http: `GET/HEAD/OPTIONS` only, 100-request budget, off-scope hosts and internal IPs rejected), browser DNS disabled, WebRTC UDP blocked, temporary profile; in Docker it runs in an isolated, capability-less, read-only sidecar |
| **Isolated Strix Docker (optional)** | `docker-compose.strix-dind.yml`: TLS-only `docker:dind` on `127.0.0.1:2376`, non-root scanner without the host socket, read-only source mirrors |
| **Zero-dependency core** | Core server, SAST, and active engines run on Python 3 stdlib (`urllib`, `socket`, `ssl`, `http.server`, `json`, `re`, `ast`); `cryptography` is only required for Vertex AI Service Account JWT auth |
| **Resource bounds** | SAST skips `node_modules`, `.git`, `.venv`, files >1 MB, and caps at 800 files per scan |

---

## 📁 Project Structure

```text
web-security-scanner/
├── server.py                  # Local HTTP server & API router (v2.2: headers, deep-scan, SAST, reachability, IaC, OOB, auth-matrix, schema, remediation, policy, active, AI, Strix, updater)
├── sast_engine.py             # 42-rule core SAST engine + two-pass verification + 8-ecosystem OSV CVE client + Reachability/IaC + PHP/Node remediators
├── deep_sast_engine.py        # Python AST analyzer, JS multi-line taint tracker, Shannon entropy & 150 extended rules (192 total)
├── reachability_engine.py     # SAST–SCA–DAST Reachability & Code-to-Endpoint route correlation (Flask, FastAPI, Django, Express, Next.js, Laravel, Symfony, Spring)
├── iac_cicd_auditor.py        # Zero-dep IaC, Dockerfile, Compose, Kubernetes & CI/CD static auditor + DAST port cross-correlation
├── oob_canary.py              # Self-hosted loopback HTTP & UDP DNS OOB canary listener (HMAC tokens, SQLite WAL hit store)
├── auth_matrix_engine.py      # Multi-role (Admin/User-A/User-B/Anon) BOLA/BFLA replay & stateful session jar
├── ai_app_security.py         # Target GenAI / LLM / RAG / MCP defensive active scanner (ai_app module)
├── api_schema_ws.py           # OpenAPI 3.x / Swagger / Postman parser, JS bundle extractor, RFC 6455 WebSocket CSWSH & SSE auditor (api_ws module)
├── auto_remediation.py        # Verified Auto-Remediation Loop (unified diff, Strix safety gate, AST check, SAST closure re-scan, SARIF fixes)
├── policy_checkpoint.py       # SQLite WAL module checkpoint/resume + Policy-as-Code (wss-policy.toml + wss-baseline.json)
├── active_scan_engine.py      # 18-module active scanner, adaptive WAF backoff, checkpoint/resume, correlation engine, rate limiter & ethical gate
├── browser_sim_engine.py      # Crawler, external JS DOM-XSS analyzer, form injector, clickjacking & session flow
├── business_logic_engine.py   # Numeric boundary manipulation, workflow bypass & race condition tester
├── js_cve_scanner.py          # Client-side JS library CVE scanner (RetireJS, Next.js Nov/Dec 2026, pnpm CVE-2026-145650, NPM/Node OpenVEX)
├── har_analyzer.py            # Offline passive HAR (HTTP Archive) security auditor (MCP / CLI)
├── report_exporter.py         # Bugcrowd VRT P1-P5, HackerOne, Executive Markdown & SARIF 2.1.0 with verified fixes
├── mcp_server.py              # Zero-dependency JSON-RPC 2.0 stdio MCP server v2.2.0 (10 tools: SAST, CVE, HAR, history, VRT, rules, reachability, IaC, remediation, policy)
├── updater.py                 # GitHub commit/tree blob SHA-1 version check & safe in-place updater
├── ai_connector.py            # Unified LLM client + JSON mode, deterministic repair, per-call telemetry (OpenAI-compatible, NVIDIA NIM build.nvidia.com, Anthropic, Azure OpenAI, AWS Bedrock, Vertex AI, Gemini, OpenRouter, Ollama)
├── json_utils.py              # Robust JSON extraction from LLM output (balanced scan + fence/trailing-comma/smart-quote repair)
├── ai_jobs.py                 # Background AI jobs: live event stream, cancel, steering notes, operator questions
├── scan_history.py            # Local scan history (SQLite): masked findings, stable fingerprints, new/fixed/persisting diff, retention
├── threat_intel.py            # Opt-in threat intel: version banners & JS libs -> NVD / OSV / CISA KEV (needs-validation findings)
├── security_assistant.py      # Read-only findings chat assistant (masked context, tool-less, prompt-injection safe)
├── headless_browser.py        # Opt-in real browser: headless Chromium + scope-locked proxy, SPA discovery, XSS execution proof
├── browser_service.py         # Isolated browser sidecar HTTP service (wss-browser container, keyed, 2 concurrent renders)
├── ai_orchestrator.py         # Evidence-verified 4-agent Red Team pipeline + 7-question triage gate & risk chains
├── safety_guard.py            # Code-enforced AI probe guard: exact-origin scope lock, ScopePolicy, SSRF IP guard & payload filter
├── redaction.py               # Secret & PII masking for every LLM prompt and report (cookies, Authorization, JWT, API keys, PII)
├── strix_engine.py            # Strix CLI subprocess manager (full CLI flag parity, live polling & report mapper)
├── index.html                 # Unified Single-Input Command Center & 8-tab diagnostic dashboard
├── js/app.js                  # Frontend controller, DoH client, mode detection & MD/JSON/HTML report exporter
├── css/style.css              # Dedicated production stylesheet & contrast/layout rules
├── css/tailwind.min.css       # Precompiled standalone Tailwind CSS (zero CDN dependency)
├── install.sh                 # One-command installer (--lite, --full, --docker-lite, --docker-full, --with-strix-dind, --with-browser)
├── Dockerfile                 # Multi-mode container build (ARG INSTALL_CHROMIUM=1, ARG INSTALL_STRIX=1)
├── docker-compose.yml         # Standard non-root container deployment
├── docker-compose.strix.yml   # Strix-enabled container override (mounts host docker.sock)
├── docker-compose.strix-dind.yml # Strix on isolated TLS docker:dind (no host socket, non-root scanner, read-only mirrors)
├── docker-compose.browser.yml # Optional isolated headless-Chromium sidecar (wss-browser)
├── Dockerfile.browser         # Browser sidecar image (chromium-headless-shell, non-root)
├── tests/                     # Stdlib unittest suite: mock LLM, local vulnerable fixture app, API security & E2E
└── requirements.txt           # Optional dependency (cryptography>=42.0.0 for Vertex AI Service Account JWT; installed in Docker image)
```

**Tests:** `python3 -m unittest discover -s tests -t .` (stdlib only; every server it starts binds to `127.0.0.1`).

**Local API Endpoints (`server.py`):**

All `/api/*` endpoints require the per-launch session token in an `X-WSS-Token` header (or `Authorization: Bearer`). The web UI receives it automatically; for `curl`/CI use the token printed at server start (`docker logs web-security-scanner`) or pin one with `WSS_API_TOKEN`. Requests with a non-loopback `Host` (DNS rebinding) or a cross-site `Origin` are rejected, and no CORS headers are sent.

- `GET  /api/status` — Server health & local mode detection (+ non-blocking `real_browser` capability)
- `GET  /healthz` — Token-free liveness probe (Docker `HEALTHCHECK`)
- `GET  /api/headers?url=` — Live HTTP response header proxy (bypasses browser CORS)
- `GET  /api/deep-scan?url=` — Deep passive scan (cookies, TLS, `robots.txt`, mixed content, tech fingerprint)
- `GET  /api/sast?path=` — Local directory SAST (192 rules incl. PHP `php2shell`, Node.js Oct/Dec 2026, Next.js Dec 15 2026, pnpm CVE-2026-145650 + Reachability & IaC summaries) + AST/taint + Google OSV dependency CVE scan
- `GET  /api/sast-dirs?q=` — Fuzzy directory autocomplete within workspace roots
- `POST /api/sast-ai` — 4-phase AI semantic source-code audit (`Recon → Hunt → Verify → Report`)
- `POST /api/reachability` — SAST-to-route reachability correlation & priority DAST targets (workspace-confined)
- `POST /api/oob/start`, `POST /api/oob/stop`, `GET /api/oob/hits` — Local loopback OOB HTTP/DNS canary listener & HMAC-signed callback log
- `POST /api/auth-matrix` — Ethics-gated multi-actor (`Admin`/`User-A`/`User-B`/`Anonymous`) BOLA/BFLA replay matrix
- `POST /api/schema-import` — OpenAPI 3.x / Swagger / Postman parser + producer-consumer chains + JS bundle route extraction
- `POST /api/iac-audit` — Workspace-confined CI/CD, Dockerfile, Compose & Kubernetes audit + DAST open-port cross-correlation
- `POST /api/remediate-verify` — Verified Auto-Remediation diff + AST/SAST closure proof + SARIF 2.1.0 `fixes` export
- `POST /api/policy-evaluate` — Policy-as-Code (`wss-policy.toml` + `wss-baseline.json` + CISA KEV) CI/CD gate evaluation
- `GET  /api/checkpoints` — List resumable SQLite WAL active scan checkpoints
- `POST /api/php-advisory-remediate` (alias `/api/php-remediate`) — Official [php.net/archive/2026.php](https://www.php.net/archive/2026.php) `Dockerfile`/`php.ini`/FPM remediation (`8.6.0`, `8.5.13`, `8.4.28`, `8.3.37`, `8.2.36`, dry-run by default; `"apply": true` to write; monitors Dec 17 2026 critical cycle)
- `POST /api/node-advisory-remediate` (alias `/api/node-remediate`) — Official Node.js 2026 `Dockerfile`/`.nvmrc`/`.node-version` remediation (`26.15.0`, `24.24.0`, `22.24.0`, dry-run by default; `"apply": true` to write)
- `GET  /api/update-check` & `POST /api/update-apply` — Compare local files against GitHub `main` (LF-normalized Git blob SHA-1) and apply updates (disable with `WSS_DISABLE_SELF_UPDATE=1`)
- `POST /api/active-confirm` — Per-domain ethical authorization gate
- `POST /api/active-scan?url=&modules=` — Rate-limited active vulnerability scan (POST-only; `GET` returns `405`)
- `POST /api/ai-test` — LLM provider connectivity test
- `POST /api/ai-json-test` — LLM JSON-mode compatibility check (clean / repaired / fixer-retry / parse-failed; useful for small local models)
- `POST /api/ai-scan` — Evidence-verified AI Red Team orchestration (`"async": true` returns a `job_id`; without it, legacy synchronous response)
- `GET  /api/ai-status?job=&since=` — Live AI job status: incremental thought-stream events, pending operator question, final result
- `POST /api/ai-cancel` — Cancel a running AI job (effective after the current step)
- `POST /api/ai-note` — Add an operator steering note (max 5 × 500 chars) for the next planning round
- `POST /api/ai-answer` — Answer a pending operator confirmation question
- `POST /api/ai-chat` — Read-only security assistant Q&A about the current scan (masked context, no actions)
- `GET  /api/ai-agent-prompts` — Default agent instructions + the locked-safety note (for the prompt editor)
- `GET  /api/history?target=&kind=&limit=` — Local scan history for a target (newest first)
- `GET  /api/history-scan?id=` — One stored scan with its masked findings
- `GET  /api/history-diff?id=&base=` — New / fixed (not seen) / persisting findings versus the previous (or a given) scan
- `POST /api/history-delete` — Delete one scan (`id`), a whole target (`target`) or everything (`"all": true`)

Threat intelligence is enabled per scan with `threat_intel=1` on `/api/active-scan` or `"threat_intel": true` inside `ai_config`. Environment: `WSS_HISTORY=0` disables history, `WSS_HISTORY_DB` overrides the database path (default `data/scan_history.sqlite3`; the Docker setup keeps it in the `wss_data` named volume), `WSS_HISTORY_RETENTION_DAYS` (default 30), `WSS_THREAT_INTEL=1` turns threat intel on by default, `NVD_API_KEY` raises the NVD rate limit.

Real Browser Mode is enabled per scan with `real_browser=1` on `/api/active-scan` or `"real_browser": true` inside `ai_config`. Environment: `WSS_REAL_BROWSER=1` turns it on by default, `WSS_CHROMIUM_PATH` points to a specific binary, `WSS_BROWSER_NO_SANDBOX=1` explicitly allows running without Chromium's sandbox (sidecar only), and `WSS_BROWSER_SERVICE_URL` + `WSS_BROWSER_SERVICE_TOKEN_FILE` delegate rendering to the isolated sidecar.
- `GET  /api/strix-capabilities` — Strix CLI & Docker sandbox readiness check
- `POST /api/strix-scan` — Start or `--resume` an autonomous Strix pentest
- `GET  /api/strix-status?scan_id=` — Live status, log tail, and finding count polling
- `GET  /api/strix-report?scan_id=` — Full Strix report (CVSS, CWE, PoC scripts, HTTP evidence)
- `GET  /api/strix-runs` & `GET /api/strix-past-runs` — Active and historical resumable Strix runs
- `POST /api/strix-cancel` & `POST /api/strix-update` — Terminate active scan or update Strix CLI

---

## 🏆 Built on Giants' Shoulders

| Project | Contribution | Integration & Coverage Rate | Integration in This Repo |
|---------|--------------|:---------------------------:|--------------------------|
| **[Strix](https://github.com/usestrix/strix)** | Autonomous multi-agent penetration testing & PoC validation | **%100**<br>*(Full CLI & Sandbox Parity)* | **100% CLI & Artifact Parity:** Managed via `strix_engine.py` subprocess + Docker sandbox; supports all CLI flags, `POSTMAN_API_KEY` / `PERPLEXITY_API_KEY` / `EXA_API_KEY`, 25+ finding fields (`cvss_breakdown`, `fix_pr_body`, `code_locations`), live `.state/agents.json` + SQLite `agents.db` topology, `coverage.json`, `findings.sarif` (SARIF 2.1.0), `vulnerabilities.csv`, and `penetration_test_report.md` |
| **[security-check](https://github.com/ersinkoc/security-check)** | OWASP-aligned SAST taxonomy, 7-language deep scanners & 4-phase AI code audit | **%100**<br>*(Full Pipeline Parity)* | **100% Pipeline & Artifact Parity:** 192 static/structural rules across 7 languages (Go, Rust, PHP, Java, C#, TS/JS, Python AST) + 8-ecosystem OSV CVE parsers (npm, PyPI, Go, Cargo, Composer, Gemfile, Maven, NuGet) + Git Diff (`sc-diff-report`) mode + 4-phase LLM code audit (`Recon → Hunt → Adversarial Verify → Report`) + 6-file output suite (`SECURITY-REPORT.md`, `architecture.md`, `coverage-ledger.md`, `dependency-audit.md`, `verified-findings.md`, `findings.json`) |
| **[Cloudflare Security Audit Skill](https://github.com/cloudflare/security-audit-skill)** | Evidence-first finding lifecycle & independent verification pass | **%100**<br>*(Full Lifecycle Parity)* | **100% Lifecycle & Coverage Parity:** Enforces the 4-state finding lifecycle (`Confirmed`, `Needs Validation`, `Hardening Notes`, `Rejected / Disproved`) across all engines so unverified heuristics never inflate threat counts, paired with a Unified Audit Coverage Ledger tracking every surface, trust boundary, evidence record, and coverage gap |
| **[Claude-Red](https://github.com/SnailSploit/Claude-Red)** | Offensive security skills, attack playbooks & context-aware red team methodologies | **~48% (Overall Repo)**<br>*(Web application, API & code audit surface)*<br>*(Hardware, RF, binary exploitation & internal AD excluded)* | **Web Application & Source Audit Parity:** Offensive methodologies across Web, API, Auth, Cloud, Container, CI/CD, Supply Chain, Cryptography, and AI Security integrated into deterministic engines and AI workflows: **4 active DAST modules** (`cors_active`, `jwt_oauth`, `graphql`, `hpp`), **compound attack chains**, **17 deep SAST rules** (AI prompt injection/SSRF, CI/CD pwn-request, unpinned actions, JWT/OAuth, K8s docker.sock), **Dependency Confusion auditor** (`.npmrc`/`pip.conf` + unclaimed namespace checks), **deep TLS Cipher/PFS/CRIME analysis**, and **dynamic Claude-Red micro-playbook priming** based on discovered attack surface. |
| **[Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)** | Disclosed-report attack patterns, VRT-aware triage, compound exploit chains, fail-closed scope policies, evidence hygiene & local MCP architecture | **~70% (Overall Repo)**<br>*(Web, API & SAST/DAST audit coverage)*<br>*(Mobile APK, internal Active Directory & C2 tradecraft deliberately out of scope)* | **Defensive Adaptation of Bug-Hunting Tradecraft (~70%):** Core web application, API, and audit methodologies curated from 681 HackerOne report patterns adapted into defensive deterministic engines: **7-Question Triage & Validation Gate** (`ai_orchestrator.py` & `report_exporter.py`), **Compound Exploit Chain Detection** (OAuth + Redirect ATO, CORS + Session Theft, SSRF + IMDSv1), **Bugcrowd VRT (P1–P5) & HackerOne Markdown Exporter** (`report_exporter.py`), **Offline Passive HAR Security Auditor** (`har_analyzer.py`), **Fail-Closed Scope Policy** (`ScopePolicy` with `scope.json` / `scope.md` parsing), **Comprehensive PII Sanitization** (emails, phones, SSNs, credit cards, national IDs, IBANs), and a Claude Code / Cursor / OpenClaw-compatible **Local Defensive MCP Server** (`mcp_server.py`). |
| **[PentAGI](https://github.com/vxcontrol/pentagi)** | Autonomous multi-agent pentest platform: agent supervision, flow control, memory, isolated browser & Docker | **88% (Applicable Scope)**<br>*(74% Overall Repo — 29 of 39 capabilities)*<br>*(6 points deliberately out of scope: GraphQL, multi-user/OAuth, TENANT_ID, microservice scaling, task-based image selection, exploitation toolset)* | **Patterns adapted, no code copied (MIT):** code-enforced probe scope/payload guards + LLM secret masking; JSON mode + deterministic repair + fixer retry, prioritized context, coverage matrix, per-agent telemetry, Claude/Azure/Bedrock connectors; background AI jobs with live stream, cancel, steering notes, operator *ask*, per-agent models and mentor; local scan history/diff + opt-in NVD/OSV/CISA KEV intel; read-only security assistant + editable prompts with safety locked in code; scope-locked headless-Chromium sidecar (SPA discovery + XSS execution proof) and Strix on isolated TLS `docker:dind`. Not done (the remaining 12%): semantic/embedding memory, knowledge graph, general web-search engines, Langfuse/metrics export. Breakdown below. |

<details>
<summary><b>PentAGI capability parity — 39-item breakdown</b></summary>

Each documented PentAGI capability scores 1 (equivalent), 0.5 (partial) or 0. Out-of-scope points are capabilities that conflict with this tool's design (single-user, local-only, zero-dependency, read-only probes).

| Area (items) | Score | Implemented here | Not implemented |
|---|:---:|---|---|
| Autonomous core (5) | 3.5 | Isolated sandbox, multi-agent flow and sub-agent delegation (Strix), read-only probe toolkit | *Out of scope:* per-task Docker image selection, exploitation tooling |
| Agent supervision & control (11) | 11 | Mentor after unproductive rounds, planning step, per-role limits, reflector / JSON fixer retry, operator ask, prioritized context, per-agent models, editable prompts with validation, chat assistant, flow control | — |
| Memory & knowledge (4) | 1.5 | Local scan history with new / fixed / persisting diff and AI probe log | Semantic memory, knowledge graph, embeddings |
| Intelligence & browser (2) | 1.5 | NVD / OSV / CISA KEV threat intel, Strix web search, isolated scope-locked browser with screenshots | General web-search engines |
| Reporting & UI (3) | 3 | Detailed reports, MD / JSON / HTML / SARIF / CSV export, web UI | — |
| Observability (3) | 1.5 | Agent / tool logs, built-in per-agent LLM telemetry | Langfuse export, `/metrics` (*out of scope:* Grafana stack) |
| API (4) | 3 | REST API, token-gated access, live event stream | *Out of scope:* GraphQL |
| LLM providers & testing (2) | 2 | 9 providers incl. NVIDIA NIM (`build.nvidia.com`), Claude, Azure & Bedrock; mock-LLM tests, JSON-mode health check | — |
| Platform (5) | 2 | Self-host / one-command install, Docker access without the host socket (TLS dind) | *Out of scope:* multi-user / OAuth, multi-tenancy, microservice scaling |
| **Total (39)** | **29** | **74% overall · 88% of the 33 applicable points** | 4 applicable points not done · 6 out of scope |

</details>

**Additional data sources:** [Google OSV](https://osv.dev/) (open-source vulnerability database), [Official PHP 2026 Security Advisories](https://www.php.net/archive/2026.php) (`CVE-2026-109618` / `CVE-2026-109619` / `CVE-2026-115560` & 2026 CVE remediation reference), [Official Node.js October 2026 Security Releases](https://nodejs.org/tr/blog/vulnerability/october-2026-security-releases) (`v26.12.1` / `v24.22.1` / `v22.23.4` — `CVE-2026-111497` Brotli RCE & 10 CVEs), [VibeCodedApps](https://app.melihkarasu.com) (design & deployment architecture).

---

## ⚖️ Legal & Ethical Use

**This tool is for authorized security testing only.**

1. **Scope:** Only scan domains, endpoints, and repositories that you own, operate, or have explicit written authorization to test.
2. **Active & AI modes send real HTTP probes.** Confirming the ethical declaration in the UI is mandatory and enforced server-side. Built-in rate limits reduce load but **do not substitute for legal permission**.
3. **Origin Accountability:** In Local and Docker modes, all outbound requests originate from your machine's IP address. You are solely responsible for compliance with applicable laws (including CFAA, Computer Misuse Act, TCK Art. 243–244, GDPR, and NIS2).
4. **No Warranty:** Provided "as is" under the MIT License without warranty of any kind. The author assumes no liability for misuse or damages.

**If you are unsure whether you have permission to scan a target — do not scan it.**

---

## 📄 License

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for full text.

---

Built with ☕ and 🔍 by [@melihkarasu](https://github.com/melihkarasu).
