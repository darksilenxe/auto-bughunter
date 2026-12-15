# Auto Bughunter (Authorized Security Testing)

[![E2E - Juice Shop Harness](https://github.com/darksilenxe/auto-bughunter/actions/workflows/e2e-juice-shop.yml/badge.svg)](https://github.com/darksilenxe/auto-bughunter/actions/workflows/e2e-juice-shop.yml)
[![QA - Container Builds](https://github.com/darksilenxe/auto-bughunter/actions/workflows/qa-container-builds.yml/badge.svg)](https://github.com/darksilenxe/auto-bughunter/actions/workflows/qa-container-builds.yml)

A Dockerized starter platform for **authorized** web application security assessments.

See the implementation roadmap: [ROADMAP.md](./ROADMAP.md)

OpenHack-inspired agent prompt references are available under
[`docs/openhack/`](./docs/openhack/) (imported from
[hadriansecurity/openhack](https://github.com/hadriansecurity/openhack)).

Agent responsibility SKILL files (scope, constraints, and handoffs) are tracked
under [`docs/skills/`](./docs/skills/), with
[`docs/skills/README.md`](./docs/skills/README.md) as the source of truth.

## Important Use Policy

This project is designed for defensive testing on systems you own or are explicitly authorized to test.
Do not scan third-party systems without written permission.

## System Requirements

### Standard build (no local LLM)

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| CPU | 2 cores | 4+ cores |
| RAM | 8 GB | 16 GB |
| Disk | 10 GB free | 20 GB free |
| Docker Engine | 24+ | latest |
| Docker Compose | v2.20+ | latest |

The standard build (`docker compose up --build`) starts the backend, frontend,
PostgreSQL (pgvector), Neo4j, headless Chromium, the ML triage service, and the
security-knowledge sidecar. No model downloads occur. AI features require an
external OpenAI-compatible API key (OpenAI, Anthropic, Gemini, or AWS Bedrock)
set in `.env`.

> **Docker Desktop on Windows/macOS:** the default VM is usually allocated 4–6 GB.
> Raise it to at least 8 GB in Docker Desktop → Settings → Resources before
> running the full stack, or some sidecars (Neo4j, Chromium) may OOM.

### With local LLM (Ollama profile)

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| CPU | 4 cores | 6–8 cores |
| RAM | 16 GB | 24–32 GB |
| Disk | 30 GB free | 50 GB free |
| Docker Engine | 24+ | latest |
| Docker Compose | v2.20+ | latest |

Enabling `--profile ollama` adds the Ollama sidecar and pulls the three default
models on first start:

| Model | Role | Approx. size |
|-------|------|-------------|
| `Huihui-Qwythos-9B` (9B) | Primary reasoning / triage | Varies by quantization |
| `codellama` (7B) | Orchestration planner | ~4 GB |
| `llama3.2:3b` | Fast JSON decisions | ~2 GB |

Total additional disk for model weights depends on the selected quantization
(one-time download, cached in the `ollama_data` Docker volume).

Ollama runs on **CPU by default** and requires roughly 4–6 GB of RAM per loaded
model. To avoid swapping, ensure you have enough free RAM for at least the two
heaviest models simultaneously (primary model + codellama). If RAM
is limited, set `AI_FAST_MODEL=` (empty) to skip the third model.

**GPU acceleration (optional):** Layer `docker-compose.gpu.yml` to pass an
NVIDIA GPU to Ollama for significantly faster inference (requires the NVIDIA
driver and [NVIDIA Container Toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/)).
AMD ROCm discrete GPUs are supported via the commented snippet at the top of
that file. See the [GPU acceleration](#gpu-acceleration-for-the-local-llm-optional)
section below for details.

## Outbound traffic encryption (HTTPS guard)

At startup, the backend validates every URL it has been configured to call
for **internal sidecars and third-party APIs** (AI providers, knowledge
service, agent learner, nuclei/zap wrappers, optional Burp / Metasploit
RPC, Chromium DevTools, XSSMap Ollama, etc.). The validator runs in
`backend/internal/secureurl` and enforces:

- HTTPS for any public-internet host (multi-label DNS or public IP).
- Plain HTTP is allowed only for loopback, RFC1918 / link-local IPs, and
  single-label hostnames (treated as docker-compose service names on a
  private overlay network — e.g. `http://ollama:11434`).
- Set `ALLOW_INSECURE_OUTBOUND_URLS=true` to bypass the guard (escape
  hatch for environments where another layer — e.g. a service mesh —
  already provides confidentiality).

The env vars covered today: `AI_API_BASE`, `AI_CODING_API_BASE`, `AI_FAST_API_BASE`,
`KNOWLEDGE_SERVICE_URL`, `AGENT_LEARNER_URL`, `ML_SERVICE_URL`,
`NUCLEI_SERVICE_URL`, `ZAP_SERVICE_URL`, `BURP_API_URL`, `MSF_RPC_URL`,
`CHROME_REMOTE_URL`, `XSSMAP_OLLAMA_URL`.

**Explicitly out of scope:** scan-target URLs supplied at request time,
OAST callback payloads, and any HTTP requests the scanner sends at the
target. Those must remain protocol-agnostic because the platform's
purpose is to probe arbitrary web targets — including HTTP-only ones —
and forcing HTTPS would break scanner coverage. Confidentiality of
scanner→target traffic is a property of the target, not of this tool.

## Stack

- Backend: Go API (`net/http`) with modular scanners
- Frontend: React + Vite (JavaScript)
- Headless browser checks: `chromedp` against a `chromium` sidecar over the DevTools protocol
- Containerization: Docker + Docker Compose, with heavy security tools split into per-tool sidecars (see [Architecture](#architecture))
- AI summary: OpenAI-compatible Chat Completions API
- Curated security knowledge retrieval sidecar for cited AppSec context

## Features

- Accuracy master plan: per-probe rollout of false-positive and
  false-negative controls is tracked in
  [`backend/internal/scanner/PHASE1_AUDIT.md`](backend/internal/scanner/PHASE1_AUDIT.md)
  (FP reduction — response-shape gate, reflection context, control
  baseline, pre-report verify),
  [`backend/internal/scanner/PHASE2_AUDIT.md`](backend/internal/scanner/PHASE2_AUDIT.md)
  (FN reduction — surface inventory, hidden-parameter discovery, gap
  detector), and
  [`backend/internal/scanner/PHASE3_AUDIT.md`](backend/internal/scanner/PHASE3_AUDIT.md)
  (typed evidence schema + oracle stamping). Per-scan metrics surface
  through `GET /api/automation/metrics` under the `Extra.*` keys —
  `surface*`, `paramDiscovery*`, `evidence*`, and `calibration*`
  (Phase 4 confidence calibration).
- Asynchronous scan jobs with multi-agent orchestration
- Automation ingestion hook: `POST /api/automation/program-sync` ingests
  program target lists (JSON feed/export), auto-upserts campaigns, and supports
  `campaignDispatchStrategy=oldest_last_run` for Wildfire-style oldest-data-first
  scheduling.
- PostgreSQL-backed scan persistence
- Optional Neo4j-backed attack-graph persistence for visualization replay
- Authenticated scan profiles (headers, cookies, basic auth, user-agent)
- Multi-agent architecture:
  - **Reconnaissance Agent**: DNS resolution, service discovery, tech stack probing
  - **JavaScript SAST Agent**: captures the in-scope JavaScript bundles a target ships and runs a static analysis pass over them. It (a) flags client-side weakness sinks (DOM XSS, `eval`/`new Function`, insecure `postMessage`, secrets in client storage, …), (b) detects genuine code defects/bugs in the JavaScript itself (assignment-in-condition, comparison against `NaN`, empty `catch` blocks, leftover `debugger` statements), and (c) extracts web-application routes referenced from the code. The discovered routes seed a faster, focused wordlist pass and the discovered weakness classes tailor which active probes run next. When the static pass finds no vulnerabilities, full-coverage scanning continues unchanged.
  - **Scanning Agent**: Core security checks (headers, cookies, TLS, headless browser)
  - **Wordlist Agent**: Directory, subdomain, and API endpoint fuzzing
  - **Analysis Agent**: Finding deduplication, severity-based ranking
  - **ML Triage Agent**: Deterministic risk scoring + exploitability estimation across all findings
  - **Attack Path Agent**: Cross-category correlation to infer likely multi-step attack chains
  - **False Positive Review Agent**: Confidence-based shortlist for analyst verification
  - **Remediation Planner Agent**: AI-assisted prioritized remediation sequence generation
  - **Reporting Agent**: Executive summaries, top-risk identification
  - **OpenHack Expert Agent**: routes each finding to the matching OpenHack expert prompt
    (injection, broken-access-control, …) embedded from [`docs/openhack/`](./docs/openhack/)
    and asks the configured AI model for root-cause-family due diligence. Works with
    local OpenAI-compatible models (e.g. Ollama) and external OpenAI / Anthropic /
    Gemini / Bedrock providers via the shared `ai.Client` plumbing; falls back to a
    deterministic OpenHack quality-gate annotation when no AI provider is configured.
  - **OpenHack Triage Agent**: runs the OpenHack finding-triage prompt on each
    candidate to re-rate severity, enforce evidence quality, and suppress
    `rejected`/`duplicate` candidates before reporting.
- Built-in checks:
  - **Passive & reconnaissance**
    - Security headers analysis
    - Cookie security flags
    - TLS/SSL configuration
    - Tech stack fingerprinting (headers + response body)
    - Runtime endpoint discovery (inline links, forms, SPA XHR interception)
    - Supplemental resource fetch (referenced CSS/JS/sub-page scanning)
    - Attack surface diff (cross-scan new/changed endpoint detection)
  - **Injection probes**
    - Reflected XSS (tech-aware payloads, optional WAF-bypass variants)
    - Stored XSS (write-then-read probe cycle)
    - DOM-based XSS (headless browser payload injection + sink monitoring)
    - SQL injection (error-based and time-based)
    - NoSQL injection (MongoDB-style operator payloads)
    - Server-side template injection (SSTI)
    - XXE injection (XML, RSS, Atom inputs)
    - Path traversal / local file inclusion
    - CRLF injection
    - OS command injection (OAST-callback detection)
  - **Logic, auth & access-control probes**
    - CORS misconfiguration
    - CSRF (token-forge + stripped-token)
    - Open redirect
    - HTTP request smuggling (CL.TE / TE.CL desync)
    - Cache poisoning (header-based)
    - HTTP parameter pollution
    - Forbidden path bypass (path manipulation, X-Rewrite-URL, HTTP verb override)
    - JWT security (alg:none, weak HMAC secret)
    - Password reset link poisoning
    - OAuth/OIDC flow abuse (state fixation, redirect-URI manipulation)
    - IDOR & horizontal privilege escalation (multi-role response diff)
    - Business logic diff (anonymous access, cross-role access, parameter tampering)
    - Race condition (concurrent request window)
    - Deserialization probes (Java/PHP/Python payload probes)
    - Host header injection (OAST-backed)
  - **Infrastructure & network**
    - SSRF via request headers (X-Forwarded-For/Host, etc. with OAST callback)
    - SSRF via body parameters (OAST callback)
    - Subdomain takeover (dangling CNAME / DNS fingerprint matching)
    - Virtual host discovery
  - **GraphQL**
    - GraphQL introspection exposure
    - GraphQL abuse (batching, depth limit, field exhaustion, alias overloading)
  - **JavaScript / client-side**
    - Secrets in JavaScript bundles (inline and fetched scripts)
    - JavaScript SAST (DOM sinks, eval/Function, insecure postMessage, client-side storage secrets, code defects, route extraction)
  - **Browser-based**
    - Headless browser crawl (form discovery, screenshot, XHR endpoint interception)
  - **Sensitive asset discovery**
    - Sensitive file exposure (`.git`, backups, config files, etc.)
    - **Wordlist-based enumeration**:
      - Common directories (admin, api, config, uploads, etc.)
      - Common subdomains (admin, api, staging, cdn, etc.)
      - Common API endpoints (/api/v1, /graphql, /.well-known/openid-configuration, etc.)
  - **Correlation & chaining**
    - Exploit chain analysis (auto-correlates findings into multi-step attack paths: CORS+XSS, SSRF cloud metadata, SQLi+IDOR, auth bypass, JWT confusion, subdomain takeover+XSS delivery, GraphQL+IDOR exfiltration, etc.)
    - Multi-step flow engine (custom attack sequence replay)
- Optional integrations behind feature flags:
  - Nuclei
  - OWASP ZAP Baseline
  - XSSMap (LLM-assisted XSS, requires `ALLOW_DESTRUCTIVE_CHECKS=true`)
  - ShuffleDNS
  - Certificate Transparency (crt.sh)
  - Amass (native Go passive discovery)
  - gau (passive historical URL discovery from Wayback/Common Crawl/…)
  - Arjun (hidden HTTP parameter discovery)
  - commix (OS command-injection detection, requires `ALLOW_DESTRUCTIVE_CHECKS=true`)
  - LinkFinder (endpoint discovery from JavaScript)
  - retire.js (JavaScript libraries with known vulnerabilities)
  - TruffleHog (secret detection in client-side JavaScript bundles)
  - Uncover (exposed-host discovery via Shodan/Censys/Fofa/…)
- Optional AI-generated executive summary for findings
- Offline AI reasoner (local analysis when no API available)

## Quick Start

1. Copy env file:

```bash
cp .env.example .env
```

2. Set your allowed targets, database settings, and optional AI/integration settings in `.env`.
   Ensure the password embedded in `DATABASE_URL` matches `POSTGRES_PASSWORD`.

3. Run:

```bash
docker compose up --build
```

Optional local LLM runtime + UI:

```bash
docker compose --profile ollama up --build
```

Then set in `.env`:

```bash
AI_API_BASE=http://ollama:11434/v1
AI_MODEL=llama3.1:8b
AI_API_KEY=
# Optional larger coding-focused model used by the orchestration planner
AI_CODING_MODEL=codellama
# Optional overrides (defaults to AI_API_BASE / AI_API_KEY when omitted)
AI_CODING_API_BASE=
AI_CODING_API_KEY=
# Optional small/fast model used for high-frequency low-stakes JSON calls
# (adaptive-probe step decisions, tool-call planning, reflect, command-template
# adaptation). Runs on its own concurrency lane so it cannot be starved by
# long-running planner calls. Defaults below use the bundled Ollama sidecar.
AI_FAST_MODEL=llama3.2:3b
AI_FAST_API_BASE=http://ollama:11434/v1
AI_FAST_API_KEY=
# Optional second local Ollama model pre-pulled on startup
OLLAMA_SECONDARY_MODEL=codellama
# Optional small/fast Ollama model pre-pulled on startup (paired with AI_FAST_MODEL above)
OLLAMA_FAST_MODEL=llama3.2:3b
```

4. Open:

- Frontend: http://localhost:3000
- Backend health: http://localhost:8080/api/health

## Kali / Linux performance tuning

The base `docker-compose.yml` declares **no** explicit CPU/RAM limits so it runs
anywhere, including the resource-constrained Docker Desktop VM on Windows and
macOS. On a native Linux host such as Kali, Docker can use the host CPU and RAM
directly, so you can let the platform work much harder. Two knobs control this:

1. **Container resource allowances** — apply the `docker-compose.kali.yml`
   override, which adds larger `deploy.resources` limits/reservations (and a
   bigger `/dev/shm` for headless Chromium) to the heavy services (`backend`,
   `chromium`, `ollama`, and the busier sidecars):

   ```bash
   docker compose -f docker-compose.yml -f docker-compose.kali.yml up --build
   # with the bundled local LLM:
   docker compose -f docker-compose.yml -f docker-compose.kali.yml \
     --profile ollama up --build
   ```

   Edit the numbers in `docker-compose.kali.yml` to match your machine — they
   target roughly an 8-CPU / 16 GB host.

   The bundled Neo4j service is intentionally pinned to a `512m` heap plus a
   `256m` page cache so it still boots cleanly under the Kali override's `1g`
   memory limit. If you change that limit, keep Neo4j's heap + page cache below
   the container cap with some headroom for the JVM itself.

2. **Workload concurrency** — raise the AI and scan parallelism in `.env`. A
   stronger Linux host can keep more LLM requests and scans in flight:

   ```bash
   # High-resource preset (8-CPU / 16 GB Kali workstation)
   AI_MAX_CONCURRENT_REQUESTS=4
   AI_MAX_CONCURRENT_REQUESTS_PRIMARY=4
   AI_MAX_CONCURRENT_REQUESTS_CODING=4
   AI_MAX_CONCURRENT_REQUESTS_FAST=8
   MAX_CONCURRENT_SCANS_PER_TARGET=2
   GLOBAL_SCAN_BUDGET=10
   ```

   **Low-resource fallback** (small Kali VM / laptop): keep the shipped defaults
   (`AI_MAX_CONCURRENT_REQUESTS=2`, `MAX_CONCURRENT_SCANS_PER_TARGET=1`,
   `GLOBAL_SCAN_BUDGET=5`), and drop the AI lanes to `1` if a single local Ollama
   instance is being overloaded.

To validate the impact, run a representative scan before and after and compare
completion time, how often steps hit `SCAN_TIMEOUT_SECONDS`, and container
memory pressure (`docker stats`).

### GPU acceleration for the local LLM (optional)

The bundled `ollama` service runs on CPU by default so it works on any machine.
On a host with a supported GPU you can hand the GPU to Ollama for much faster
local inference by layering the optional `docker-compose.gpu.yml` override. It
changes nothing unless you explicitly include it, so CPU-only users stay
unaffected:

```bash
docker compose -f docker-compose.yml -f docker-compose.gpu.yml \
  --profile ollama up --build
# combined with the Kali high-resource override:
docker compose -f docker-compose.yml -f docker-compose.kali.yml \
  -f docker-compose.gpu.yml --profile ollama up --build
```

The override ships an **NVIDIA** configuration (requires the NVIDIA driver and
the [NVIDIA Container Toolkit](https://docs.nvidia.com/datacenter/cloud-native/container-toolkit/);
verify with `docker run --rm --gpus all ubuntu nvidia-smi`). For **AMD/ROCm**
discrete GPUs, follow the commented ROCm device-mapping snippet at the top of
`docker-compose.gpu.yml`. **Integrated GPUs** (Intel iGPU / typical
laptop-integrated graphics) have no Ollama acceleration path — keep running
CPU-only and do not include this override.

## Local QA checks (matches CI)

Before opening a PR, run the same baseline checks as
`.github/workflows/qa.yml`:

```bash
cd ./backend
go vet ./...
go build ./...
go test ./...

go test ./internal/accuracybench/... ./cmd/accuracy-bench/...
go build -o /tmp/accuracy-bench ./cmd/accuracy-bench
/tmp/accuracy-bench \
  -corpus ./cmd/accuracy-bench/testdata/corpus \
  -actuals ./cmd/accuracy-bench/testdata/actuals \
  -baseline ./cmd/accuracy-bench/testdata/baseline/report.json \
  -delta-output-md /tmp/accuracy-delta.md \
  -fail-on-regression \
  -tolerance 0.02

go run ./cmd/replayharness \
  -input ../testing/replay/ai-planner-history.json \
  -baseline static \
  -candidate recorded \
  -min-candidate-match-rate 0.95 \
  -min-candidate-first-choice-rate 0.95 \
  -max-candidate-early-stops 0 \
  -require-candidate-not-worse

cd ../frontend
npm ci
npm run build
```

## Command-line interface

The backend now includes a small operator CLI under
`./backend/cmd/autobughunter`.
It is focused on tool readiness/updates plus ML dataset and inference
workflows, and acts as a thin client over the existing backend and ML service
HTTP contracts.

### Running it from source

Build or run it from the backend module:

```bash
cd ./backend
go build ./cmd/autobughunter
# or:
go run ./cmd/autobughunter --help
```

### Using it as a standalone binary

Yes — you can run it as a standalone command-line binary after building or
installing it. For example:

```bash
cd ./backend
mkdir -p ../bin
go build -o ../bin/autobughunter ./cmd/autobughunter
../bin/autobughunter help
```

Or install it into your Go bin directory:

```bash
cd ./backend
go install ./cmd/autobughunter
autobughunter help
```

The binary is standalone in the sense that it does not need the frontend, but
it is still a thin client:

- `scan start`
- `scan get`
- `scan run`
- `tools health`
- `tools updates`
- `ml dataset export`

require a reachable backend API.

- `ml score-findings`
- `ml attack-paths`
- `ml remediation-plan`
- `ml false-positive-candidates`

require a reachable ML service API.

So you can copy the binary anywhere and run it directly, as long as the target
backend and/or ML service URLs, auth, and network access are available.

The new `scan` commands make the standalone binary usable as a GUI-less,
automation-friendly scanner by submitting jobs directly to the backend API and,
for `scan run`, polling until a terminal status is reached.

### Supported commands

```text
autobughunter scan start
autobughunter scan get
autobughunter scan run
autobughunter tools health
autobughunter tools updates
autobughunter ml dataset export
autobughunter ml score-findings
autobughunter ml attack-paths
autobughunter ml remediation-plan
autobughunter ml false-positive-candidates
```

### Shared configuration

Flags are available per command, and these environment variables provide
defaults:

- `AUTOBUGHUNTER_BACKEND_URL` (default `http://localhost:8080`)
- `AUTOBUGHUNTER_ML_URL` (falls back to `ML_SERVICE_URL`, then defaults to `http://localhost:8090`)
- `AUTOBUGHUNTER_API_KEY` (falls back to `BOOTSTRAP_ADMIN_API_KEY`)
- `AUTOBUGHUNTER_WORKSPACE_ID`
- `AUTOBUGHUNTER_SIDECAR_AUTH_TOKEN` (falls back to `SIDECAR_AUTH_TOKEN`)

The backend-facing commands send `X-API-Key` and optional
`X-Workspace-ID`, matching the existing `/api/*` authentication model.
Direct ML-service commands send `Authorization: Bearer <token>` when a sidecar
token is configured.

For standalone scans, use either:

- `-target <url>` for simple CLI-driven runs
- `-input <request.json|->` to submit a full `ScanRequest` payload from a file
  or stdin

Common scan flags:

- `-idempotency-key`
- `-automation-mode`
- `-passive-only`
- `-aggressive-exploitation`
- `-human-paced`
- `-poll-interval` (scan run)
- `-wait-timeout` (scan run)

### Examples

Check tool readiness from a local stack:

```bash
cd ./backend
AUTOBUGHUNTER_API_KEY="$BOOTSTRAP_ADMIN_API_KEY" \
go run ./cmd/autobughunter tools health -format text
```

Run a simple GUI-less standalone scan and wait for completion:

```bash
AUTOBUGHUNTER_BACKEND_URL="http://localhost:8080" \
AUTOBUGHUNTER_API_KEY="$BOOTSTRAP_ADMIN_API_KEY" \
./bin/autobughunter scan run \
  -target "https://demo.owasp-juice.shop" \
  -automation-mode conservative \
  -passive-only \
  -format text
```

Run the embedded standalone utility directly from the Go main package and enable
the full scan toolset in one command:

```bash
cd ./backend
go run ./cmd/standalone scan run \
  -target "https://demo.owasp-juice.shop" \
  -full-scan \
  -allow-destructive \
  -use-ml-triage \
  -use-attack-paths \
  -use-false-positive-review \
  -use-remediation-planner \
  -format text
```

To force an active full-website scan even when the input request or defaults are
passive-only, replace `-full-scan` with `-force-full-scan`.

For a Go-only toolchain preset, replace `-full-scan` with `-all-go-tools`.
`-allow-destructive` is required for destructive native Go checks such as
Nikto and SQLMap, and for XSSMap when `-full-scan` or `-force-full-scan` is used.

Submit a richer automated scan request from JSON and fetch it later:

```bash
cat > /tmp/scan-request.json <<'EOF'
{
  "target": "https://demo.owasp-juice.shop",
  "options": {
    "automationMode": "conservative",
    "passiveOnly": true,
    "humanPaced": true
  }
}
EOF

AUTOBUGHUNTER_API_KEY="$BOOTSTRAP_ADMIN_API_KEY" \
./bin/autobughunter scan start -input /tmp/scan-request.json -format text

AUTOBUGHUNTER_API_KEY="$BOOTSTRAP_ADMIN_API_KEY" \
./bin/autobughunter scan get -id <scan-id> -format text
```

Check tool readiness with a previously built standalone binary:

```bash
AUTOBUGHUNTER_BACKEND_URL="http://localhost:8080" \
AUTOBUGHUNTER_API_KEY="$BOOTSTRAP_ADMIN_API_KEY" \
./bin/autobughunter tools health -format text
```

Fetch the sidecar-generated tool update report:

```bash
cd ./backend
AUTOBUGHUNTER_API_KEY="$BOOTSTRAP_ADMIN_API_KEY" \
go run ./cmd/autobughunter tools updates
```

Export a sanitized ML training dataset from the backend:

```bash
cd ./backend
AUTOBUGHUNTER_API_KEY="$BOOTSTRAP_ADMIN_API_KEY" \
go run ./cmd/autobughunter ml dataset export -limit 250 > /tmp/engagements.dataset.json
```

Call the backend directly from a standalone binary installed on your `PATH`:

```bash
AUTOBUGHUNTER_BACKEND_URL="https://backend.example.internal" \
AUTOBUGHUNTER_API_KEY="your-api-key" \
AUTOBUGHUNTER_WORKSPACE_ID="workspace-a" \
autobughunter ml dataset export -limit 100
```

Score findings by piping JSON directly to the ML service:

```bash
cat findings.json | \
  (cd ./backend && go run ./cmd/autobughunter \
    ml score-findings \
    -ml-base http://localhost:8090 \
    -sidecar-token "$SIDECAR_AUTH_TOKEN" \
    -input -)
```

Call the ML service directly with a standalone binary:

```bash
AUTOBUGHUNTER_ML_URL="http://localhost:8090" \
AUTOBUGHUNTER_SIDECAR_AUTH_TOKEN="$SIDECAR_AUTH_TOKEN" \
./bin/autobughunter ml score-findings -input findings.json
```

Generate attack paths or remediation guidance from a file containing either a
full request object or a bare findings array:

```bash
(cd ./backend && go run ./cmd/autobughunter \
  ml attack-paths -ml-base http://localhost:8090 -input ../findings.json)

(cd ./backend && go run ./cmd/autobughunter \
  ml remediation-plan -ml-base http://localhost:8090 -input ../findings.json -limit 3 -format text)
```

## Metasploit RPC customization

The Metasploit agent supports optional RPC module execution when `MSF_RPC_URL`
and `MSF_RPC_PASSWORD` are set.

- `MSF_RPC_ENABLE_LESS_SAFE_MODULES=true` enables extra high-risk exploit modules.
- `MSF_RPC_MODULE_TEMPLATE_FILE=/app/backend/templates/metasploit_rpc_modules.template.json`
  lets you load your own module list template.
- Use `backend/templates/metasploit_rpc_modules.template.json` as the starter template.
- Template placeholders are auto-expanded: `{{RHOSTS}}`, `{{RPORT}}`, `{{SSL}}`, `{{TARGETURI}}`.

## CVE reverse-engineering agent

The `cve_reverse_engineer` agent scans every finding produced during a scan
for CVE identifiers (retire.js `Identifiers.CVE`, nuclei `cve-*` template IDs,
Metasploit native-probe titles, or any other probe/integration that embeds a
`CVE-YYYY-NNNNN` string) and produces a root-cause write-up plus a proposed
proof-of-concept for each one it finds.

- Works without any AI provider configured: it still emits a finding grounded
  in the platform's small offline CVE knowledge base (`backend/internal/cve`)
  with known CVSS/CWE/reference data for the CVEs the native Metasploit probes
  already fingerprint (Log4Shell, Spring4Shell, Shellshock, ProxyLogon, etc.).
- When an AI provider is configured, it additionally asks the model to explain
  the vulnerability's root cause and attack vector and to propose a single,
  bounded, same-host HTTP PoC request.
- The proposed PoC request is always validated against `safety.ValidateOutboundURL`
  (SSRF protections) and the configured scan scope, and is rejected outright if
  it targets a different host than the scan target — regardless of the
  execution setting below.
- **PoC execution is opt-in.** Set `enableCvePocExecution: true` in the scan's
  options (`ScanOptions.EnableCVEPoCExecution`) to allow the agent to actually
  fire the validated PoC request against the live target and record the
  replay transcript as a `cve_poc` proof artifact. When unset (the default),
  the agent still reports the write-up and the proposed-but-unfired PoC as a
  reproduction step — no additional live requests are made.

## Architecture

The backend container is intentionally slim — it ships only the Go server
binary plus the Docker CLI. Each heavy security dependency runs in its own
Docker Compose sidecar:

| Sidecar service    | Image                              | What the backend uses it for                                                            |
| ------------------ | ---------------------------------- | --------------------------------------------------------------------------------------- |
| `zap`              | `zaproxy/zap-stable:2.17.0`        | OWASP ZAP daemon + `zap-baseline.py` passive scan                                       |
| `nuclei`           | `projectdiscovery/nuclei:v3.8.0`   | Nuclei templated vulnerability scanning                                                 |
| `chromium`         | `chromedp/headless-shell:latest`   | Headless browser crawl/screenshot via DevTools (9222)                                   |
| `projectdiscovery` | local build (see `sidecars/`)      | Shared suite: `subfinder` v2.13.0, `httpx` v1.9.0, `cloudlist` v1.4.0, `naabu` v2.5.0, `dnsx` v1.2.3, `shuffledns` v1.2.1, `katana` v1.5.0, `tlsx` v1.2.2, `cdncheck` v1.2.31, `asnmap` v1.1.1, `vulnx` v2.0.1 |
| `ffuf`             | `secsi/ffuf:2.1.0`                 | Web content fuzzing (consumes wordlist via the `shared_tmp` volume; also has read-only `/wordlists` from the kiterunner sidecar) |
| `gobuster`         | `ghcr.io/oj/gobuster`              | Directory brute-forcing (consumes wordlist via the `shared_tmp` volume; also has read-only `/wordlists` from the kiterunner sidecar) |
| `kiterunner`       | local build (see `sidecars/`)      | Assetnote `kr` API content discovery — pre-downloads every wordlist from `wordlists.assetnote.io` into the shared `assetnote_wordlists` volume on first start |
| `tool-updater`     | local build (see `sidecars/`)      | One-shot service that runs on every `docker compose up`: refreshes the `nuclei_templates` volume and queries GitHub Releases for every pinned tool, writing a JSON report consumed by `GET /api/tools/updates`. Re-run on demand via `docker compose run --rm tool-updater` |
| `sqlmap`           | `parrotsec/sqlmap`                 | SQL injection probing — keeps Python out of the backend image                           |
| `nikto`            | `ghcr.io/sullo/nikto`              | Web server scanner — keeps Perl out of the backend image                                |
| `wpscan`           | `wpscanteam/wpscan`                | WordPress scanner — keeps Ruby out of the backend image                                 |
| `xssmap`           | local build (see `sidecars/xssmap/`) | Third-party LLM-assisted XSS scanner ([XSSMap](https://github.com/Sh3llholic/XSSMap), GPL-3.0). Bundled as an external tool only — source is not vendored. Reuses the local `ollama` service via `XSSMAP_OLLAMA_URL`. Per-scan opt-in via `useXssMapIntegration` and gated by `ALLOW_DESTRUCTIVE_CHECKS=true`. |
| `agents`           | local build (see `agents/`)        | Autonomous agent learner (HTTP, port 8091)                                              |
| `ml-service`       | local build (see `ml-service/`)    | ML triage / classifier service (HTTP, port 8090)                                        |
| `security-knowledge` | local build (see `security-knowledge/`) | Retrieval-only security context service with curated citations (HTTP, port 8092)    |
| `neo4j`            | `neo4j:5.26.1`                     | Optional graph database storing attack-graph snapshots returned to the frontend (Bolt 7687 / HTTP 7474) |

The backend container is the **single orchestrator** of the stack: it is
the only service that holds the docker socket bind-mount, the only
service that issues `docker compose exec` into the CLI sidecars, and the
only service that issues HTTP calls to `agents` / `ml-service` /
`security-knowledge`. No sidecar talks to another sidecar.

Two integration paths:

1. **CLI tools (`nuclei`, `zap-baseline.py`)** — the backend image installs
   thin shim scripts under `/usr/local/bin` (see
   `backend/scripts/shims/`) that `exec docker compose exec -T <svc> <tool>
   "$@"` into the matching sidecar. The Go scanner's existing
   `exec.LookPath(...)` + stdout parsing keeps working unchanged.
2. **Headless Chromium** — the Go scanner attaches to the `chromium`
   sidecar over the DevTools protocol via `chromedp.NewRemoteAllocator`
   when `CHROME_REMOTE_URL` is set (defaults to
   `http://chromium:9222`).

### Docker socket requirement

**NEW: HTTP mode eliminates Docker socket requirement!**

The backend can communicate with tool sidecars in two modes:

#### 1. HTTP Mode (Recommended, No Docker Socket)

Set `USE_HTTP_TOOL_SERVICES=true` in `.env` to use HTTP wrapper services.
Tool sidecars (nuclei-service, etc.) expose HTTP endpoints that the backend
calls directly. This eliminates the need for Docker socket access entirely.

**Benefits:**
- No root-equivalent Docker socket access required
- Better security isolation between containers
- Works in Kubernetes and other orchestrators
- Easier to scale horizontally
- Container-orchestration agnostic

**Setup:**
```bash
# In .env
USE_HTTP_TOOL_SERVICES=true
```

When using HTTP mode, you can comment out the Docker socket mounts in
`docker-compose.yml` and remove docker-cli from the backend Dockerfile.

#### 2. Exec Mode (Legacy, Requires Docker Socket)

When `USE_HTTP_TOOL_SERVICES=false`, shim scripts call
`docker compose exec -T <svc> <tool>` into CLI tool sidecars. This requires
the backend container to have `/var/run/docker.sock` bind-mounted.

**This is effectively root-equivalent on the host** — fine for self-hosted
single-tenant scanner usage, but not appropriate for multi-tenant deployments.

To opt out entirely (disable both modes), set `SIDECAR_EXEC_DISABLE=1`. The
Go scanner will then report the standard `<tool>-binary-missing` finding for
any integration that was enabled but cannot find its tool, and the rest of
the scan will run unaffected.

#### Migration Path

The codebase supports both modes simultaneously for gradual migration:

1. **Phase 1 (current)**: Nuclei and ZAP HTTP wrapper services are available.
   `USE_HTTP_TOOL_SERVICES=true` uses HTTP mode for those integrations.

2. **Phase 2 (future)**: Additional HTTP wrappers will be added for other
   tools (zap, ffuf, gobuster, etc.) following the same pattern as
   `sidecars/nuclei-service/`.

3. **Phase 3 (future)**: Once all critical tools have HTTP wrappers, exec
   mode can be fully deprecated and Docker socket access removed.

## API

All `/api/*` endpoints require an API key. The key is matched against either the
bootstrap admin key (`BOOTSTRAP_ADMIN_API_KEY` from your `.env`) or any key
provisioned in persistent storage via `POST /api/admin/apikeys`. Requests
without a valid key receive `401 Unauthorized`.

### Authenticating requests

Supply the key using any one of the following (checked in this order):

- `X-API-Key: <key>` request header (recommended)
- `Authorization` request header using the `Bearer` scheme (the word `Bearer`,
  a space, then your key)
- `api_key=<key>` query-string parameter (handy for quick links; avoid where the
  URL may be logged)

Some endpoints also accept an optional `X-Workspace-ID` header to scope the
request to a workspace (defaults to `default`).

The backend listens on `PORT` (default `8080`), so the base URL is typically
`http://localhost:8080`.

### Accessing the API with `curl`

Export your key once, then reuse it:

```bash
export API_KEY="change-this-bootstrap-key"   # matches BOOTSTRAP_ADMIN_API_KEY
export API_BASE="http://localhost:8080"

# Health check (verifies the key works)
curl -s -H "X-API-Key: $API_KEY" "$API_BASE/api/health"

# Start a scan
curl -s -X POST "$API_BASE/api/scan" \
  -H "X-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"target":"https://example.com"}'

# Fetch a scan by id (Authorization header, Bearer-token form)
curl -s -H "Authorization: Bearer $API_KEY" "$API_BASE/api/scan/<scan-id>"

# List recent scans (query-parameter form)
curl -s "$API_BASE/api/scans?api_key=$API_KEY"
```

### `POST /api/scan`

Body:

```json
{
  "target": "https://example.com",
  "idempotencyKey": "scan-example-2026-04-09T14:00",
  "authProfile": {
    "loginUrl": "https://example.com/login",
    "username": "user@example.com",
    "password": "secret",
    "loginSteps": [
      {"action": "fill", "selector": "#email", "value": "{{username}}"},
      {"action": "fill", "selector": "#password", "value": "{{password}}"},
      {"action": "click", "selector": "button[type='submit']"},
      {"action": "wait", "waitMillis": 1200}
    ],
    "headers": {"Authorization": "Bearer ..."},
    "cookies": {"sessionid": "..."},
    "userAgent": "Mozilla/5.0",
    "basicAuthUsername": "scanner",
    "basicAuthPassword": "secret"
  },
  "authProfiles": [
    {
      "roleName": "admin",
      "priority": 1,
      "authProfile": {
        "cookies": {"sessionid": "..."}
      }
    }
  ],
  "programName": "Example Program",
  "programPolicyVersion": "2026-04-01",
  "disallowedTestTypes": ["sqlmap", "ffuf"],
  "programScopeProfile": {
    "includeHosts": ["example.com", "*.example.com"],
    "excludeHosts": ["admin.example.com"],
    "excludePaths": ["/logout", "/billing"],
    "programRules": ["No destructive testing"]
  },
  "options": {
    "useNucleiIntegration": false,
    "useZapBaselineIntegration": false,
    "useXssMapIntegration": false,
    "supplementalResourceUrls": [
      "https://docs.example-cdn.com/security.txt"
    ]
  }
}
```

`authProfile` is optional. Omit it, or send an empty object, to run an unauthenticated scan that only uses the target URL and scope/program data as provided.

### `GET /api/scan/{id}`

Returns job state and findings, including per-agent telemetry (`agentRuns`), structured decision data (`dashboard`, `nextActions`), ML recommendations (`modelRecommendations`), asset relationships (`assetLinks`), and an automated penetration test report (`automatedReport`) with findings/severities/how-found/commands-used.

### `GET /api/ml/engagements?limit=100`

Returns a sanitized, pseudonymized engagement dataset built from completed scans and related telemetry (including per-scan feedback outcomes) for offline/shadow ML training and evaluation.

### `POST /api/feedback`

Stores bug bounty outcome labels so prioritization can learn from accepted/rejected results.

```json
{
  "scanId": "scan-uuid",
  "findingId": "finding-id",
  "category": "headers",
  "title": "Missing security header",
  "programName": "Example Program",
  "outcome": "accepted",
  "payoutUsd": 150.0,
  "notes": "Accepted by triager"
}
```

### `POST /api/finding-verification`

Stores manual exploitability verification (`confirmed` / `rejected`) for a finding.

### `POST /api/suppressions`

Creates suppression/baseline rules (optional target scope, optional expiry) to hide accepted noise.

### `POST /api/automation/event`

Queues event-driven scans from CI/CD or asset discovery pipelines (`deploy`, `dependency_change`, `config_change`, `new_asset`).

Supports unattended ROI controls through scan options:

- `automationMode`: `safe` | `autonomous` | `aggressive`
- `minExpectedRoiUsd`: minimum expected ROI required for automated follow-up actions
- `dailyScanLimit` / `dailyRuntimeLimitMinutes` / `dailyProbeLimit`: hard daily workspace budgets

### `GET|POST|PUT|DELETE /api/automation/campaigns`

Persistent recurring campaign scheduler for unattended operation.

- `GET /api/automation/campaigns?activeOnly=true` lists campaigns for the caller workspace.
- `POST/PUT` upserts a campaign (`target`, `intervalMin`, optional auth/options/scope).
- `POST/PUT` also supports `scheduleType` (`interval|daily|weekly`), `scheduleValue`, `runWindow`, `blackoutWindows`, and `maxAttempts` for safer unattended dispatch.
- Active campaign upserts require `authorizationApproval` (`approvedBy`, `approverRole`, `approvedAt`, `signature`) plus at least one `authorizationEvidence` record (`type`, `label`, `uri` and/or `sha256`).
- `DELETE /api/automation/campaigns?id=<campaign-id>` deletes a campaign.

### `GET /api/automation/campaign-authorization-export?id=<campaign-id>`

Returns an immutable authorization evidence bundle for a campaign, including:

- signed approval metadata
- normalized evidence records
- `authorizationDigest` (stable SHA-256 digest over campaign authorization payload)
- `exportHash` (SHA-256 digest of the exported bundle)

### `GET|POST /api/automation/roi-overrides`

Stores per-workspace/per-program ROI overrides used by automation gating.

### `GET /api/automation/report`

Returns an executive automation report with scan trends, feedback quality metrics, ROI KPIs, and open automated ticket counts.

### `GET /api/automation/tickets`

Returns open auto-managed remediation tickets (optionally filtered by `?target=`).

### `GET /api/tools/health`

Returns scanner toolchain readiness (binary presence by category) to verify bug bounty execution coverage.

### `GET /api/admin/logs`

Downloads the most recent backend system logs as a plain-text attachment
(`Content-Disposition: attachment`). The server keeps the latest ~1 MiB of
standard-logger output in an in-memory ring buffer, so this returns recent
activity without requiring access to the container's stdout/stderr.

Requires an **admin** API key (`403 Forbidden` otherwise). Example:

```bash
# Save recent logs to a timestamped file
curl -s -OJ -H "X-API-Key: $API_KEY" "$API_BASE/api/admin/logs"

# Or stream them to your terminal
curl -s -H "X-API-Key: $API_KEY" "$API_BASE/api/admin/logs"
```

### Out-of-band (OAST) callback service

When `ENABLE_OAST=true`, the backend starts a second HTTP listener (default
port `9000`, configurable via `OAST_LISTEN_PORT`) that records inbound
interactions on `/<token>`. Set `OAST_PUBLIC_BASE_URL` to the externally
reachable URL of that listener (e.g. `http://oast.example.com:9000`) so
issued tokens have usable callback URLs.

The scanner uses these tokens to detect blind/out-of-band vulnerabilities
such as SSRF. Two OAST-driven SSRF probes are enabled by default whenever
OAST is configured:

- `oast-ssrf-headers` — injects the callback URL into 11 forwarding/origin
  headers (`X-Forwarded-For/Host`, `Forwarded`, `X-Original-URL`,
  `X-Rewrite-URL`, `X-Client-IP`, `X-Real-IP`, `Referer`,
  `X-HTTP-DestinationURL`, `CF-Connecting-IP`, `True-Client-IP`).
- `oast-ssrf-body-params` — POSTs the callback URL into common URL-bearing
  body fields (`url`, `callback`, `webhook`, `redirect`, `next`, `image`,
  `avatar`, `src`, …) using both `application/x-www-form-urlencoded` and
  `application/json` encodings against the target and runtime-discovered
  endpoints.

Findings include the captured interaction as evidence.

Two additional active probes run on every scan and do not require OAST:

- `active-xss-reflected` — injects an HTML-context marker into common
  reflective parameters (`q`, `search`, `query`, `s`, `keyword`, `name`,
  `title`, `msg`, …) across runtime-discovered endpoints and inspects
  the response body for unescaped reflection. Emits a single CWE-79
  finding.
- `active-sqli-error-based` — appends a single benign quote to common
  ID/lookup parameters and matches the response against stable database
  parser-error signatures (MySQL, PostgreSQL, MSSQL, Oracle, SQLite,
  JDBC/ODBC). Emits a single CWE-89 finding. No UNION/sleep/boolean
  payloads are sent.
- `subdomain-takeover` — for every concrete in-scope subdomain (from
  `scope.includeHosts` and runtime endpoint discovery, excluding the
  target host itself and wildcard patterns), GETs the host and matches
  the response body against a curated set of dangling-CNAME service
  fingerprints (AWS S3, GitHub Pages, Heroku, Shopify, Fastly, Surge,
  Tumblr, Bitbucket, Pantheon, Squarespace, Help Scout, Tilda,
  Unbounce). Emits a single CWE-1104 / OWASP A06 finding listing every
  confirmed unclaimed host.

When the request includes one or more `authProfiles` (role profiles), an
active **IDOR role-diff** probe (`idor-role-diff`) runs after the
per-role scans complete. It replays in-scope endpoints whose path
contains an opaque object identifier (numeric, UUID, or long hex) as
each identity (anonymous + baseline + each role) and emits a
CWE-639 / OWASP A01 finding when two identities receive equivalent
successful responses (matching status code and body length within 64
bytes). Anonymous-vs-authenticated parity is reported at high severity.

The following additional native probes run on every active (non
`passiveOnly`) scan. They reuse the in-scan HTTP client, honour scope and
outbound-safety validation, and are detection-oriented (no destructive or
persistent payloads):

- `sensitive-file-exposure` — requests well-known sensitive paths
  (`.git/HEAD`/`.git/config`, `.svn/entries`, `.hg/requires`, `.env`,
  `.DS_Store`, `composer.lock`, `WEB-INF/web.xml`, …) and confirms exposure
  via content signatures so HTML catch-all pages are not misreported.
- `crlf-injection` — injects encoded CR/LF sequences into the URL to attempt
  response-header splitting and confirms a planted marker header lands in the
  real response headers.
- `forbidden-bypass` — re-requests 401/403 resources with path mutations and
  override headers (`X-Original-URL`, `X-Rewrite-URL`,
  `X-Forwarded-For`/`-Host`, …) and flags any that yield a 2xx.
- `cache-poisoning` — reflects a unique canary through unkeyed request
  headers and reports when the canary is reflected on a cacheable response.
- `param-pollution` — sends duplicate query parameters (HPP) and flags
  server-side parsing differentials (status change or significant body
  delta).
- `vhost-discovery` — rotates the `Host` header against the same IP to
  surface distinct virtual hosts / internal apps.
- `graphql-abuse` — for discovered GraphQL endpoints, checks field-suggestion
  leakage, alias-based amplification, and query batching acceptance.
- `request-smuggling` — performs a detection-only CL.TE/TE.CL timing-desync
  test (self-timeout technique; never forwards a complete smuggled request
  that could poison another user's connection). Reported at reduced
  confidence and flagged for manual confirmation.

Client-side prototype-pollution sinks (`Object.prototype`/`__proto__`
assignment and unsafe deep-merge patterns) are detected statically by the
JavaScript SAST agent rather than via an active probe, to avoid persistent
server-side pollution affecting other users.

Admin API:

- `GET /api/oast/tokens[?scanId=...]` — list active tokens.
- `POST /api/oast/tokens` — issue a token. JSON body: `{"scanId":"...","label":"..."}` (both optional).
- `GET /api/oast/hits/{token}` — list recorded callbacks for a token.

OAST state is in-memory and per-token TTL'd (default 60 minutes); restart
the backend to clear all tokens. DNS-based interactions are intentionally
not handled here — only HTTP(S) callbacks to the listener are recorded.

## Reports

The reporting layer produces professional pen-test deliverables and bug-bounty
submissions in multiple formats. All endpoints are served under `/api/report/`.

| Endpoint | Description |
|----------|-------------|
| `GET /api/report/{scanId}` | Main report. Defaults to PDF for backward compatibility. |
| `GET /api/report/{scanId}?format=pdf\|md\|html\|json\|sarif\|csv&type=pentest\|executive\|compliance` | Format / report-type negotiation via query string. `sarif` emits a SARIF 2.1.0 document (GitHub code scanning / DefectDojo ingestion); `csv` emits a flat one-row-per-finding export for spreadsheets and issue trackers. |
| `POST /api/report/{scanId}` | Same as GET but accepts `ReportTemplateOptions` (company name, classification, contact, program handle, logo path, report type) in the JSON body for cover-page customization. Query-string parameters take precedence. |
| `GET /api/report/{scanId}/finding/{findingId}?format=md\|pdf\|json&platform=hackerone\|bugcrowd\|intigriti` | Single bug-bounty submission for one finding. Defaults to Markdown. The optional `platform` query adds a platform-specific submission banner. |
| `GET /api/report/{scanId}/bugbounty.zip?platform=hackerone\|bugcrowd\|intigriti` | Zip bundle containing one Markdown submission per finding plus a top-level `INDEX.md`. The optional `platform` query is forwarded to every submission file. |
| `GET /api/findings/duplicates?scanId={scanId}&threshold=0.6&priorLimit=50` | Deterministic duplicate detector: returns prior-scan findings that resemble the current scan's findings (similarity scored on category, CWE, normalized title, affected URL/host+path, and parameter). |

**Report types:**

- `pentest` (default): full pen-test deliverable with cover page, executive
  summary, scope & methodology, risk-rating methodology, findings grouped by
  severity (each with CVSS / CWE / OWASP / reproduction steps / impact /
  remediation / references), **Attack Paths** narratives chained from
  `Dashboard.TopAttackPaths`, **Remediation Priorities** ranked by severity-
  weighted impact reduction, **Per-Asset Rollup** pivoting findings by host,
  **What Changed Since Last Engagement** delta vs. the previous completed
  scan, **Visual Evidence** (inline screenshots harvested from the agent
  event stream), and an appendix listing tools, commands, audit trail,
  assets discovered, and the **Compliance Crosswalk** (PCI DSS / HIPAA /
  SOC 2 controls keyed off CWE/OWASP).
- `executive`: one-page summary intended for stakeholders, including the top
  remediation priorities and the trend vs. the previous engagement.
- `compliance`: focused PCI DSS v4.0 / HIPAA Security Rule / SOC 2 Common
  Criteria crosswalk. Empty cells indicate no deterministic mapping is
  available for the underlying CWE.

**Formats:**

`pdf` (default for `pentest`), `md` / `markdown`, `html`, `json`.

**Tamper-evident delivery:** every PDF, HTML, and Markdown report ends with a
SHA-256 hash of the canonical report data (the timestamp is excluded so the
same scan rendered twice produces the same hash). Reviewers can confirm two
deliverables came from the same underlying findings by comparing the hash.

### Sample bug-bounty submission

```markdown
# SQL injection in id parameter

## Summary

Error-based SQL injection detected.

## Vulnerability Details

- **Severity:** HIGH
- **CWE:** CWE-89
- **CVSS:** 9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)
- **Asset:** https://example.com/users
- **Affected Parameter:** id

## Steps to Reproduce

1. Identify the vulnerable parameter listed in the finding evidence.
2. Send an HTTP request that injects a SQL meta-character (e.g. `'`) into that parameter.
3. Observe a database error in the response or a content/timing difference vs. the baseline.
4. Confirm exploitability by extracting a known value (e.g. `' OR '1'='1`).

## Impact

An attacker can read, modify, or destroy database contents and may achieve
remote code execution depending on the database engine configuration.

## Suggested Remediation

Use parameterized queries (prepared statements) for all database interactions.

## References

- https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- https://cwe.mitre.org/data/definitions/89.html
- https://owasp.org/Top10/A03_2021-Injection/
```

## End-to-end test harness (OWASP Juice Shop)

A self-contained testing environment that brings up the full stack alongside
an authorized [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/)
target lives in [`testing/juice-shop/`](testing/juice-shop/README.md). It can
be used to validate that scanning, orchestration, and reporting are working
before pointing the platform at real targets.

```bash
cp testing/juice-shop/.env.juiceshop.example .env
docker compose \
  -f docker-compose.yml \
  -f testing/juice-shop/docker-compose.juiceshop.yml \
  up --build -d
./testing/juice-shop/scan.sh
```

## Planner offline replay harness

`backend/cmd/replayharness` replays recorded historical scans through a baseline
planner and a candidate planner and emits a JSON comparison report. It is
hermetic — no network or database — so it can be used in CI to score candidate
planning strategies against a baseline.

```bash
go run ./backend/cmd/replayharness \
  -input testing/replay/ai-planner-history.json \
  -baseline static \
  -candidate recorded \
  -min-candidate-match-rate 0.95 \
  -min-candidate-first-choice-rate 0.95 \
  -max-candidate-early-stops 0 \
  -require-candidate-not-worse \
  -output /tmp/replay-report.json
```

`history.json` is either a single object or an array of `replay.HistoricalRun`
objects (`scanId`, `target`, `availableAgents`, `runs[].agentName`, plus
optional `findings`, `metadata`, `options`, `scope`, `autonomyMemory`). The
`-baseline` and `-candidate` flags currently support `static` (registered agent
order) and `recorded` (oracle that follows the historical execution order).
The output report includes per-round planner decisions, per-run match rates,
aggregate `matchRate` / `firstChoiceMatchRate`, and a `delta` block summarising
candidate-minus-baseline improvement.

Optional gate flags make this CI-friendly:

- `-min-candidate-match-rate` (0..1 floor)
- `-min-candidate-first-choice-rate` (0..1 floor)
- `-max-candidate-early-stops` (integer ceiling)
- `-require-candidate-not-worse` (fails on baseline regression)

## Accuracy benchmark harness

`backend/cmd/accuracy-bench` is the ground-truth measurement pipeline for
scanner precision and recall. It grades a corpus of benchmark manifests
against actual scan output and emits per-category TP / FP / FN /
precision / recall / F1 plus the mean pre-report verification pass rate.

The corpus lives in `backend/cmd/accuracy-bench/testdata/corpus/`:

- Vulnerable training targets: `juice-shop`, `dvwa`, `webgoat`, `crapi`,
  `vampi`, `bwapp`.
- Negative controls (no known vulns; anchor the false-positive rate):
  `clean-spa`, `clean-json-api`.

Each `Manifest` lists:

- `expectedFindings` — vulnerabilities that must be reported (matched by
  normalized `category` + `endpoint` + optional `parameter` + optional
  `minSeverity`). A miss is counted as a false negative.
- `safeEndpoints` — endpoint+category pairs that must not be reported. A
  hit is a false positive.
- `allowedExtraCategories` — categories exempt from FP accounting.

A finding in a category with no expected entries and no matching
`safeEndpoints` is treated as "out of scope" for that target, so
introducing a new probe does not retroactively regress every historical
benchmark.

Typical usage:

```bash
go run ./backend/cmd/accuracy-bench \
    -corpus  backend/cmd/accuracy-bench/testdata/corpus \
    -actuals backend/cmd/accuracy-bench/testdata/actuals \
    -output-json out/report.json \
    -output-md   out/report.md
```

Baseline delta gating (used by the nightly workflow and by probe PRs):

```bash
go run ./backend/cmd/accuracy-bench \
    -corpus  backend/cmd/accuracy-bench/testdata/corpus \
    -actuals backend/cmd/accuracy-bench/testdata/actuals \
    -baseline path/to/previous-report.json \
    -delta-output-md out/delta.md \
    -fail-on-regression -tolerance 0.02
```

The `.github/workflows/qa-accuracy.yml` workflow runs nightly, builds the
CLI, grades the checked-in fixtures and uploads `report.json` +
`report.md` as artifacts. Real per-run actuals from ephemeral vulnerable
targets are a Phase 0 follow-up.

**Gate for probe PRs:** every change that touches an `active_*.go` or
`*_probe.go` file should attach an accuracy-bench delta report showing
that no category regressed beyond the tolerance vs the previous
baseline.

## Notes

- `authProfile` (headers/cookies/basic auth) is optional for scan creation.
- If AI environment variables are missing or provider calls fail, the backend uses an offline local AI reasoner that ranks findings and proposes remediation steps.
- For OpenAI default (`https://api.openai.com/v1`), set `AI_API_KEY`; for local OpenAI-compatible containers (for example Ollama), API key can be blank.

### Strix AI gateway

Strix is an optional OpenAI-compatible gateway for the backend's AI requests. Configure these variables in the backend's environment; the commented examples are also in `.env.example`.

| Variable | Purpose |
|---|---|
| `USE_STRIX_SERVICE` | Enables full Strix routing when `true` (default: `false`). The primary, coding, and fast AI lanes use Strix settings. |
| `USE_STRIX_DECISIONS_ONLY` | Enables decisions-only routing when `true` (default: `false`). Keeps the primary AI lane on `AI_*`, while allowing Strix to handle coding/planning and fast decision calls. |
| `STRIX_API_BASE` | Base URL of the Strix OpenAI-compatible API, commonly ending in `/v1`. Required to use the shared Strix endpoint for coding/fast lanes in decisions-only mode. |
| `STRIX_API_KEY` | Credential sent to the shared Strix endpoint. |
| `STRIX_MODEL` | Model identifier sent to the shared Strix endpoint. |
| `STRIX_CODING_API_BASE` | Optional endpoint override for the coding/planning lane. |
| `STRIX_CODING_API_KEY` | Optional credential override for the coding/planning endpoint. |
| `STRIX_CODING_MODEL` | Optional model override for the coding/planning lane. |
| `STRIX_FAST_API_BASE` | Optional endpoint override for the fast decision lane. |
| `STRIX_FAST_API_KEY` | Optional credential override for the fast endpoint. |
| `STRIX_FAST_MODEL` | Optional model override for the fast lane. |

Routing behavior:

- With both switches `false`, Strix variables are ignored and the backend uses its usual `AI_*` configuration.
- With `USE_STRIX_SERVICE=true`, Strix takes over all three AI lanes. Coding and fast lanes inherit the shared Strix endpoint, key, and model unless their `STRIX_CODING_*` or `STRIX_FAST_*` values override them. Missing shared Strix values fall back to the corresponding existing AI configuration.
- With `USE_STRIX_DECISIONS_ONLY=true`, the primary lane (including summaries and reporting) stays on `AI_*`. If a shared Strix endpoint is configured, coding and fast lanes use it only when their corresponding `AI_CODING_API_BASE` or `AI_FAST_API_BASE` is not set. Lane-specific `STRIX_*` endpoint overrides can be used to route either lane through Strix explicitly.
- If both switches are `true`, full Strix routing takes precedence.

This changes the AI provider used for backend decisions; it does not bypass the backend's target-scope enforcement or destructive-check gates. Strix lane selection and AI model selection are independent of scanner target authorization.

- Set `AI_CODING_MODEL` to route AI orchestration/planning calls to a larger coding-focused model while keeping summaries on `AI_MODEL`.
- Set `AI_FAST_MODEL` to route high-frequency low-stakes decisions (adaptive-probe step, tool-call planning, reflect, command-template adaptation) to a small/fast model on its own concurrency lane so the planner cannot starve them. With the bundled Ollama sidecar this defaults to `llama3.2:3b` (pre-pulled via `OLLAMA_FAST_MODEL`); point `AI_FAST_API_BASE` / `AI_FAST_API_KEY` elsewhere to use a hosted small model instead. Per-lane caps are tunable via `AI_MAX_CONCURRENT_REQUESTS_PRIMARY`, `AI_MAX_CONCURRENT_REQUESTS_CODING`, and `AI_MAX_CONCURRENT_REQUESTS_FAST` (all fall back to the legacy global `AI_MAX_CONCURRENT_REQUESTS`).
- ML dataset generation strips/masks sensitive values (tokens/cookies/password-like data) and pseudonymizes URL/host identifiers before export.
- Job records are stored in PostgreSQL table `scans`.
- Per-scan asset inventory is stored in `scan_assets` and run events are stored in `scan_events`.
- Model recommendation artifacts are persisted in `scans.model_recommendations`.
- Finding records include confidence, source attribution, structured evidence fields, drift status, business tags, and exploitability metadata.
- Scan scope supports host wildcard patterns (`*.example.com`) and out-of-scope path prefixes.
- Scan creation and scanner execution enforce per-scan scope (target, integration expansion, and wordlist probes).
- Proxy replay supports optional per-request scope validation via `scope` on `POST /api/proxy/replay`.
- Burp-style proxy suite (HTTP History · Repeater · Intruder) is available in the frontend at `/proxy` when `ENABLE_PROXY=true`. The intercepting listener (default `:8081`) captures plain HTTP fully and HTTPS via optional TLS interception when a CA is configured. Set `PROXY_CA_CERT_FILE`, `PROXY_CA_KEY_FILE`, and `PROXY_CA_AUTOGENERATE=true` to have the backend self-sign a CA on first boot; download it from `GET /api/proxy/ca-certificate` (or the Configure Browser tab) and install in your browser/OS trust store. The Intruder fuzzer is exposed via `POST /api/proxy/intruder` and substitutes a marker (default `§`) in the URL/headers/body for each payload (capped at 200 per attack).
- Routing scanner traffic through an upstream proxy is opt-in via `SCANNER_USE_PROXY=true`. By default `SCANNER_PROXY_URL` targets the bundled MITM proxy (`http://127.0.0.1:${PROXY_PORT}`) so every scanner probe shows up alongside browser traffic in the Network Graph and benefits from any session cookies captured while you browsed through the proxy; point `SCANNER_PROXY_URL` at an external proxy (e.g. `http://127.0.0.1:8080` for Burp or ZAP) to forward there instead. For HTTPS interception by a self-signed CA prefer `SCANNER_PROXY_CA_FILE=/path/to/ca.pem` over the blunt `SCANNER_PROXY_INSECURE_SKIP_VERIFY=true` escape hatch. The Nuclei integration automatically picks up the same proxy URL via `-proxy`. Per-scan overrides are also exposed on `ScanOptions` (`useProxy`, `proxyUrl`) for callers that want to toggle on a per-job basis. When `SCANNER_USE_PROXY` points at the bundled proxy, `RecordingTransport` is automatically skipped so the request isn't captured twice. The headless Chromium sidecar always routes through the bundled proxy (`--proxy-server`); it runs with `--ignore-certificate-errors` so that HTTPS page loads and screenshots still succeed when the proxy re-signs TLS traffic with its self-signed CA (otherwise the browser rejects the intercepted certificate and silently captures no screenshot).
- When a previous completed scan exists for the same target, the job includes a monitoring finding summarizing newly observed issues.
- Optional automatic rescans can be scheduled per target with `options.rescanIntervalMinutes`.
- Program scope profiles can be merged into per-scan scope automatically with `programScopeProfile`.
- Disallowed test types can be enforced at request time with `disallowedTestTypes`.
- Role-based authenticated coverage can be expanded with `authProfiles` (multiple role sessions).
- Scanner request pacing/retry controls are available via `options.maxRetries`, `options.backoffMillis`, and `options.requestDelayMillis`.
- Enable `options.humanPaced` (or the `-human-paced` CLI flag) to insert a randomised 1–2 minute pause between consecutive agent tool calls, matching the natural rhythm of a human pentester reviewing output before issuing the next command. This is useful when blending with manual testing sessions or avoiding rate-limit triggers on assessed targets.
- Scan creation supports idempotent deduplication via `idempotencyKey` field or `Idempotency-Key` HTTP header.
- Per-target rate limiting can be enforced with `options.targetRateLimitPerMinute`.
- Global concurrent scan budgeting can be configured via `GLOBAL_SCAN_BUDGET`.
- The number of simultaneous outbound LLM requests is bounded by `AI_MAX_CONCURRENT_REQUESTS` (default `2`). All AI-backed agents and the post-scan enrichment phase share a single AI client, so this caps how hard they collectively load the LLM backend — keep it low (1–2) for a single local Ollama instance and raise it for a high-throughput hosted API.
- Outbound probe and proxy targets are protected by SSRF safety checks (localhost/private/link-local/metadata IP blocks).
- Runtime surface expansion now mines in-scope endpoint hints from response/DOM artifacts (including JS/OpenAPI/GraphQL-style markers) to increase attack-surface coverage.
- Scanner includes safe context-aware parameter probing to surface high-signal reflection/error paths for targeted follow-up testing.
- Multi-role scan runs now include role-diff findings that highlight role-specific behavior for authorization/IDOR validation.
- Stateful headless crawling can traverse multiple in-scope pages using `options.crawlMaxPages` (bounded) to improve authenticated coverage stability checks.
- Per-target concurrency can be constrained via `MAX_CONCURRENT_SCANS_PER_TARGET` (global default) or `options.maxPerTargetConcurrency`.
- Feedback outcomes submitted to `POST /api/feedback` are used by ML prioritization to favor historically accepted issue patterns.
- Manual finding verification from `POST /api/finding-verification` is returned on findings as exploitability verification status.
- Suppression rules from `POST /api/suppressions` support baseline/noise reduction with expiry.
- Policy-as-code release gating is evaluated per scan and can auto-block progression based on severity thresholds.
- Ticket lifecycle is fully automated: medium/high fingerprints are upserted as open tickets and auto-resolved when findings disappear.
- Tool-readiness checks run automatically and flag missing required binaries or category coverage gaps for bug bounty success.
- CI/CD and discovery systems can trigger immediate event-driven scans through `POST /api/automation/event`.
- Executive KPI summaries are available from `GET /api/automation/report`.
- Proxy artifacts are redacted by default and retained according to `PROXY_RETENTION_HOURS`.
- Optional notification hooks can be configured with `SCAN_WEBHOOK_URL` and `SLACK_WEBHOOK_URL` for high-confidence drift findings.
- Policy gate thresholds are configurable via `POLICY_GATE_HIGH_BLOCK` and `POLICY_GATE_MEDIUM_BLOCK`.
- ShuffleDNS and Certificate Transparency discovery are available as optional integrations behind `ENABLE_SHUFFLEDNS_INTEGRATION` and `ENABLE_CERTIFICATE_TRANSPARENCY_INTEGRATION`.
- Native Go Amass discovery is available behind `ENABLE_AMASS_INTEGRATION`.
- FFUF and Gobuster directory-discovery integrations are available behind `ENABLE_FFUF_INTEGRATION` and `ENABLE_GOBUSTER_INTEGRATION`.
- Kiterunner API route-discovery integration is available behind `ENABLE_KITERUNNER_INTEGRATION` (uses the `kr` binary and curated Assetnote `.kite`/`.txt` route wordlists).
- Destructive/high-impact checks are disabled by default; set `ALLOW_DESTRUCTIVE_CHECKS=true` only for explicitly authorized programs.
- Auth secrets are used only at execution time; persisted job data stores auth metadata summary only.
- Scans execute agents in sequence: reconnaissance → JavaScript SAST → scanning → specialized security agents → wordlist → analysis → ML triage → attack path synthesis → false-positive review → remediation planning → reporting. Each agent enriches the findings pipeline.
- Autonomous orchestration is enabled by default (`ENABLE_AUTONOMOUS_ORCHESTRATION=true`): when an AI provider is configured, an AI planner picks the next agent to run after every step and may dynamically spawn additional agents (including repeating earlier stages) based on findings observed so far. The loop is bounded by `MAX_ORCHESTRATION_ROUNDS` (default `10`); when disabled or no AI key is set, the system falls back to the deterministic static pipeline above.
- ML agents can be controlled per deployment with `ENABLE_ML_TRIAGE_AGENT`, `ENABLE_ATTACK_PATH_AGENT`, `ENABLE_FALSE_POSITIVE_REVIEW_AGENT`, and `ENABLE_REMEDIATION_PLANNER_AGENT`.
- ML agents can also be toggled per scan request via scan `options` in the API or frontend form.
- If `ML_SERVICE_URL` is configured and reachable, ML scoring is delegated to the external service (`/v1/score-findings`, `/v1/attack-paths`, `/v1/remediation-plan`, `/v1/false-positive-candidates`) with automatic fallback to deterministic local logic.
- Set `ML_MODEL_PATH` (compose env) to enable ONNX-backed scoring in `ml-service`; if model loading or inference fails, the service automatically uses its heuristic scorer.
- Set `ML_SCORING_MODE` to control inference rollout safety: `blend` (default), `shadow` (serve deterministic output and log model deltas), or `heuristic` (force deterministic only).
- Use `ml-service/app/training_pipeline.py` to snapshot `/api/ml/engagements`, enforce quality/privacy gates, train and evaluate a candidate ONNX model, and update model registry/promotion artifacts.
- Scheduled retraining scaffold is provided in `.github/workflows/ml-training.yml` (expects `TRAINING_API_BASE` and optional `TRAINING_API_KEY` secrets).
- If `KNOWLEDGE_SERVICE_URL` is configured and reachable, the backend retrieves curated references (including PortSwigger/OWASP/CWE and optional HackTricks/PayloadsAllTheThings bulk imports) with source URLs and includes that context in AI summaries, next actions, and generated reports.
- `security-knowledge` supports optional full-catalog expansion for HackTricks and PayloadsAllTheThings at image build time (`KNOWLEDGE_EXPAND_IMPORTS`, default `true`) plus optional full-text mirroring (`KNOWLEDGE_ALLOW_FULL_TEXT`, default `true`); disable either for hermetic/offline builds.
- Wordlist agent discovers endpoints by HTTP status code (200-399 range) with concurrent checking (5 parallel requests by default).
- Wordlists include embedded defaults + optional external sources (SecLists, Kiterunner) with local caching.
- External wordlist sources are downloaded on-demand, cached for 24 hours, and fall back to embedded defaults if unavailable.
- Control external wordlist sources via `ENABLE_SECLISTS_WORDLISTS` and `ENABLE_KITERUNNER_WORDLISTS` environment variables (both default to true).
