# JSIntel — JavaScript Intelligence Engine

> A local, CLI-first JavaScript Intelligence Engine for bug hunters and penetration testers.

**Not a scanner. Not a SaaS product. Not an AI bug finder.**
A local recon brain that analyzes JavaScript deeply and tells you where to look.

---

## Table of Contents

- [What It Does](#what-it-does)
- [Requirements](#requirements)
- [Installation](#installation)
  - [Linux](#linux)
  - [macOS](#macos)
  - [Windows](#windows)
- [Quick Start](#quick-start)
- [CLI Reference](#cli-reference)
  - [scan](#scan)
  - [findings](#findings)
  - [export](#export)
  - [stats](#stats)
  - [dashboard](#dashboard)
  - [clear](#clear)
- [Dashboard](#dashboard-1)
  - [Main Page](#main-page)
  - [Scanning URLs](#scanning-urls)
  - [Uploading a TXT File](#uploading-a-txt-file)
  - [Scan Detail Page](#scan-detail-page)
  - [Attack Surface Grouping](#attack-surface-grouping)
  - [Finding Detail Page](#finding-detail-page)
  - [Deleting Data](#deleting-data)
  - [Exporting Data](#exporting-data)
- [Detection Engine](#detection-engine)
  - [10 Built-in Detectors](#10-built-in-detectors)
  - [Detector Details](#detector-details)
  - [Source Map Exploitation](#source-map-exploitation)
  - [Hash-Based Change Detection](#hash-based-change-detection)
  - [Risk Scoring](#risk-scoring)
  - [Deduplication](#deduplication)
- [Configuration](#configuration)
- [Data Storage](#data-storage)
- [Real-World Workflows](#real-world-workflows)
- [Testing](#testing)
- [Project Structure](#project-structure)
- [Privacy & Security](#privacy--security)
- [Troubleshooting](#troubleshooting)
- [License](#license)

---

## What It Does

You give it JavaScript URLs. It downloads, normalizes, and analyzes them through **10 detection engines**. It extracts:

| Category | What It Finds |
|---|---|
| **Endpoints** | API routes, admin panels, internal URLs, staging/dev, S3 buckets, Firebase, Swagger/OpenAPI |
| **Secrets** | AWS keys, API tokens, JWTs, Stripe keys, passwords, DB strings, OAuth credentials |
| **Dangerous Sinks** | `eval()`, `innerHTML`, `document.write()`, prototype pollution, `postMessage` |
| **Sensitive Keywords** | Admin references, role checks, business logic, CORS config, feature flags |
| **GraphQL** | Endpoints, introspection, named queries/mutations |
| **WebSocket** | `ws://` URLs, Socket.io, WebSocket constructors |
| **Debug Info** | Debug flags, source maps, `.env` references, TODO/FIXME comments |
| **Frameworks** | React/Angular/Next.js routes, webpack chunks, dynamic imports |
| **Auth** | JWT client-side handling, OAuth redirect URIs, hardcoded tokens, API versioning |
| **Hidden Strings** | Template literals, config objects, `window.__CONFIG__`, destructured secrets |

Every finding includes:
- **Risk Score** (1-10) — intelligent scoring based on category, context, and keywords
- **Risk Label** — Critical / High / Medium / Low / Info
- **Manual Test Suggestion** — exactly what to test and why
- **Code Context** — surrounding lines from the source for quick review
- **Source URL** — which JS file it came from
- **Line Number** — exact location in the source

---

## Requirements

- **Python 3.10 or higher** (3.11 and 3.12 also supported)
- **pip** (Python package manager)
- **Internet connection** (only for downloading JS files during scans)

---

## Installation

### Linux

```bash
# 1. Make sure Python 3.10+ is installed
python3 --version
# If not installed:
# Ubuntu/Debian: sudo apt install python3 python3-pip python3-venv
# Fedora/RHEL:   sudo dnf install python3 python3-pip
# Arch:          sudo pacman -S python python-pip

# 2. (Recommended) Create a virtual environment
python3 -m venv ~/.venvs/jsintel
source ~/.venvs/jsintel/bin/activate

# 3. Clone/download the project
git clone <your-repo-url> jsintel
cd jsintel

# 4. Install in development mode
pip install -e ".[dev]"

# 5. Verify installation
jsintel --version
```

### macOS

```bash
# 1. Make sure Python 3.10+ is installed
python3 --version
# If not installed, use Homebrew:
# brew install python@3.12

# 2. (Recommended) Create a virtual environment
python3 -m venv ~/.venvs/jsintel
source ~/.venvs/jsintel/bin/activate

# 3. Clone/download the project
git clone <your-repo-url> jsintel
cd jsintel

# 4. Install
pip install -e ".[dev]"

# 5. Verify
jsintel --version
```

### Windows

```powershell
# 1. Make sure Python 3.10+ is installed
python --version
# If not installed, download from https://python.org
# During install, CHECK "Add Python to PATH"

# 2. (Recommended) Create a virtual environment
python -m venv C:\tools\jsintel-venv
C:\tools\jsintel-venv\Scripts\Activate.ps1

# 3. Navigate to the project directory
cd C:\path\to\jsintel

# 4. Install
pip install -e ".[dev]"

# 5. Verify
jsintel --version
```

### Using Without Virtual Environment

If you don't want to create a virtual environment, just run the install directly:

```bash
cd jsintel
pip install -e .
```

> **Note**: The `.[dev]` variant installs test dependencies (pytest). If you only want to use JSIntel without running tests, use `pip install -e .` instead.

---

## Quick Start

```bash
# Scan a single JS file
jsintel scan https://example.com/app.js

# Scan multiple URLs at once
jsintel scan https://example.com/app.js https://cdn.example.com/vendor.js

# Scan from a file containing URLs (one per line)
jsintel scan --file urls.txt

# Pipe from recon tools (gau, wayback, etc.)
echo "https://example.com/app.js" | jsintel scan --stdin
gau example.com | grep "\.js$" | jsintel scan --stdin
cat js_urls.txt | jsintel scan --stdin

# Show only high+ risk findings
jsintel scan https://example.com/app.js --risk-min 7

# Output as JSON
jsintel scan https://example.com/app.js --format json

# Launch the web dashboard
jsintel dashboard
```

---

## CLI Reference

### `scan`

Scan JavaScript files for intelligence findings.

```
jsintel scan [URLS...] [OPTIONS]
```

**Arguments:**

| Argument | Description |
|---|---|
| `URLS` | One or more JS URLs to scan (space-separated) |

**Options:**

| Flag | Short | Default | Description |
|---|---|---|---|
| `--file` | `-f` | — | Path to a `.txt` file containing URLs (one per line). Lines starting with `#` are ignored. |
| `--stdin` | `-s` | false | Read URLs from standard input. Enables piping from tools like `gau`, `wayback`, `httpx`. |
| `--concurrency` | `-c` | 10 | Maximum concurrent HTTP downloads. Increase for faster scanning on good connections. |
| `--timeout` | `-t` | 30 | HTTP timeout per request in seconds. Increase for slow servers. |
| `--format` | `-o` | table | Output format: `table` (rich terminal table), `json` (machine-readable), `csv` (spreadsheet). |
| `--risk-min` | `-r` | 1 | Minimum risk score to display (1-10). Set to `7` to only see high/critical findings. |

**Examples:**

```bash
# Scan a single URL
jsintel scan https://target.com/js/app.bundle.js

# Scan multiple URLs
jsintel scan https://target.com/app.js https://target.com/vendor.js https://target.com/config.js

# Scan from a file
jsintel scan -f targets.txt

# Pipe from gau (recon tool)
gau target.com | grep "\.js$" | sort -u | jsintel scan --stdin

# Pipe from waybackurls
waybackurls target.com | grep "\.js$" | jsintel scan -s

# Fast scan with high concurrency, only critical findings
jsintel scan -f targets.txt -c 20 -r 9

# Output as JSON for further processing
jsintel scan https://target.com/app.js -o json > results.json

# Output as CSV
jsintel scan https://target.com/app.js -o csv > results.csv
```

**URL File Format** (`urls.txt`):
```
# Ignore lines starting with #
https://target.com/js/app.js
https://target.com/js/vendor.js
https://cdn.target.com/main.bundle.js
# You can add comments between URLs
https://target.com/js/config.js
```

**Exit Codes:**

| Code | Meaning |
|---|---|
| `0` | Success — no high/critical findings |
| `1` | Error — network failure, invalid config, etc. |
| `2` | High or critical findings detected — useful for CI/CD pipelines |

---

### `findings`

Query and display stored findings from previous scans.

```
jsintel findings [OPTIONS]
```

**Options:**

| Flag | Short | Default | Description |
|---|---|---|---|
| `--scan` | `-s` | — | Filter by scan ID (shown in scan output and dashboard) |
| `--category` | `-c` | — | Filter by category: `endpoint`, `secret`, `dangerous_sink`, `sensitive_keyword`, `graphql`, `websocket`, `debug_info`, `feature_flag`, `internal_url`, `admin_reference`, `framework`, `auth` |
| `--risk-min` | `-r` | 1 | Minimum risk score (1-10) |
| `--format` | `-o` | table | Output format: `table`, `json`, `csv` |
| `--limit` | `-l` | 100 | Max number of findings to display |

**Examples:**

```bash
# Show all stored findings
jsintel findings

# Show only secrets
jsintel findings --category secret

# Show only critical findings
jsintel findings --risk-min 9

# Show findings from a specific scan as JSON
jsintel findings --scan abc123def456 --format json

# Show top 20 auth-related findings
jsintel findings -c auth -l 20
```

---

### `export`

Export findings to a file (JSON or CSV).

```
jsintel export --output FILE [OPTIONS]
```

**Options:**

| Flag | Short | Default | Description |
|---|---|---|---|
| `--output` | `-o` | (required) | Output file path |
| `--format` | `-f` | json | Export format: `json` or `csv` |
| `--scan` | `-s` | — | Filter by scan ID |
| `--risk-min` | `-r` | 1 | Minimum risk score |

**Examples:**

```bash
# Export all findings as JSON
jsintel export -o findings.json

# Export as CSV for spreadsheet analysis
jsintel export -o findings.csv -f csv

# Export only high+ risk findings from a specific scan
jsintel export -o critical.json -s abc123 -r 7
```

---

### `stats`

Show aggregate statistics across all scans.

```
jsintel stats
```

Displays:
- Total scans, JS files downloaded, and findings discovered
- Breakdown by category (endpoint, secret, auth, etc.)
- Breakdown by risk level (critical, high, medium, low, info)

---

### `dashboard`

Launch the local web dashboard in your browser.

```
jsintel dashboard [OPTIONS]
```

**Options:**

| Flag | Short | Default | Description |
|---|---|---|---|
| `--host` | — | 127.0.0.1 | Dashboard host. Keep as `127.0.0.1` for local-only access. |
| `--port` | `-p` | 8337 | Dashboard port number |

**Examples:**

```bash
# Launch on default port
jsintel dashboard

# Launch on a custom port
jsintel dashboard -p 9090

# Access from other machines on your network (use cautiously)
jsintel dashboard --host 0.0.0.0 -p 8337
```

After launching, open your browser to `http://127.0.0.1:8337`.

---

### `clear`

Delete all stored data (scans, JS files, findings).

```
jsintel clear [OPTIONS]
```

**Options:**

| Flag | Short | Default | Description |
|---|---|---|---|
| `--yes` | `-y` | false | Skip the confirmation prompt |

**Examples:**

```bash
# Interactive (will ask for confirmation)
jsintel clear

# Skip confirmation (useful in scripts)
jsintel clear --yes
```

---

### Global Options

| Flag | Short | Description |
|---|---|---|
| `--version` | `-V` | Show JSIntel version and exit |
| `--help` | — | Show help for any command |

```bash
jsintel --version
jsintel scan --help
jsintel findings --help
```

---

## Dashboard

The dashboard is a dark-themed local web interface for visual review. Launch it with `jsintel dashboard`.

### Main Page

The main page (`/`) shows:
- **Stat Cards** — total scans, total findings, total JS files, critical count
- **Risk Distribution Chart** — bar chart showing critical/high/medium/low/info counts
- **Category Breakdown** — pill tags for each finding category with counts
- **Scan Input** — textarea to paste URLs directly
- **File Upload** — drag-and-drop zone for `.txt` files
- **Recent Scans Table** — all scans with status, URL count, findings, and delete action

### Scanning URLs

1. Paste one or more JS URLs into the textarea (one per line)
2. Lines starting with `#` are treated as comments and ignored
3. Click **Scan URLs**
4. A progress bar shows scan status
5. The page reloads automatically when the scan completes

### Uploading a TXT File

1. Prepare a `.txt` file with one URL per line
2. Either drag the file onto the upload zone, or click it to browse
3. The file is uploaded and scanned automatically
4. **Supports 3000+ URLs** — files are processed in chunks to avoid memory issues

### Scan Detail Page

Click any scan in the table to see its detail page (`/scan/<id>`):
- **Risk Distribution** — bar chart for this scan's findings
- **Category Breakdown** — which detector categories fired
- **Attack Surface by Source** — findings grouped by JS file (see below)
- **Scanned URLs** — collapsible list of all URLs in this scan
- **JS Files Analyzed** — collapsible list of downloaded files with sizes
- **Findings Table** — searchable, filterable table of all findings
  - **Search** — type to filter by any text (value, category, source URL)
  - **Category Filter** — dropdown to filter by finding category
  - **Risk Filter** — dropdown to filter by risk level
  - **Clear Filters** — reset all filters at once
  - Click any row to see the full finding detail

### Attack Surface Grouping

The scan detail page includes an **"Attack Surface by Source"** table that groups findings by their source JS file. For each file it shows:
- Source URL
- Total finding count
- Number of critical findings
- Number of high findings
- Category tags (which detector types fired for that file)

This is sorted by risk severity — files with the most critical/high findings appear first. This helps you prioritize which JS files to investigate manually.

### Finding Detail Page

Click any finding row to see its full detail page (`/finding/<id>`):
- **Risk badge** with score and label
- **Category tag**
- **Full value** (the extracted endpoint, secret, pattern, etc.) with copy button
- **Code Context tab** — surrounding source code with the finding highlighted
- **Details tab** — detector name, line number, risk score, timestamps, IDs
- **Source File** — the JS URL it was extracted from, with copy button
- **Manual Test Suggestion** — what to test and how
- **Risk Assessment** — explanation of why this finding matters

### Deleting Data

- **Delete a single scan**: Click the trash icon on any scan row, or the "Delete" button on the scan detail page. This deletes the scan and all its associated findings and JS files.
- **Clear all data**: Click the "Clear All" button in the header navigation. This deletes everything — all scans, JS files, and findings.
- Both actions require confirmation before proceeding.

### Exporting Data

- **JSON**: Click the "JSON" button in the header to download all findings as JSON
- **CSV**: Click the "CSV" button in the header to download all findings as CSV

---

## Detection Engine

### 10 Built-in Detectors

JSIntel's scan pipeline: **Download → Normalize → Source Map → Detect → Score → Deduplicate → Store**

| # | Detector | Category | Base Risk |
|---|---|---|---|
| 1 | String Extractor | endpoint / secret / debug | 4-8 |
| 2 | Endpoints | endpoint | 3-8 |
| 3 | Secrets | secret | 7-10 |
| 4 | Dangerous Sinks | dangerous_sink | 5-9 |
| 5 | Keywords | sensitive_keyword | 3-6 |
| 6 | GraphQL | graphql | 5-8 |
| 7 | WebSocket | websocket | 4-6 |
| 8 | Debug | debug_info | 4-7 |
| 9 | Frameworks | framework | 4-8 |
| 10 | Auth | auth / secret | 5-9 |

### Detector Details

#### 1. String Extractor (`stringextractor.py`)
Catches strings that basic regex detectors miss:
- **Template literals**: `` `${baseUrl}/api/v2/users/${userId}` ``
- **Config object values**: `apiUrl: "https://api.example.com"`, `secretKey: "sk_live_xxx"`
- **Window config globals**: `window.__APP_CONFIG__ = {...}`
- **String concatenation**: `baseUrl + "/api/admin/users"`
- **Destructured secrets**: `const { apiKey, secretToken } = config`

#### 2. Endpoints (`endpoints.py`)
Extracts URLs, API paths, and route definitions:
- Full HTTP/HTTPS URLs in strings
- Relative API paths (`/api/`, `/v1/`, `/admin/`, `/auth/`, etc.)
- Route definitions (`path:`, `route:`, `navigate:`)
- HTTP client calls (`fetch()`, `axios.get()`, `XMLHttpRequest.open()`)
- Swagger/OpenAPI documentation URLs
- S3 bucket URLs
- Firebase URLs

#### 3. Secrets (`secrets.py`)
Detects 18+ credential patterns:
- AWS access keys and secret keys
- Google API keys and OAuth tokens
- GitHub/GitLab tokens
- Stripe publishable and secret keys
- Slack tokens and webhooks
- Firebase API keys
- Private keys (RSA, SSH)
- Database connection strings
- Generic high-entropy strings (Shannon entropy > 4.5)
- **UUIDs** — only flagged when assigned to sensitive variable names

#### 4. Dangerous Sinks (`sinks.py`)
Detects 20 DOM-based vulnerability patterns:
- `eval()`, `Function()`, `setTimeout(string)`, `setInterval(string)`
- `innerHTML`, `outerHTML`, `document.write()`
- `location.assign()`, `location.replace()`, `window.open()`
- `postMessage()`, `addEventListener('message')`
- `__proto__`, `constructor.prototype` (prototype pollution)
- `localStorage`, `sessionStorage` access

#### 5. Keywords (`keywords.py`)
Detects sensitive string references:
- Admin/role checks: `isAdmin`, `role === "superuser"`, `hasPermission`
- Business logic: `payment`, `billing`, `checkout`, `subscription`
- Feature flags: `featureFlag`, `isEnabled`, `toggleFeature`
- CORS config: `Access-Control-Allow-Origin`, `withCredentials`

#### 6. GraphQL (`graphql.py`)
Detects GraphQL-specific patterns:
- GraphQL endpoint URLs (`/graphql`, `/gql`)
- Introspection queries (`__schema`, `__type`)
- Named queries and mutations (`query GetUser`, `mutation CreateOrder`)
- GraphQL client libraries (`ApolloClient`, `graphql-request`)

#### 7. WebSocket (`websocket.py`)
Detects real-time communication:
- `ws://` and `wss://` URLs
- `new WebSocket()` constructors
- Socket.io client usage (`io()`, `io.connect()`)
- SockJS references

#### 8. Debug (`debug.py`)
Detects debug/development artifacts:
- Debug flags: `DEBUG`, `VERBOSE`, `DEV_MODE`
- Source map references: `sourceMappingURL`
- Environment references: `process.env`, `.env`
- Dev comments: `TODO`, `FIXME`, `HACK`, `XXX`
- Console debug calls: `console.debug`, `console.trace`

#### 9. Frameworks (`frameworks.py`)
Detects framework-specific patterns:
- **React routes**: `<Route path="/admin" />`, route config arrays
- **Angular routes**: `{ path: 'admin', component: ... }`
- **Next.js routes**: `/pages/api/...` file path references
- **Webpack**: `__webpack_require__`, `webpackJsonp`, chunk loading
- **Dynamic imports**: `import("./admin/AdminPanel")`

#### 10. Auth (`auth.py`)
Detects authentication/authorization patterns:
- **JWT client-side decode**: `atob(token.split('.')[1])`
- **JWT libraries**: `jwt_decode`, `jsonwebtoken`, `jose`
- **Hardcoded JWTs**: `eyJhbG...` tokens in strings (critical risk)
- **Authorization headers**: `Bearer` token construction
- **OAuth redirect URIs**: `redirect_uri`, `callback_url`, `return_to`
- **OAuth credentials**: `client_id`, `client_secret`, `app_secret`
- **API versioning**: `/v1/`, `/v2/` — older versions flagged as higher risk

### Source Map Exploitation

When JSIntel finds a `//# sourceMappingURL=` reference in a JS file, it automatically:

1. **Downloads** the `.map` file (handles both relative and absolute URLs)
2. **Parses** the v3 source map JSON format
3. **Extracts** the original unminified source code from `sourcesContent`
4. **Runs all 10 detectors** on each original source file
5. **Tags** findings with `[SourceMap: filename]` so you know they came from unminified source

This is powerful because source maps contain the **original variable names, comments, and file structure** — revealing far more than the minified bundle.

### Hash-Based Change Detection

When you re-scan the same JS URLs, JSIntel compares the SHA-256 content hash of each downloaded file against what's already stored. If a file hasn't changed since the last scan, it's skipped automatically. The console shows:

```
  ↳ 5 file(s) skipped (unchanged)
```

This saves bandwidth and processing time on repeated scans.

### Risk Scoring

Every finding is scored on a 1-10 scale. The score is calculated by:

1. **Detector base score** — each detector assigns an initial risk based on pattern type
2. **Category base risk** — minimum risk per category (secrets = 8, sinks = 7, auth = 6, etc.)
3. **Keyword boosting** — context words increase risk:
   - `admin`, `root`, `superuser`: +2
   - `password`, `secret`, `private`: +1-2
   - `production`, `live`, `eval`, `exec`: +1
4. **Keyword dampening** — context words decrease risk:
   - `test`, `mock`: -1
   - `example`, `demo`, `sample`, `placeholder`, `fake`: -2
5. **Category minimum floors** — critical categories never drop below a minimum:
   - Secrets: never below 7
   - Sinks: never below 5
   - Admin: never below 5
   - Auth: never below 5
6. **Final clamping** — score is clamped to 1-10 range

| Level | Score | Meaning |
|---|---|---|
| **Critical** | 9-10 | Immediate investigation — direct compromise risk |
| **High** | 7-8 | Sensitive exposure — exploitable with moderate effort |
| **Medium** | 4-6 | Worth investigating — may reveal internal details |
| **Low** | 2-3 | Informational — architectural hints |
| **Info** | 1 | Minimal impact — general observations |

### Deduplication

Findings are deduplicated by a hash of `category:value`. If the same endpoint or secret appears in multiple JS files, only the first occurrence is marked as unique. Duplicates are still stored (for completeness) but excluded from counts and default views.

---

## Configuration

All settings can be overridden with environment variables prefixed with `JSINTEL_`:

| Variable | Default | Description |
|---|---|---|
| `JSINTEL_DATA_DIR` | `~/.jsintel/` | Root directory for all stored data (database, JS cache) |
| `JSINTEL_CONCURRENCY` | `10` | Max concurrent HTTP downloads |
| `JSINTEL_TIMEOUT` | `30` | HTTP timeout per request (seconds) |
| `JSINTEL_MAX_FILE_SIZE` | `10485760` | Maximum JS file size in bytes (default 10 MB) |
| `JSINTEL_ENTROPY_THRESHOLD` | `4.5` | Shannon entropy threshold for secret detection |
| `JSINTEL_DASHBOARD_HOST` | `127.0.0.1` | Dashboard listen address |
| `JSINTEL_DASHBOARD_PORT` | `8337` | Dashboard port |
| `JSINTEL_MIN_RISK_DISPLAY` | `1` | Default minimum risk score to show |

**Linux/macOS:**
```bash
export JSINTEL_CONCURRENCY=20
export JSINTEL_TIMEOUT=60
export JSINTEL_DATA_DIR=/opt/jsintel/data
jsintel scan -f targets.txt
```

**Windows (PowerShell):**
```powershell
$env:JSINTEL_CONCURRENCY = 20
$env:JSINTEL_TIMEOUT = 60
$env:JSINTEL_DATA_DIR = "C:\tools\jsintel-data"
jsintel scan -f targets.txt
```

**Windows (CMD):**
```cmd
set JSINTEL_CONCURRENCY=20
set JSINTEL_TIMEOUT=60
jsintel scan -f targets.txt
```

---

## Data Storage

All data is stored locally in SQLite:

| Item | Location |
|---|---|
| Database | `~/.jsintel/jsintel.db` |
| JS file cache | `~/.jsintel/js_cache/` |

On Linux/macOS, `~` is `/home/youruser`. On Windows, it's `C:\Users\youruser`.

The database contains three tables:
- **scans** — scan metadata (ID, status, URL list, timestamps)
- **js_files** — downloaded JS content with hashes
- **findings** — all extracted findings with risk scores

To reset everything: `jsintel clear --yes`

---

## Real-World Workflows

### Bug Bounty Recon Pipeline

```bash
# 1. Gather JS URLs from a target
gau target.com | grep "\.js$" | sort -u > js_urls.txt

# 2. Scan all of them
jsintel scan -f js_urls.txt -c 20

# 3. Launch dashboard to review
jsintel dashboard

# 4. Export critical findings for your report
jsintel export -o critical.json -r 9
```

### Penetration Test Workflow

```bash
# 1. Scan target application JS
jsintel scan https://app.target.com/main.js https://app.target.com/vendor.js

# 2. Check for secrets and admin endpoints
jsintel findings -c secret -r 7
jsintel findings -c auth
jsintel findings -c endpoint --risk-min 7

# 3. Export full findings
jsintel export -o pentest_findings.csv -f csv
```

### CI/CD Security Gate

```bash
# In your CI pipeline — exits with code 2 if critical findings exist
jsintel scan https://yoursite.com/app.js --risk-min 9 --format json
```

### Monitoring Changes Over Time

```bash
# Re-scan periodically — unchanged files are automatically skipped
jsintel scan -f urls.txt
# Console shows: "↳ 15 file(s) skipped (unchanged)"
# Only new/changed files are analyzed
```

---

## Testing

```bash
# Install with dev dependencies
pip install -e ".[dev]"

# Run all tests
pytest tests/ -v

# Run specific test file
pytest tests/test_new_detectors.py -v

# Run with coverage (if pytest-cov installed)
pytest tests/ -v --cov=jsintel
```

**60 tests** covering:
- Database operations (CRUD for scans, files, findings)
- All 10 detectors (endpoints, secrets, sinks, keywords, graphql, websocket, debug, string extractor, frameworks, auth)
- JS normalizer (minification detection, beautification)
- Risk scoring engine (base risk, boosters, dampeners, clamping)

---

## Project Structure

```
jsintel/
├── pyproject.toml            # Project config, dependencies
├── README.md                 # This file
├── jsintel/
│   ├── __init__.py           # Package version
│   ├── __main__.py           # python -m jsintel support
│   ├── cli.py                # CLI entry point (6 commands)
│   ├── core/
│   │   ├── config.py         # Settings & environment variables
│   │   ├── downloader.py     # Async HTTP batch downloads
│   │   ├── models.py         # Pydantic models (Finding, JsFile, Scan)
│   │   ├── normalizer.py     # JS beautification (jsbeautifier)
│   │   ├── scanner.py        # Scan orchestrator pipeline
│   │   └── sourcemap.py      # Source map download & parsing
│   ├── db/
│   │   ├── database.py       # SQLite schema & connection pool
│   │   └── queries.py        # All CRUD operations
│   ├── detectors/
│   │   ├── base.py           # BaseDetector plugin interface
│   │   ├── endpoints.py      # API endpoint extraction
│   │   ├── secrets.py        # Token/key/credential detection
│   │   ├── sinks.py          # DOM sink detection
│   │   ├── keywords.py       # Sensitive keyword detection
│   │   ├── graphql.py        # GraphQL pattern detection
│   │   ├── websocket.py      # WebSocket detection
│   │   ├── debug.py          # Debug/env artifact detection
│   │   ├── frameworks.py     # React/Angular/webpack detection
│   │   ├── auth.py           # JWT/OAuth/API version detection
│   │   ├── stringextractor.py # Template literal/config extraction
│   │   └── scoring.py        # Risk scoring engine
│   ├── utils/
│   │   ├── entropy.py        # Shannon entropy calculator
│   │   ├── dedup.py          # Finding deduplication
│   │   └── formatters.py     # Table/JSON/CSV output formatting
│   └── dashboard/
│       ├── app.py            # FastAPI application
│       ├── routes.py         # API routes (scan, delete, export, clear)
│       ├── static/
│       │   ├── css/style.css  # Dark theme CSS (1180+ lines)
│       │   └── js/app.js      # Frontend interactions
│       └── templates/
│           ├── index.html     # Main dashboard page
│           ├── scan.html      # Scan detail + attack surface grouping
│           └── finding.html   # Finding detail page
└── tests/
    ├── conftest.py            # Test fixtures
    ├── sample_data/           # Sample JS files for tests
    ├── test_database.py       # Database CRUD tests
    ├── test_detectors.py      # Original 7 detector tests
    ├── test_new_detectors.py  # String extractor, framework, auth tests
    ├── test_normalizer.py     # JS normalizer tests
    └── test_scoring.py        # Risk scoring tests
```

---

## Privacy & Security

JSIntel is **100% local**:

- All data stored in a local SQLite database (`~/.jsintel/jsintel.db`)
- Dashboard bound to `127.0.0.1` only — not accessible from other machines
- **No telemetry**, no analytics, no phone-home
- **No external API calls** — only outbound connections are to download JS files you specify
- **No cloud dependencies** — no accounts, no sign-ups, no subscriptions
- Your recon data **never leaves your machine**

---

## Troubleshooting

### "command not found: jsintel"
Make sure you installed with `pip install -e .` and that your Python scripts directory is in PATH.
- **Linux/macOS**: Add `export PATH="$HOME/.local/bin:$PATH"` to your `~/.bashrc` or `~/.zshrc`
- **Windows**: Ensure Python Scripts folder is in PATH (usually `C:\Users\<you>\AppData\Local\Programs\Python\Python3x\Scripts`)

### "ModuleNotFoundError: No module named 'jsintel'"
You're running Python from outside the project. Either:
- Install the package: `pip install -e .`
- Or run as module: `python -m jsintel scan https://example.com/app.js`

### Dashboard won't start
- Check port availability: another process may be using port 8337
- Try a different port: `jsintel dashboard -p 9090`
- On Linux, ports below 1024 require root

### Scan downloads 0 files
- Check that URLs are valid and accessible
- Try increasing the timeout: `jsintel scan -t 60 https://example.com/app.js`
- Some CDNs block automated downloads — JSIntel uses a Chrome-like User-Agent to avoid this

### "Permission denied" on Linux/macOS
```bash
# Fix: use a virtual environment instead of system Python
python3 -m venv ~/.venvs/jsintel
source ~/.venvs/jsintel/bin/activate
pip install -e .
```

---

## License

MIT
