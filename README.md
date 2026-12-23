# Aditya Scan

Fast, **non-destructive** black-box scanner for the **OWASP Top 10 (2021)**.
Give it a URL — it crawls the site, runs a battery of safe checks, and writes an
HTML + JSON vulnerability report.

> ⚠️ **Authorized use only.** Scan only systems you own or have **explicit written
> permission** to test. Unauthorized scanning can be a criminal offence. The tool
> refuses to run until you confirm authorization, stays on the target host, and
> never exploits, brute-forces, floods, or modifies anything.

## Requirements

- **Python 3.8+** (3.10+ recommended)
- **`requests`** library (the only dependency — see `requirements.txt`)
- Internet/network access to the target you are authorized to scan

Check Python:

```bash
python3 --version
```

## Installation

### Kali Linux / Debian / Ubuntu (one command)

The repo ships an installer that sets up the dependency and a global `aditya-scan` command:

```bash
git clone https://github.com/singhaditya8081025-code/aditya-scan.git && cd aditya-scan && bash install_kali.sh
```

After it finishes you can run `aditya-scan ...` from any terminal. If `~/.local/bin`
isn't on your `PATH`, the installer prints the line to add to `~/.zshrc` / `~/.bashrc`.

> On newer Kali/Debian, system Python is "externally managed". The installer handles
> this automatically (`apt install python3-requests`, falling back to
> `pip install --break-system-packages`).

### macOS

```bash
git clone https://github.com/singhaditya8081025-code/aditya-scan.git
cd aditya-scan
python3 -m pip install -r requirements.txt
python3 aditya_scan.py --help
```

(If you use Homebrew Python and pip complains, add `--user` or use a virtualenv — see below.)

### Windows (PowerShell)

```powershell
git clone https://github.com/singhaditya8081025-code/aditya-scan.git
cd aditya-scan
py -m pip install -r requirements.txt
py aditya_scan.py --help
```

Use `py` (or `python`) instead of `python3` in every command below.

### Any OS — isolated virtualenv (cleanest)

```bash
git clone https://github.com/singhaditya8081025-code/aditya-scan.git
cd aditya-scan
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python3 aditya_scan.py --help
```

### No git? Download the ZIP

Grab the repo's **Code → Download ZIP** from GitHub, extract it, `cd` into the folder,
then run the `pip install -r requirements.txt` step for your OS above.

## Quick start

```bash
# 1) confirm it runs
python3 aditya_scan.py --help

# 2) full scan of a site you are authorized to test, write an HTML + JSON report
python3 aditya_scan.py https://yourtarget.example.com --authorized --deep -o report.html --json report.json

# 3) open the report
xdg-open report.html     # Linux
open report.html         # macOS
start report.html        # Windows
```

## Usage

### One command, scan everything (deep mode)

```bash
python3 aditya_scan.py https://yourtarget.example.com --authorized --deep -o report.html --json report.json
```

`--deep` = maximum coverage in a single run: crawls far (up to 1000 pages, depth 6),
pulls extra URLs from `robots.txt` and `sitemap.xml`, probes every parameter, submits
forms, and runs time-based blind SQLi. It is slower but digs out the real findings.
Open `report.html` when it finishes.

**Scan the entire site (no page cap):** add `--max-pages 0`. It crawls every
same-host page it can reach, then checks them all. This can take a long time on
large sites — add `--delay 0.2` to stay gentle.

```bash
python3 aditya_scan.py https://yourtarget.example.com --authorized --deep --max-pages 0 -o report.html --json report.json
```

### Other usage

```bash
# interactive authorization prompt (type the hostname to confirm)
python3 aditya_scan.py https://yourtarget.example.com

# non-interactive (CI / scripted) — asserts you are authorized
python3 aditya_scan.py https://yourtarget.example.com --authorized -o report.html --json report.json

# passive only: headers / TLS / cookies / exposed files, no injection probes
python3 aditya_scan.py https://yourtarget.example.com --authorized --passive
```

### Authenticated scan (scan behind a login)

```bash
# with a session cookie you already have
python3 aditya_scan.py https://app.example.com --authorized \
  --cookie "SESSION=abc123" --logged-in-marker "Logout"

# with a bearer token / custom header
python3 aditya_scan.py https://api.example.com --authorized \
  --auth-bearer "eyJhbGciOi..." 
python3 aditya_scan.py https://app.example.com --authorized \
  -H "X-API-Key: 123" -H "Authorization: Bearer XYZ"

# with HTTP Basic auth
python3 aditya_scan.py https://app.example.com --authorized --auth-basic admin:pass

# with a real form login (posts the form, verifies the session, then scans)
python3 aditya_scan.py https://app.example.com --authorized \
  --login-url https://app.example.com/login \
  --login-data "username=admin&password=pass" \
  --logged-in-marker "Logout"
```

`--logged-in-marker` is text that only appears when logged in (e.g. `Logout`); the
scanner verifies the session with it and warns if the session is lost mid-scan.
Logout/sign-out links are skipped automatically while authenticated.

Open `report.html` in a browser. Exit code: `2` if any High/Critical, `1` if any
lower finding, `0` if clean — handy for CI gates.

### Useful flags

| Flag | Meaning |
|------|---------|
| `--authorized` | Skip the prompt; assert you may scan the target. |
| `-o FILE` | HTML report path (default `owasp-report.html`). |
| `--json FILE` | Also write findings as JSON. |
| `--url URL` / `--urls FILE` | Scan extra URLs/endpoints the crawler can't find (e.g. API endpoints). Repeatable / one per line. |
| `--max-pages N` | Crawl limit (default 25; `--deep` raises to 1000). **Use `0` for no limit — crawl the whole site.** |
| `--max-depth N` | Crawl depth (default 2). |
| `--passive` | No active injection/redirect/form probes. |
| `--blind-sqli` | Also run time-based blind SQL injection probes (slower). |
| `--delay S` | Delay between requests (be polite / avoid rate limits). |
| `-c N` | Concurrent requests (default 12). |
| `--insecure` | Don't verify TLS certs (for staging/self-signed). |

## What it checks

| OWASP 2021 | Checks (automated) |
|---|---|
| **A01** Broken Access Control | Open redirect, CORS misconfiguration, **Host header injection**, **CSRF token missing**, **path traversal / LFI**, exposed admin/sensitive paths |
| **A02** Cryptographic Failures | HTTP vs HTTPS, HTTP→HTTPS redirect, TLS 1.0/1.1, cert expiry/validity, HSTS, mixed content, secrets in source |
| **A03** Injection | Reflected XSS, error-based SQL injection, **POST/form-field** XSS & SQLi, **SSTI**, **OS command injection**, **boolean-based blind SQLi**, optional **time-based blind SQLi** |
| **A05** Verbose errors | Stack-trace / debug error disclosure (framework internals leaked) |
| **A04** Insecure Design | *Manual-review note* |
| **A05** Security Misconfiguration | Security headers (CSP, X-Frame-Options, nosniff, Referrer/Permissions-Policy), TRACE & unsafe methods, directory listing, exposed `.git`/`.env`, **DB dumps/backups**, **Spring actuator (env/heapdump)**, **backup/source files** (`.bak` `~` `.old`), **API docs/swagger, CI & config files**, **GraphQL introspection**, phpinfo/etc. |
| **A06** Vulnerable/Outdated Components | Server / X-Powered-By / framework version disclosure, **outdated JS libraries** (jQuery/Bootstrap/Angular… with known CVEs) |
| **A07** Identification & Auth Failures | Cookie flags (Secure/HttpOnly/SameSite), password forms over HTTP |
| **A08** Data Integrity Failures | Third-party scripts without Subresource Integrity (SRI) |
| **A09** Logging & Monitoring | *Manual-review note* |
| **A10** SSRF | *Manual-review note* |

For **A09** it also flags passive information disclosure — internal/private IPs,
sensitive HTML comments (TODO/password/secret), and exposed email addresses.

A04 and A10 can't be judged reliably from the outside, so the report flags them
for manual review rather than guessing.

## Notes & limits

- Black-box and unauthenticated — it won't see logic flaws, authenticated areas,
  or anything behind a login. **Verify every finding by hand before reporting it.**
- Active probes are limited to a few benign values injected into query parameters.
  Use `--passive` on fragile or production systems, and `--delay` to stay gentle.
- It is not a replacement for a full engagement (Burp/ZAP, manual testing). It's a
  fast first pass that surfaces the common, high-signal issues quickly.

## ⚠️ Legal / authorized use only

This tool performs **active** security tests (injection probes, file-path and
command-injection payloads, etc.). Run it **only** against systems you own or are
**explicitly authorized in writing** to test. Unauthorized scanning may be illegal.
The scanner enforces an authorization gate (`--authorized` or an interactive
confirmation) and skips destructive forms (delete / logout / payment), but **you**
are responsible for how and where you use it. No warranty — see `LICENSE`.
