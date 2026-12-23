#!/usr/bin/env python3
"""
Aditya Scan (aditya_scan.py) — fast black-box OWASP Top 10 (2021) scanner.

Give it a URL, it crawls same-origin pages, runs a battery of NON-DESTRUCTIVE
checks mapped to the OWASP Top 10 (2021), and writes an HTML + JSON report.

LEGAL / AUTHORIZATION
---------------------
Only scan systems you own or have explicit written permission to test.
Unauthorized scanning can be a criminal offence. This tool refuses to run
until you assert authorization (--authorized or the interactive prompt), and
it stays on the target host unless you widen the scope yourself.

It does NOT exploit, brute-force, flood, or modify anything. Active checks
send a handful of benign probe values into query parameters and compare the
response — nothing that changes server state.
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import html
import json
import re
import socket
import ssl
import sys
import threading
import time
import warnings
from dataclasses import dataclass, field, asdict
from urllib.parse import urljoin, urlparse, urlencode, parse_qsl, urlunparse

# Python 3.12+ deprecates the old TLS 1.0/1.1 enum members. We still probe them on
# purpose (to report servers that accept them), so silence that specific noise.
warnings.filterwarnings("ignore", message=r"ssl\.TLSVersion\.\w+ is deprecated",
                        category=DeprecationWarning)

try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
    import urllib3
    urllib3.disable_warnings()
except ImportError:
    sys.exit("This tool needs 'requests'. Install it with:  pip install requests")


BANNER = r"""
   _       _ _ _                 ____
  / \   __| (_) |_ _   _  __ _  / ___|  ___ __ _ _ __
 / _ \ / _` | | __| | | |/ _` | \___ \ / __/ _` | '_ \
/ ___ \ (_| | | |_| |_| | (_| |  ___) | (_| (_| | | | |
\_/   \_\__,_|_|\__|\__, |\__,_| |____/ \___\__,_|_| |_|
                    |___/   OWASP Top 10 black-box scanner
"""


# --------------------------------------------------------------------------- #
# Model
# --------------------------------------------------------------------------- #

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

OWASP = {
    "A01": "A01:2021 – Broken Access Control",
    "A02": "A02:2021 – Cryptographic Failures",
    "A03": "A03:2021 – Injection",
    "A04": "A04:2021 – Insecure Design",
    "A05": "A05:2021 – Security Misconfiguration",
    "A06": "A06:2021 – Vulnerable and Outdated Components",
    "A07": "A07:2021 – Identification and Authentication Failures",
    "A08": "A08:2021 – Software and Data Integrity Failures",
    "A09": "A09:2021 – Security Logging and Monitoring Failures",
    "A10": "A10:2021 – Server-Side Request Forgery (SSRF)",
}


@dataclass
class Finding:
    title: str
    severity: str           # Critical | High | Medium | Low | Info
    owasp: str              # key into OWASP, e.g. "A05"
    url: str
    evidence: str = ""
    remediation: str = ""
    confidence: str = "Firm"  # Firm | Tentative

    def key(self):
        return (self.title, self.owasp, self.url)


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #

MARKER = "owaspscan7x9z"  # unique reflection marker

COMMON_PARAMS = ["q", "s", "search", "id", "page", "name", "query", "lang",
                 "redirect", "url", "next", "return", "returnUrl", "dest", "r"]

SENSITIVE_PATHS = [
    "/.git/HEAD", "/.git/config", "/.git/index", "/.env", "/.env.local",
    "/.env.production", "/.env.dev", "/.env.bak", "/.svn/entries", "/.hg/",
    "/.DS_Store", "/config.php.bak", "/config.bak", "/wp-config.php.bak",
    # database dumps / archive backups (secrets if readable)
    "/backup.zip", "/backup.tar.gz", "/backup.sql", "/db.sql", "/dump.sql",
    "/database.sql", "/db_backup.sql", "/site.zip", "/www.zip", "/public_html.zip",
    "/backup.rar",
    # info / status endpoints
    "/server-status", "/server-info", "/phpinfo.php", "/info.php",
    "/.well-known/security.txt",
    # Spring Boot actuator (env/heapdump leak secrets & memory)
    "/actuator", "/actuator/health", "/actuator/env", "/actuator/heapdump",
    "/actuator/httptrace", "/actuator/configprops", "/actuator/mappings",
    # API docs / schemas (often leak internal endpoints & params)
    "/swagger.json", "/swagger/index.html", "/openapi.json", "/api-docs",
    "/v2/api-docs", "/api/swagger.json", "/.well-known/openid-configuration",
    # framework config / secrets
    "/appsettings.json", "/config.json", "/settings.py", "/wp-config.php~",
    "/.env.save", "/.env.old", "/credentials.json", "/secrets.json",
    "/docker-compose.yml", "/Dockerfile", "/.dockerenv", "/.npmrc", "/.pypirc",
    # CI / VCS / editor leftovers
    "/.gitlab-ci.yml", "/.github/workflows/", "/.circleci/config.yml",
    "/.travis.yml", "/.vscode/settings.json", "/.idea/workspace.xml", "/.git/logs/HEAD",
    # logs
    "/storage/logs/laravel.log", "/logs/error.log", "/debug.log", "/error_log",
    "/.ssh/id_rsa", "/.ssh/authorized_keys",
    # misc
    "/debug", "/trace.axd", "/elmah.axd", "/.aws/credentials", "/id_rsa",
    "/admin", "/administrator", "/wp-login.php", "/.git/", "/composer.json",
    "/package.json", "/web.config", "/.htpasswd",
]

# path -> (severity, note) for the high-signal ones; everything else defaults to Medium.
CRITICAL_FILE_RULES = [
    (re.compile(r"\.(sql|rar)$|backup|dump|\.zip$|\.tar\.gz$|public_html", re.I),
     "Critical", "exposed database dump / backup archive (likely full data & credentials)"),
    (re.compile(r"actuator/(env|heapdump|configprops)", re.I),
     "Critical", "Spring actuator endpoint leaking config/secrets or a full memory heap dump"),
    (re.compile(r"\.aws/credentials|id_rsa|\.env", re.I),
     "Critical", "exposed credentials / private key / environment secrets"),
    (re.compile(r"\.git/", re.I),
     "High", "exposed Git metadata (source code can be reconstructed)"),
    (re.compile(r"phpinfo|info\.php", re.I),
     "High", "phpinfo() — full PHP environment & path disclosure"),
]

# Outdated JS libraries with well-known vulnerable ranges (name, regex, first safe version).
JS_LIBS = [
    ("jQuery", re.compile(r"jquery[/.-]?(\d+\.\d+\.\d+)", re.I), (3, 5, 0)),
    ("jQuery UI", re.compile(r"jquery-ui[/.-]?(\d+\.\d+\.\d+)", re.I), (1, 13, 0)),
    ("Bootstrap", re.compile(r"bootstrap[/.-]?(\d+\.\d+\.\d+)", re.I), (4, 3, 1)),
    ("AngularJS", re.compile(r"angular(?:\.min)?[/.-]?(\d+\.\d+\.\d+)", re.I), (1, 8, 0)),
    ("Lodash", re.compile(r"lodash[/.-]?(\d+\.\d+\.\d+)", re.I), (4, 17, 21)),
    ("Moment.js", re.compile(r"moment[/.-]?(\d+\.\d+\.\d+)", re.I), (2, 29, 2)),
    ("Vue", re.compile(r"vue[/.-]?(2\.\d+\.\d+)", re.I), (2, 7, 0)),
]

# Information-disclosure signatures scanned in page bodies.
PRIVATE_IP_RE = re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)
COMMENT_HINT_RE = re.compile(r"\b(TODO|FIXME|HACK|password|passwd|secret|api[_-]?key|token|"
                             r"username|backdoor|debug|staging|internal|do not ship)\b", re.I)
# Server-side template injection: unlikely-to-collide arithmetic marker.
SSTI_PAYLOADS = ["{{1337*1337}}", "${1337*1337}", "#{1337*1337}", "<%=1337*1337%>", "{1337*1337}"]
SSTI_RESULT = "1787569"
BACKUP_SUFFIXES = [".bak", "~", ".old", ".save", ".orig", ".swp", ".tmp", ".1"]

# Parameter names that commonly take a file path or a command (LFI / RCE targets).
FILE_PARAMS = ["file", "path", "page", "doc", "document", "folder", "root", "include",
               "inc", "template", "tpl", "download", "read", "load", "view", "cat",
               "dir", "name", "pg", "action", "img", "image", "lang", "locale"]
CMD_PARAMS = ["cmd", "exec", "command", "ping", "host", "ip", "domain", "query", "search",
              "run", "do", "func", "code", "q", "name", "input"]
# Path traversal / Local File Inclusion payloads and the file contents that confirm a read.
LFI_PAYLOADS = [
    "../../../../../../../../etc/passwd", "....//....//....//....//....//etc/passwd",
    "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "/etc/passwd", "../../../../../../windows/win.ini",
    "..\\..\\..\\..\\..\\..\\windows\\win.ini",
    "php://filter/convert.base64-encode/resource=index",
]
LFI_MARKER_RE = re.compile(r"root:.*?:0:0:|\[fonts\]|\[extensions\]|for 16-bit app support", re.I)
# OS command injection — benign read-only commands; confirmed by their output signature.
CMD_PAYLOADS = [";id", "|id", "||id", "&&id", "`id`", "$(id)", "%0aid", "&id", "; id #",
                "| whoami", "& type C:\\Windows\\win.ini"]
CMD_MARKER_RE = re.compile(r"uid=\d+\([\w.-]+\)\s+gid=\d+|\[fonts\]|for 16-bit app support", re.I)
GRAPHQL_ENDPOINTS = ["/graphql", "/api/graphql", "/graphql/console", "/v1/graphql", "/query"]

SQL_ERRORS = [
    r"SQL syntax.*MySQL", r"Warning.*\bmysqli?_", r"MySqlException",
    r"valid MySQL result", r"PostgreSQL.*ERROR", r"org\.postgresql\.util\.PSQLException",
    r"ORA-\d{5}", r"Oracle error", r"Microsoft OLE DB Provider for SQL Server",
    r"ODBC SQL Server Driver", r"SQLServer JDBC Driver", r"System\.Data\.SqlClient\.",
    r"SQLite/JDBCDriver", r"sqlite3\.OperationalError", r"SQLITE_ERROR",
    r"Unclosed quotation mark after the character string", r"quoted string not properly terminated",
]
SQL_ERROR_RE = re.compile("|".join(SQL_ERRORS), re.I)

# Framework stack traces / verbose errors (A05 / A09) — distinct from SQL errors above.
STACKTRACE_PATTERNS = [
    r"Traceback \(most recent call last\)",          # Python
    r"\bat [\w.$]+\([\w.]+\.java:\d+\)",              # Java
    r"Exception in thread",                           # Java
    r"\.rb:\d+:in `",                                 # Ruby
    r"Fatal error: .* in .* on line \d+",             # PHP
    r"<b>Warning</b>:",                               # PHP warnings
    r"System\.[\w.]+Exception",                       # .NET
    r"Microsoft \.NET Framework",
    r"Whitelabel Error Page",                         # Spring Boot
    r"stack trace:",
    r"node_modules[\\/].*:\d+:\d+",                   # Node.js
]
STACKTRACE_RE = re.compile("|".join(STACKTRACE_PATTERNS), re.I)

SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "AWS access key id"),
    (r"-----BEGIN (?:RSA|OPENSSH|EC|DSA|PGP) PRIVATE KEY-----", "Private key"),
    (r"(?i)api[_-]?key['\"]?\s*[:=]\s*['\"][0-9A-Za-z\-_]{16,}", "Possible API key"),
    (r"(?i)secret['\"]?\s*[:=]\s*['\"][0-9A-Za-z\-_]{16,}", "Possible secret"),
    (r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "JWT token"),
]


class Scanner:
    def __init__(self, target, args):
        self.args = args
        p = urlparse(target)
        self.scheme = p.scheme or "https"
        self.host = p.netloc
        self.base = f"{self.scheme}://{self.host}"
        self.start_url = target
        self.findings: list[Finding] = []
        self._seen: set = set()
        self._lock = threading.Lock()
        self.visited: list[str] = []
        self.links: set = set()   # all same-host URLs discovered (incl. ones that redirect)
        self.auth_desc = "Unauthenticated scan"
        self._auth_active = any([args.cookie, args.header, args.auth_bearer,
                                 args.auth_basic, args.login_url])
        self.session = self._make_session()
        self._apply_auth_desc()
        self.start_time = dt.datetime.now(dt.timezone.utc)

    def _make_session(self):
        s = requests.Session()
        retry = Retry(total=1, backoff_factor=0.3,
                      status_forcelist=[502, 503, 504], allowed_methods=None)
        ad = HTTPAdapter(max_retries=retry, pool_connections=self.args.concurrency,
                         pool_maxsize=self.args.concurrency)
        s.mount("http://", ad)
        s.mount("https://", ad)
        s.headers["User-Agent"] = self.args.user_agent
        s.verify = not self.args.insecure

        # ---- authentication context (for scanning behind a login) ----------
        host = urlparse(self.base).hostname
        if self.args.cookie:
            for part in self.args.cookie.split(";"):
                if "=" in part:
                    k, v = part.strip().split("=", 1)
                    s.cookies.set(k.strip(), v.strip(), domain=host, path="/")
        for raw in (self.args.header or []):
            if ":" in raw:
                k, v = raw.split(":", 1)
                s.headers[k.strip()] = v.strip()
        if self.args.auth_bearer:
            s.headers["Authorization"] = "Bearer " + self.args.auth_bearer
        if self.args.auth_basic and ":" in self.args.auth_basic:
            u, p = self.args.auth_basic.split(":", 1)
            s.auth = (u, p)
        return s

    def _apply_auth_desc(self):
        parts = []
        if self.args.login_url:
            parts.append(f"form login at {self.args.login_url}")
        if self.args.cookie:
            parts.append("session cookie(s)")
        if self.args.header:
            parts.append(f"{len(self.args.header)} custom header(s)")
        if self.args.auth_bearer:
            parts.append("bearer token")
        if self.args.auth_basic:
            parts.append("HTTP basic auth")
        self.auth_desc = "Authenticated scan — " + ", ".join(parts) if parts else "Unauthenticated scan"

    # -- helpers -----------------------------------------------------------
    def get(self, url, method="GET", **kw):
        kw.setdefault("timeout", self.args.timeout)
        kw.setdefault("allow_redirects", kw.get("allow_redirects", True))
        if self.args.delay:
            time.sleep(self.args.delay)
        try:
            return self.session.request(method, url, **kw)
        except requests.RequestException as e:
            return e

    def add(self, f: Finding):
        with self._lock:
            if f.key() not in self._seen:
                self._seen.add(f.key())
                self.findings.append(f)

    def same_host(self, url):
        return urlparse(url).netloc == self.host

    # -- authentication ----------------------------------------------------
    def do_login(self):
        """Optional form login: POST --login-data to --login-url, then verify."""
        if not self.args.login_url:
            return True
        data = dict(parse_qsl(self.args.login_data or "", keep_blank_values=True))
        print(f"[*] Logging in at {self.args.login_url} ...")
        r = self.get(self.args.login_url, method="POST", data=data, allow_redirects=True)
        if isinstance(r, Exception):
            print(f"    [!] Login request failed: {r}")
            return False
        # verify — marker may show on the post-login page (where the redirect landed)
        # or on the start URL, so check both.
        marker = self.args.logged_in_marker
        login_body = getattr(r, "text", "")
        check = self.get(self.start_url)
        start_body = getattr(check, "text", "") if not isinstance(check, Exception) else ""
        ok = True
        if marker:
            ok = (marker in login_body) or (marker in start_body)
        elif self.session.cookies:
            ok = True  # got a session cookie, assume logged in
        if ok:
            print(f"    [+] Login looks successful "
                  f"({len(self.session.cookies)} cookie(s)"
                  + (f", marker '{marker}' found)" if marker else ")"))
        else:
            print(f"    [!] Login verification FAILED — marker '{marker}' not found. "
                  f"Scanning anyway, but it may be unauthenticated.")
            self.add(Finding("Authenticated scan: login could not be verified", "Info", "A07",
                             self.args.login_url,
                             f"After posting login data, the marker '{marker}' was not present on {self.start_url}.",
                             "Check --login-url / --login-data / --logged-in-marker values."))
        return ok

    def session_still_valid(self):
        """Detect if the session was lost mid-scan (e.g. hit a logout)."""
        if not self.args.logged_in_marker:
            return
        r = self.get(self.start_url)
        body = getattr(r, "text", "") if not isinstance(r, Exception) else ""
        if self.args.logged_in_marker not in body:
            self.add(Finding("Authenticated session lost during scan", "Info", "A07", self.start_url,
                             f"The logged-in marker '{self.args.logged_in_marker}' disappeared before the scan "
                             "finished — some authenticated pages may not have been tested.",
                             "Re-run with --delay, exclude logout links, or use a longer-lived token."))

    def _seed_urls(self):
        """Discover extra URLs from robots.txt and sitemap.xml."""
        found = []
        rob = self.get(urljoin(self.base + "/", "robots.txt"))
        if not isinstance(rob, Exception) and getattr(rob, "ok", False):
            for line in rob.text.splitlines():
                m = re.match(r"\s*(?:Disallow|Allow)\s*:\s*(\S+)", line, re.I)
                if m and m.group(1) != "/":
                    found.append(urljoin(self.base + "/", m.group(1).lstrip("/")))
                sm = re.match(r"\s*Sitemap\s*:\s*(\S+)", line, re.I)
                if sm:
                    found.extend(self._read_sitemap(sm.group(1)))
        found.extend(self._read_sitemap(urljoin(self.base + "/", "sitemap.xml")))
        return [u for u in dict.fromkeys(found) if self.same_host(u)]

    def _read_sitemap(self, url):
        r = self.get(url)
        if isinstance(r, Exception) or not getattr(r, "ok", False):
            return []
        locs = re.findall(r"<loc>\s*([^<\s]+)", r.text, re.I)
        cap = self.args.max_pages if self.args.max_pages > 0 else None
        return locs[:cap] if cap else locs

    # -- crawl -------------------------------------------------------------
    def crawl(self):
        seen = {self.start_url}
        level = [self.start_url]
        # seed from robots.txt / sitemap.xml for broader coverage
        for u in self._seed_urls():
            if u not in seen:
                seen.add(u)
                self.links.add(u)
                level.append(u)
        link_re = re.compile(r'(?:href|src|action)\s*=\s*["\']([^"\'#]+)', re.I)
        depth = 0
        # max_pages <= 0 means "no limit" — crawl the whole same-host site
        page_cap = self.args.max_pages if self.args.max_pages > 0 else float("inf")
        with cf.ThreadPoolExecutor(max_workers=self.args.concurrency) as ex:
            while level and len(self.visited) < page_cap:
                # fetch every URL at this depth in parallel (big speed-up)
                room = page_cap - len(self.visited)
                batch = level if room == float("inf") else level[:int(room)]
                results = list(ex.map(lambda u: (u, self.get(u)), batch))
                nxt_level = []
                for url, r in results:
                    if isinstance(r, Exception) or not getattr(r, "ok", False):
                        continue
                    self.visited.append(url)
                    self.page_response[url] = r
                    ctype = r.headers.get("Content-Type", "")
                    if "html" not in ctype.lower() or depth >= self.args.max_depth:
                        continue
                    for m in link_re.findall(r.text):
                        nxt = urljoin(url, m.strip()).split("#")[0]
                        if nxt in seen or not nxt.startswith(("http://", "https://")):
                            continue
                        if not self.same_host(nxt):
                            continue
                        if self._auth_active and re.search(r"log[-_]?out|sign[-_]?out|logoff|/exit\b", nxt, re.I):
                            continue
                        self.links.add(nxt)
                        seen.add(nxt)
                        nxt_level.append(nxt)
                level = nxt_level
                depth += 1
        if not self.args.no_progress:
            print(f"\r  [crawl] {len(self.visited)} pages fetched" + " " * 20)
        return self.visited

    def _seed_extra_urls(self, urls):
        """Add explicitly supplied URLs (e.g. API endpoints the crawler can't find)
        to the scan: fetch each for passive checks and queue it for active checks."""
        added = 0
        with cf.ThreadPoolExecutor(max_workers=self.args.concurrency) as ex:
            results = list(ex.map(lambda u: (u, self.get(u)), urls))
        for url, r in results:
            self.links.add(url)                      # include in active-check set
            if not isinstance(r, Exception) and getattr(r, "status_code", None) is not None:
                if url not in self.page_response:
                    self.visited.append(url)
                    self.page_response[url] = r
                added += 1
        print(f"[*] Added {added}/{len(urls)} supplied URL(s) to the scan.")

    page_response: dict = {}

    # -- run ---------------------------------------------------------------
    def run(self):
        self.page_response = {}
        if self._auth_active:
            print(f"[*] {self.auth_desc}")
            self.do_login()
        cap_txt = f"max {self.args.max_pages}" if self.args.max_pages > 0 else "no limit"
        print(f"[*] Crawling {self.start_url} ({cap_txt} pages, depth {self.args.max_depth})...")
        self.crawl()
        if getattr(self.args, "extra_urls", None):
            self._seed_extra_urls(self.args.extra_urls)
        print(f"[*] Crawled {len(self.visited)} page(s). Running checks...")

        # --- build one flat task list so host + page + active checks all overlap ---
        tasks = [(fn, ()) for fn in (
            self.check_tls, self.check_http_redirect, self.check_security_headers,
            self.check_cookies, self.check_cors, self.check_http_methods,
            self.check_sensitive_paths, self.check_host_header, self.check_graphql)]
        for url in self.visited:
            r = self.page_response.get(url)
            if r is None:
                continue
            tasks += [(self.check_page_passive, (url, r)), (self.check_js_libraries, (url, r)),
                      (self.check_info_disclosure, (url, r)), (self.check_csrf, (url, r))]
            if not self.args.passive:
                tasks.append((self.check_forms, (url, r)))
        if not self.args.passive:
            seen_sig = set()
            for url in sorted(set(self.visited) | self.links):
                p = urlparse(url)
                sig = (p.path, tuple(sorted(dict(parse_qsl(p.query)).keys())))
                if sig in seen_sig:
                    continue
                seen_sig.add(sig)
                tasks += [(self.check_injection, (url,)), (self.check_open_redirect, (url,)),
                          (self.check_error_disclosure, (url,)), (self.check_ssti, (url,)),
                          (self.check_backup_files, (url,)), (self.check_path_traversal, (url,)),
                          (self.check_cmd_injection, (url,))]
                if self.args.blind_sqli:
                    tasks.append((self.check_blind_sqli, (url,)))
                    tasks.append((self.check_boolean_sqli, (url,)))

        total = len(tasks)
        done = 0
        self._progress(0, total)
        with cf.ThreadPoolExecutor(max_workers=self.args.concurrency) as ex:
            futs = [ex.submit(self._safe, fn, *a) for fn, a in tasks]
            for _ in cf.as_completed(futs):
                done += 1
                self._progress(done, total)
        sys.stdout.write("\n")

        if self._auth_active:
            self.session_still_valid()
        self.note_manual()
        self.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.owasp))
        return self.findings

    def _safe(self, fn, *a):
        try:
            fn(*a)
        except Exception as e:
            if self.args.debug:
                print(f"    [!] {fn.__name__} error: {e}", file=sys.stderr)

    _last_pct = -1

    def _progress(self, done, total):
        """Live percentage bar (0–100%) printed in place on one line."""
        if self.args.no_progress or total == 0:
            return
        pct = int(done * 100 / total)
        if pct == self._last_pct and done != total:
            return
        self._last_pct = pct
        bar_w = 28
        fill = int(bar_w * done / total)
        bar = "#" * fill + "-" * (bar_w - fill)
        n = len(self.findings)
        sys.stdout.write(f"\r  [{bar}] {pct:3d}%  ({done}/{total} checks, {n} findings) ")
        sys.stdout.flush()

    # ------------------------------------------------------------------ #
    # A02 – TLS / crypto
    # ------------------------------------------------------------------ #
    def check_tls(self):
        if self.scheme != "https":
            self.add(Finding(
                "Site served over plaintext HTTP", "High", "A02", self.base,
                "The target base URL uses http://, so traffic is unencrypted.",
                "Serve the whole site over HTTPS and redirect HTTP to HTTPS."))
            return
        host = self.host.split(":")[0]
        port = urlparse(self.base).port or 443
        # certificate
        try:
            ctx = ssl.create_default_context()
            if self.args.insecure:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=self.args.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ss:
                    cert = ss.getpeercert()
                    proto = ss.version()
            # negotiated protocol: flag anything below TLS 1.2
            if proto in ("SSLv3", "TLSv1", "TLSv1.1"):
                self.add(Finding(f"Weak TLS protocol negotiated ({proto})", "High", "A02", self.base,
                                 f"The default handshake negotiated {proto}, which is deprecated and insecure.",
                                 "Require TLS 1.2+ (prefer TLS 1.3) and disable SSLv3/TLS 1.0/1.1."))
            if cert and not self.args.insecure:
                na = cert.get("notAfter")
                if na:
                    exp = dt.datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
                    days = (exp - dt.datetime.now(dt.timezone.utc)).days
                    if days < 0:
                        self.add(Finding("TLS certificate expired", "High", "A02", self.base,
                                         f"Certificate expired on {na}.",
                                         "Renew the TLS certificate and automate renewal."))
                    elif days < 15:
                        self.add(Finding("TLS certificate expiring soon", "Low", "A02", self.base,
                                         f"Certificate expires in {days} day(s) ({na}).",
                                         "Renew the certificate before it expires."))
        except ssl.SSLCertVerificationError as e:
            self.add(Finding("TLS certificate validation failed", "High", "A02", self.base,
                             str(e), "Install a valid certificate matching the hostname from a trusted CA."))
        except Exception as e:
            if self.args.debug:
                print(f"    [!] tls cert: {e}", file=sys.stderr)

        # actively probe whether the server still ACCEPTS TLS 1.0 / 1.1
        for name, ver in [("TLS 1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
                          ("TLS 1.1", getattr(ssl.TLSVersion, "TLSv1_1", None))]:
            if ver is None:
                continue
            result = self._probe_tls_version(host, port, ver)
            if result == "accepted":
                self.add(Finding(f"Weak TLS protocol supported ({name})", "Medium", "A02",
                                 self.base, f"The server completed a handshake using {name}.",
                                 "Disable TLS 1.0/1.1; require TLS 1.2+ (prefer 1.3)."))
            elif result == "untestable" and self.args.debug:
                print(f"    [i] Could not test {name} (local OpenSSL has it disabled).", file=sys.stderr)

    def _probe_tls_version(self, host, port, ver):
        """Return 'accepted' (server spoke this old version), 'refused' (good),
        or 'untestable' (the local OpenSSL build can't offer this version)."""
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
            c.minimum_version = ver
            c.maximum_version = ver
        except (ValueError, ssl.SSLError):
            return "untestable"
        try:
            with socket.create_connection((host, port), timeout=self.args.timeout) as sock:
                with c.wrap_socket(sock, server_hostname=host):
                    return "accepted"
        except ssl.SSLError as e:
            # local OpenSSL refusing to even send the old ClientHello vs server rejecting it
            if re.search(r"no protocols available|unsupported protocol|version too low", str(e), re.I):
                return "untestable"
            return "refused"
        except Exception:
            return "refused"

    def check_http_redirect(self):
        # does http:// redirect to https:// ?
        url = f"http://{self.host}/"
        r = self.get(url, allow_redirects=False)
        if isinstance(r, Exception):
            return
        loc = r.headers.get("Location", "")
        if r.status_code in (301, 302, 307, 308) and loc.startswith("https://"):
            return
        if r.status_code < 400:
            self.add(Finding("HTTP not redirected to HTTPS", "Medium", "A02", url,
                             f"http:// returned {r.status_code} without redirecting to https://.",
                             "Force a 301 redirect from HTTP to HTTPS on every path."))

    # ------------------------------------------------------------------ #
    # A05 – security headers / misconfig
    # ------------------------------------------------------------------ #
    def check_security_headers(self):
        r = self.get(self.base + "/")
        if isinstance(r, Exception):
            r = self.page_response.get(self.start_url)
        if r is None:
            return
        h = {k.lower(): v for k, v in r.headers.items()}
        checks = [
            ("content-security-policy", "Medium", "Missing Content-Security-Policy header",
             "Add a Content-Security-Policy to mitigate XSS and data injection."),
            ("x-frame-options", "Medium", "Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
             "Set X-Frame-Options: DENY or a CSP frame-ancestors directive."),
            ("x-content-type-options", "Low", "Missing X-Content-Type-Options header",
             "Set X-Content-Type-Options: nosniff."),
            ("strict-transport-security", "Medium", "Missing HTTP Strict Transport Security (HSTS)",
             "Set Strict-Transport-Security with a long max-age and includeSubDomains."),
            ("referrer-policy", "Low", "Missing Referrer-Policy header",
             "Set Referrer-Policy (e.g. strict-origin-when-cross-origin)."),
            ("permissions-policy", "Low", "Missing Permissions-Policy header",
             "Set a Permissions-Policy to restrict powerful browser features."),
        ]
        # clickjacking is also satisfied by CSP frame-ancestors
        csp = h.get("content-security-policy", "")
        for name, sev, title, rem in checks:
            if name == "x-frame-options" and "frame-ancestors" in csp.lower():
                continue
            if name == "strict-transport-security" and self.scheme != "https":
                continue
            if name not in h:
                self.add(Finding(title, sev, "A05", r.url, f"Response header '{name}' not present.", rem))

        # version / tech disclosure
        for hdr, label in [("server", "Server"), ("x-powered-by", "X-Powered-By"),
                           ("x-aspnet-version", "X-AspNet-Version"),
                           ("x-aspnetmvc-version", "X-AspNetMvc-Version")]:
            if hdr in h and re.search(r"\d", h[hdr]):
                self.add(Finding(f"Technology/version disclosure via {label} header", "Low", "A06",
                                 r.url, f"{label}: {h[hdr]}",
                                 "Suppress or genericise version banners to slow down targeted attacks."))

    # ------------------------------------------------------------------ #
    # A02 / A07 – cookies
    # ------------------------------------------------------------------ #
    def check_cookies(self):
        r = self.get(self.base + "/")
        if isinstance(r, Exception):
            return
        for c in self.session.cookies:
            issues = []
            if self.scheme == "https" and not c.secure:
                issues.append("missing Secure")
            has_httponly = c.has_nonstandard_attr("HttpOnly") or c.has_nonstandard_attr("httponly")
            if not has_httponly:
                issues.append("missing HttpOnly")
            samesite = None
            for k in c._rest or {}:
                if k.lower() == "samesite":
                    samesite = c._rest[k]
            if not samesite:
                issues.append("missing SameSite")
            if issues:
                sev = "Medium" if "missing Secure" in issues or "missing HttpOnly" in issues else "Low"
                self.add(Finding(f"Insecure cookie attributes: {c.name}", sev, "A07", r.url,
                                 f"Cookie '{c.name}' is {', '.join(issues)}.",
                                 "Set Secure, HttpOnly and SameSite on session/auth cookies."))

    # ------------------------------------------------------------------ #
    # A05 / A01 – CORS
    # ------------------------------------------------------------------ #
    def check_cors(self):
        evil = "https://evil.example.com"
        r = self.get(self.base + "/", headers={"Origin": evil})
        if isinstance(r, Exception):
            return
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "")
        if acao == evil:
            sev = "High" if acac.lower() == "true" else "Medium"
            self.add(Finding("CORS reflects arbitrary Origin", sev, "A05", r.url,
                             f"Access-Control-Allow-Origin reflected '{evil}'"
                             + (" with credentials allowed." if acac.lower() == "true" else "."),
                             "Validate Origin against an allowlist; never reflect arbitrary origins with credentials."))
        elif acao == "*" and acac.lower() == "true":
            self.add(Finding("CORS wildcard with credentials", "High", "A05", r.url,
                             "Access-Control-Allow-Origin: * together with Allow-Credentials: true.",
                             "Do not combine a wildcard origin with credentialed CORS."))

    # ------------------------------------------------------------------ #
    # A05 – HTTP methods
    # ------------------------------------------------------------------ #
    def check_http_methods(self):
        r = self.get(self.base + "/", method="OPTIONS", allow_redirects=False)
        if isinstance(r, Exception):
            return
        allow = r.headers.get("Allow", "") + "," + r.headers.get("Access-Control-Allow-Methods", "")
        risky = [m for m in ["PUT", "DELETE", "TRACE", "CONNECT", "PATCH"] if m in allow.upper()]
        if "TRACE" in risky:
            self.add(Finding("HTTP TRACE method enabled", "Medium", "A05", r.url,
                             f"Allow: {allow.strip(',')}", "Disable TRACE to prevent Cross-Site Tracing."))
        other = [m for m in risky if m != "TRACE"]
        if other:
            self.add(Finding(f"Potentially unsafe HTTP methods advertised: {', '.join(other)}", "Low", "A05",
                             r.url, f"Allow: {allow.strip(',')}",
                             "Expose only the HTTP methods each endpoint needs."))

    # ------------------------------------------------------------------ #
    # A05 / A01 – exposed sensitive paths
    # ------------------------------------------------------------------ #
    def check_sensitive_paths(self):
        def probe(path):
            url = urljoin(self.base + "/", path.lstrip("/"))
            r = self.get(url, allow_redirects=False)
            if isinstance(r, Exception):
                return
            if r.status_code == 200 and r.content:
                body = r.text[:400]
                ctype = r.headers.get("Content-Type", "").lower()
                looks_html = body.lstrip().lower().startswith(("<!doctype", "<html")) or "text/html" in ctype
                sev = note = None
                # signature-based (avoids SPA/catch-all false positives)
                if path in ("/admin", "/administrator") and looks_html and len(r.content) > 2000:
                    sev, note = "Info", "returned a page (may be a generic app route)"
                elif path.endswith("/.git/HEAD") and "ref:" in body:
                    sev, note = "High", "exposed Git repository (/.git/) — source code reconstructable"
                elif path.endswith("/.git/config") and "[core]" in body:
                    sev, note = "High", "exposed Git config (/.git/) — repo & possibly remotes/creds"
                elif ".env" in path and "=" in body and not looks_html:
                    sev, note = "Critical", "exposed environment file with configuration/secrets"
                elif "phpinfo" in path or "info.php" in path:
                    if "phpinfo()" in body.lower() or "PHP Version" in body:
                        sev, note = "High", "phpinfo() exposed (full environment disclosure)"
                elif "actuator/" in path and ("{" in body or "json" in ctype):
                    sev, note = ("Critical", "Spring actuator leaking config/secrets or heap dump") \
                        if re.search(r"env|heapdump|configprops", path) else \
                        ("High", "Spring Boot actuator endpoint exposed")
                elif re.search(r"\.(sql|rar|zip)$|\.tar\.gz$|backup|dump|public_html", path, re.I):
                    # only flag archives/dumps that are NOT the site's HTML catch-all
                    if not looks_html and len(r.content) > 50:
                        sev, note = "Critical", "exposed database dump / backup archive"
                else:
                    # fall through to generic rules, but skip HTML catch-all responses
                    for rx, s, n in CRITICAL_FILE_RULES:
                        if rx.search(path) and not looks_html:
                            sev, note = s, n
                            break
                    if sev is None and not looks_html:
                        sev, note = "Medium", "accessible"
                if sev:
                    self.add(Finding(f"Sensitive path accessible: {path}", sev, "A05", url,
                                     f"HTTP 200 — {note}. First bytes: {body[:120]!r}",
                                     "Remove or restrict access to this path; it should not be publicly reachable."))
            # directory listing
            if r.status_code == 200 and re.search(r"<title>\s*Index of /", r.text, re.I):
                self.add(Finding(f"Directory listing enabled: {path}", "Medium", "A05", url,
                                 "Apache/nginx autoindex 'Index of /' page returned.",
                                 "Disable automatic directory listing (Options -Indexes / autoindex off)."))

        with cf.ThreadPoolExecutor(max_workers=self.args.concurrency) as ex:
            list(ex.map(probe, SENSITIVE_PATHS))

    # ------------------------------------------------------------------ #
    # Passive per-page checks
    # ------------------------------------------------------------------ #
    def check_page_passive(self, url, r):
        body = r.text if hasattr(r, "text") else ""
        # mixed content
        if url.startswith("https://"):
            mixed = re.findall(r'(?:src|href)\s*=\s*["\'](http://[^"\']+)', body, re.I)
            if mixed:
                self.add(Finding("Mixed content on HTTPS page", "Low", "A02", url,
                                 f"{len(mixed)} resource(s) loaded over http://, e.g. {mixed[0][:100]}",
                                 "Load all sub-resources over HTTPS."))
        # external scripts without SRI
        ext = re.findall(r'<script\b[^>]*\bsrc\s*=\s*["\'](https?://[^"\']+)["\'][^>]*>', body, re.I)
        for tag_src in ext:
            if urlparse(tag_src).netloc != self.host:
                seg = body[max(0, body.find(tag_src) - 80): body.find(tag_src) + len(tag_src) + 10]
                if "integrity=" not in seg:
                    self.add(Finding("External script without Subresource Integrity (SRI)", "Low", "A08", url,
                                     f"Third-party script loaded without integrity attribute: {tag_src[:100]}",
                                     "Add an integrity (SRI) hash and crossorigin to third-party scripts."))
                    break
        # password form issues
        for form in re.findall(r"<form\b.*?</form>", body, re.I | re.S):
            if re.search(r'type\s*=\s*["\']password', form, re.I):
                action = re.search(r'action\s*=\s*["\']([^"\']+)', form, re.I)
                act_url = urljoin(url, action.group(1)) if action else url
                if act_url.startswith("http://"):
                    self.add(Finding("Password form submits over HTTP", "High", "A07", url,
                                     f"Form action resolves to {act_url}",
                                     "Submit credentials only over HTTPS."))
                if re.search(r'autocomplete\s*=\s*["\']off', form, re.I) is None and \
                   re.search(r'type\s*=\s*["\']password', form, re.I):
                    pass  # autocomplete guidance changed; skip to avoid noise
        # secret / info disclosure in body
        for pat, label in SECRET_PATTERNS:
            m = re.search(pat, body)
            if m:
                self.add(Finding(f"Possible secret in page source: {label}", "High", "A02", url,
                                 f"Pattern matched near: {m.group(0)[:60]}...",
                                 "Remove secrets from client-delivered content; rotate any exposed credential."))
                break

    # ------------------------------------------------------------------ #
    # A03 – injection (reflected XSS + SQL error-based), non-destructive
    # ------------------------------------------------------------------ #
    def _param_urls(self, url):
        """Yield (url, param) candidates: existing params, else a couple of common ones."""
        p = urlparse(url)
        q = parse_qsl(p.query, keep_blank_values=True)
        if q:
            for i, (k, _) in enumerate(q):
                yield url, k
        else:
            # only probe common params on pages that look dynamic
            for k in COMMON_PARAMS[:6]:
                yield url, k

    def _inject(self, url, param, payload):
        p = urlparse(url)
        q = dict(parse_qsl(p.query, keep_blank_values=True))
        q[param] = payload
        new = p._replace(query=urlencode(q))
        return urlunparse(new)

    def check_injection(self, url):
        tested = 0
        for u, param in self._param_urls(url):
            if tested >= self.args.max_params:
                break
            tested += 1
            # reflected XSS
            xss_payload = f'"><svg/onload=1>{MARKER}'
            tu = self._inject(u, param, xss_payload)
            r = self.get(tu)
            if not isinstance(r, Exception) and getattr(r, "text", ""):
                if f'"><svg/onload=1>{MARKER}' in r.text:
                    self.add(Finding("Reflected XSS (unencoded input reflection)", "High", "A03", tu,
                                     f"Parameter '{param}' reflected the payload unencoded in the response.",
                                     "Context-encode all output and validate input; add a Content-Security-Policy.",
                                     confidence="Firm"))
                elif MARKER in r.text and html.escape(xss_payload) not in r.text and f"&lt;svg" not in r.text:
                    self.add(Finding("User input reflected in response", "Low", "A03", tu,
                                     f"Parameter '{param}' value appears in the response; verify output encoding.",
                                     "Ensure the reflected value is HTML-encoded in every context.",
                                     confidence="Tentative"))
            # SQL error-based
            base = self.get(self._inject(u, param, "1"))
            inj = self.get(self._inject(u, param, "1'\""))
            if not isinstance(inj, Exception) and getattr(inj, "text", ""):
                if SQL_ERROR_RE.search(inj.text) and (isinstance(base, Exception) or not SQL_ERROR_RE.search(base.text)):
                    m = SQL_ERROR_RE.search(inj.text)
                    self.add(Finding("SQL injection (database error disclosed)", "Critical", "A03",
                                     self._inject(u, param, "1'\""),
                                     f"Parameter '{param}' triggered a SQL error: {m.group(0)[:80]}",
                                     "Use parameterised queries/prepared statements; never build SQL from input."))

    # ------------------------------------------------------------------ #
    # A03 – POST / form parameter injection (reflected XSS + SQL error)
    # ------------------------------------------------------------------ #
    DESTRUCTIVE_RE = re.compile(r"delete|remove|destroy|drop|logout|sign[-_]?out|deactivate|/pay|/transfer", re.I)

    def _parse_forms(self, url, body):
        forms = []
        for fm in re.findall(r"<form\b.*?</form>", body, re.I | re.S):
            action = re.search(r'action\s*=\s*["\']([^"\']*)', fm, re.I)
            method = re.search(r'method\s*=\s*["\']([^"\']*)', fm, re.I)
            act = urljoin(url, action.group(1)) if action and action.group(1) else url
            meth = (method.group(1).upper() if method else "GET")
            fields, injectable = {}, []
            for inp in re.findall(r"<(?:input|textarea|select)\b[^>]*>", fm, re.I):
                name = re.search(r'name\s*=\s*["\']([^"\']+)', inp, re.I)
                if not name:
                    continue
                name = name.group(1)
                itype = (re.search(r'type\s*=\s*["\']([^"\']+)', inp, re.I) or [None, "text"])[1].lower()
                val = re.search(r'value\s*=\s*["\']([^"\']*)', inp, re.I)
                fields[name] = val.group(1) if val else ""
                if itype not in ("submit", "button", "image", "file", "reset", "checkbox", "radio", "password"):
                    injectable.append(name)
            if fields:
                forms.append((act, meth, fields, injectable))
        return forms

    def check_forms(self, url, r):
        body = getattr(r, "text", "")
        if not body or "<form" not in body.lower():
            return
        for act, meth, fields, injectable in self._parse_forms(url, body):
            if self.DESTRUCTIVE_RE.search(act) or any(self.DESTRUCTIVE_RE.search(n) for n in fields):
                continue  # don't auto-submit state-changing / money / logout forms
            send = (lambda d: self.get(act, method="POST", data=d, allow_redirects=True)) if meth == "POST" \
                else (lambda d: self.get(act, params=d, allow_redirects=True))
            for i, field in enumerate(injectable):
                if i >= self.args.max_params:
                    break
                # reflected XSS via the form
                xss = f'"><svg/onload=1>{MARKER}'
                data = dict(fields); data[field] = xss
                rr = send(data)
                if not isinstance(rr, Exception) and f'"><svg/onload=1>{MARKER}' in getattr(rr, "text", ""):
                    self.add(Finding("Reflected XSS via form field", "High", "A03", act,
                                     f"Form field '{field}' ({meth}) reflected the payload unencoded.",
                                     "Context-encode output, validate input, and set a Content-Security-Policy."))
                # SQL error via the form
                data = dict(fields); data[field] = "1'\""
                rr = send(data)
                if not isinstance(rr, Exception) and SQL_ERROR_RE.search(getattr(rr, "text", "")):
                    m = SQL_ERROR_RE.search(rr.text)
                    self.add(Finding("SQL injection via form field (database error)", "Critical", "A03", act,
                                     f"Form field '{field}' ({meth}) triggered a SQL error: {m.group(0)[:80]}",
                                     "Use parameterised queries/prepared statements for all form input."))

    # ------------------------------------------------------------------ #
    # A03 – time-based blind SQL injection (opt-in, slightly intrusive)
    # ------------------------------------------------------------------ #
    def check_blind_sqli(self, url):
        payloads = [
            "1' AND SLEEP(4)-- -", "1\" AND SLEEP(4)-- -", "1) AND SLEEP(4)-- -",
            "1' OR SLEEP(4)-- -", "1';SELECT pg_sleep(4)-- -", "1 AND SLEEP(4)",
        ]
        for u, param in self._param_urls(url):
            # baseline timing (two samples, take the min to resist jitter)
            t_base = min(self._timed(self._inject(u, param, "1")) for _ in range(2))
            if t_base is None or t_base > 3.0:
                continue  # site already slow — unreliable
            for pl in payloads:
                t = self._timed(self._inject(u, param, pl))
                if t is not None and t - t_base >= 3.5:
                    # confirm: a 0-second payload should be fast again
                    t_ctrl = self._timed(self._inject(u, param, pl.replace("4", "0")))
                    if t_ctrl is not None and t_ctrl < t_base + 1.5:
                        self.add(Finding("Blind SQL injection (time-based)", "Critical", "A03",
                                         self._inject(u, param, pl),
                                         f"Parameter '{param}': baseline {t_base:.1f}s vs {t:.1f}s with a "
                                         f"SLEEP payload (control {t_ctrl:.1f}s).",
                                         "Use parameterised queries; never concatenate input into SQL."))
                        return
            return  # one param probed per page is enough for a time-based test

    def _timed(self, url):
        t0 = time.time()
        r = self.get(url, allow_redirects=False)
        if isinstance(r, Exception):
            return None
        return time.time() - t0

    # ------------------------------------------------------------------ #
    # A03 – server-side template injection (SSTI)
    # ------------------------------------------------------------------ #
    def check_ssti(self, url):
        tested = 0
        for u, param in self._param_urls(url):
            if tested >= self.args.max_params:
                break
            tested += 1
            for pl in SSTI_PAYLOADS:
                r = self.get(self._inject(u, param, pl))
                if not isinstance(r, Exception) and SSTI_RESULT in getattr(r, "text", ""):
                    self.add(Finding("Server-Side Template Injection (SSTI)", "Critical", "A03",
                                     self._inject(u, param, pl),
                                     f"Parameter '{param}': payload {pl} was evaluated to {SSTI_RESULT}.",
                                     "Never put user input into templates; use sandboxed/logic-less templating."))
                    return

    def _candidate_params(self, url, extra_names):
        """Existing query params first, then a focused name list — de-duplicated."""
        existing = list(dict(parse_qsl(urlparse(url).query, keep_blank_values=True)))
        out = []
        for n in existing + extra_names:
            if n not in out:
                out.append(n)
        return out

    # ------------------------------------------------------------------ #
    # A01/A03 – path traversal / local file inclusion (LFI)
    # ------------------------------------------------------------------ #
    def check_path_traversal(self, url):
        tested = 0
        for param in self._candidate_params(url, FILE_PARAMS):
            if tested >= self.args.max_params:
                break
            tested += 1
            for pl in LFI_PAYLOADS:
                r = self.get(self._inject(url, param, pl))
                if not isinstance(r, Exception) and LFI_MARKER_RE.search(getattr(r, "text", "")):
                    self.add(Finding("Path traversal / Local File Inclusion", "Critical", "A01",
                                     self._inject(url, param, pl),
                                     f"Parameter '{param}': payload {pl} returned OS file contents "
                                     "(e.g. /etc/passwd or win.ini).",
                                     "Never build file paths from input; use allowlists and canonicalise paths."))
                    return

    # ------------------------------------------------------------------ #
    # A03 – OS command injection (benign read-only commands)
    # ------------------------------------------------------------------ #
    def check_cmd_injection(self, url):
        tested = 0
        for param in self._candidate_params(url, CMD_PARAMS):
            if tested >= self.args.max_params:
                break
            tested += 1
            for pl in CMD_PAYLOADS:
                r = self.get(self._inject(url, param, "1" + pl))
                if not isinstance(r, Exception) and CMD_MARKER_RE.search(getattr(r, "text", "")):
                    self.add(Finding("OS command injection", "Critical", "A03",
                                     self._inject(url, param, "1" + pl),
                                     f"Parameter '{param}': payload '{pl}' executed a shell command "
                                     "(output of id/whoami/type seen in the response).",
                                     "Never pass input to a shell; use safe APIs and strict allowlists."))
                    return

    # ------------------------------------------------------------------ #
    # A03 – boolean-based blind SQL injection (no error needed)
    # ------------------------------------------------------------------ #
    def check_boolean_sqli(self, url):
        def sig(text):
            return len(text or "")
        for u, param in self._param_urls(url):
            base = self.get(self._inject(u, param, "1"))
            if isinstance(base, Exception) or not getattr(base, "text", ""):
                continue
            b = sig(base.text)
            true_r = self.get(self._inject(u, param, "1' AND '1'='1"))
            false_r = self.get(self._inject(u, param, "1' AND '1'='2"))
            if isinstance(true_r, Exception) or isinstance(false_r, Exception):
                continue
            t, f = sig(true_r.text), sig(false_r.text)
            # TRUE page ~= baseline, FALSE page clearly different -> likely injectable
            if abs(t - b) <= max(8, b * 0.02) and abs(t - f) > max(40, b * 0.1):
                # confirm with a second, different pair to cut false positives
                t2 = sig(getattr(self.get(self._inject(u, param, "1' OR '7'='7")), "text", "") or "")
                f2 = sig(getattr(self.get(self._inject(u, param, "1' OR '7'='8")), "text", "") or "")
                if abs(t2 - f2) > max(40, b * 0.1):
                    self.add(Finding("Blind SQL injection (boolean-based)", "Critical", "A03",
                                     self._inject(u, param, "1' AND '1'='2"),
                                     f"Parameter '{param}': TRUE and FALSE conditions return different "
                                     f"responses (baseline {b}, true {t}, false {f} bytes).",
                                     "Use parameterised queries; never concatenate input into SQL.",
                                     confidence="Tentative"))
                    return
            return  # one param per page is enough for this differential test

    # ------------------------------------------------------------------ #
    # A05 – GraphQL introspection enabled
    # ------------------------------------------------------------------ #
    def check_graphql(self):
        query = {"query": "{__schema{types{name}}}"}
        for ep in GRAPHQL_ENDPOINTS:
            url = urljoin(self.base + "/", ep.lstrip("/"))
            r = self.get(url, method="POST", json=query, allow_redirects=False)
            if isinstance(r, Exception):
                continue
            body = getattr(r, "text", "")
            if "__schema" in body and ("types" in body or "queryType" in body):
                self.add(Finding("GraphQL introspection enabled", "Medium", "A05", url,
                                 "The GraphQL endpoint answered an introspection query, exposing the full schema.",
                                 "Disable introspection in production and require auth on the GraphQL endpoint."))
                return

    # ------------------------------------------------------------------ #
    # A01 – Host header injection
    # ------------------------------------------------------------------ #
    def check_host_header(self):
        evil = "evil.example.com"
        for hdr in ("Host", "X-Forwarded-Host"):
            r = self.get(self.base + "/", headers={hdr: evil}, allow_redirects=False)
            if isinstance(r, Exception):
                continue
            loc = r.headers.get("Location", "")
            body = getattr(r, "text", "")[:4000]
            if evil in loc or re.search(r'(?:href|src|action)\s*=\s*["\']https?://' + re.escape(evil), body):
                self.add(Finding(f"Host header injection ({hdr})", "Medium", "A01", self.base,
                                 f"The server reflected a spoofed {hdr}: {evil} into a redirect/links.",
                                 "Validate the Host header against an allowlist of expected domains."))
                return

    # ------------------------------------------------------------------ #
    # A06 – outdated JavaScript libraries
    # ------------------------------------------------------------------ #
    def check_js_libraries(self, url, r):
        body = getattr(r, "text", "")
        for name, rx, safe in JS_LIBS:
            m = rx.search(body)
            if not m:
                continue
            try:
                ver = tuple(int(x) for x in m.group(1).split("."))
            except ValueError:
                continue
            if ver < safe:
                self.add(Finding(f"Outdated JavaScript library: {name} {m.group(1)}", "Medium", "A06", url,
                                 f"{name} {m.group(1)} is below {'.'.join(map(str, safe))} and has known CVEs.",
                                 f"Upgrade {name} to {'.'.join(map(str, safe))} or later."))

    # ------------------------------------------------------------------ #
    # A01 – CSRF token missing on forms (passive)
    # ------------------------------------------------------------------ #
    def check_csrf(self, url, r):
        body = getattr(r, "text", "")
        if "<form" not in body.lower():
            return
        for act, meth, fields, injectable in self._parse_forms(url, body):
            if meth != "POST":
                continue
            if self.DESTRUCTIVE_RE.search(act):
                continue
            if any(re.search(r"csrf|token|authenticity|nonce|__requestverification", n, re.I) for n in fields):
                continue
            self.add(Finding("Form without CSRF token", "Medium", "A01", act,
                             f"POST form (action {act}) has no anti-CSRF token field among: "
                             f"{', '.join(list(fields)[:8])}.",
                             "Add a per-session CSRF token to state-changing forms and verify it server-side."))
            return  # one per page is enough

    # ------------------------------------------------------------------ #
    # A09 – information disclosure (passive)
    # ------------------------------------------------------------------ #
    def check_info_disclosure(self, url, r):
        body = getattr(r, "text", "")
        ip = PRIVATE_IP_RE.search(body)
        if ip:
            self.add(Finding("Internal/private IP address disclosed", "Low", "A09", url,
                             f"Response exposes an internal IP: {ip.group(0)}",
                             "Strip internal hostnames/IPs from responses, errors and comments."))
        for c in COMMENT_RE.findall(body):
            h = COMMENT_HINT_RE.search(c)
            if h:
                self.add(Finding("Sensitive data in HTML comment", "Low", "A09", url,
                                 f"HTML comment mentions '{h.group(0)}': {c.strip()[:80]}",
                                 "Remove developer comments and secrets from production HTML."))
                break
        emails = set(EMAIL_RE.findall(body))
        emails = {e for e in emails if not e.lower().endswith((".png", ".jpg", ".gif", ".svg", ".webp"))}
        if emails:
            self.add(Finding("Email address(es) disclosed in page", "Info", "A09", url,
                             f"{len(emails)} email(s) found, e.g. {sorted(emails)[0]}",
                             "Exposed emails aid phishing/spam; use forms or obfuscation if not intended."))

    # ------------------------------------------------------------------ #
    # A05 – source/backup file disclosure (active)
    # ------------------------------------------------------------------ #
    def check_backup_files(self, url):
        p = urlparse(url)
        seg = p.path.rsplit("/", 1)[-1]
        if "." not in seg:  # only test real file URLs (app.js, config.php, ...)
            return
        tested = 0
        for suf in BACKUP_SUFFIXES:
            if tested >= 4:
                break
            tested += 1
            cand = urlunparse(p._replace(query="")) + suf
            rr = self.get(cand, allow_redirects=False)
            if isinstance(rr, Exception) or rr.status_code != 200 or not rr.content:
                continue
            ctype = rr.headers.get("Content-Type", "").lower()
            looks_html = rr.text.lstrip().lower().startswith(("<!doctype", "<html"))
            if not looks_html or "text/plain" in ctype:
                self.add(Finding("Backup / source file exposed", "High", "A05", cand,
                                 f"HTTP 200 for {cand} — a backup/source copy is downloadable.",
                                 "Remove editor/backup files from the web root; block ~ .bak .old etc."))
                return

    # ------------------------------------------------------------------ #
    # A01 – open redirect
    # ------------------------------------------------------------------ #
    def check_open_redirect(self, url):
        redir_params = ["redirect", "url", "next", "return", "returnUrl", "dest", "r", "u", "go"]
        p = urlparse(url)
        existing = dict(parse_qsl(p.query, keep_blank_values=True))
        candidates = [k for k in existing if k.lower() in [x.lower() for x in redir_params]]
        candidates = candidates or redir_params[:4]
        target = "https://evil.example.com/"
        tested = 0
        for param in candidates:
            if tested >= self.args.max_params:
                break
            tested += 1
            tu = self._inject(url, param, target)
            r = self.get(tu, allow_redirects=False)
            if isinstance(r, Exception):
                continue
            loc = r.headers.get("Location", "")
            if r.status_code in (301, 302, 303, 307, 308) and loc.startswith("https://evil.example.com"):
                self.add(Finding("Open redirect", "Medium", "A01", tu,
                                 f"Parameter '{param}' redirected to the attacker-controlled URL ({loc}).",
                                 "Allowlist redirect destinations or use indirect (mapped) redirect keys."))

    # ------------------------------------------------------------------ #
    # A05 / A09 – verbose error / stack-trace disclosure  [EXAMPLE CHECK]
    # ------------------------------------------------------------------ #
    # Sends one benign "bad" value into each candidate param and looks for a
    # framework stack trace / verbose error leaking in the response. This is the
    # template to copy for new checks: request -> inspect -> self.add(Finding(...)).
    def check_error_disclosure(self, url):
        tested = 0
        for u, param in self._param_urls(url):
            if tested >= self.args.max_params:
                break
            tested += 1
            probe = self._inject(u, param, "%27%22[]{}$")  # odd chars, non-destructive
            r = self.get(probe)
            if isinstance(r, Exception) or not getattr(r, "text", ""):
                continue
            m = STACKTRACE_RE.search(r.text)
            if m and not SQL_ERROR_RE.search(r.text):  # SQLi has its own check
                self.add(Finding(
                    "Verbose error / stack trace disclosed", "Medium", "A05", probe,
                    f"Parameter '{param}' triggered a server error leaking internals: "
                    f"{m.group(0)[:90]}",
                    "Return generic error pages; log details server-side only; disable debug mode."))
                return  # one is enough per page

    # ------------------------------------------------------------------ #
    # Manual / non-automatable notes
    # ------------------------------------------------------------------ #
    def note_manual(self):
        notes = [
            ("A04", "Insecure Design — requires manual review",
             "Business-logic flaws, missing rate limiting, and weak workflows can't be found by a black-box "
             "scanner. Review authentication flows, password reset, and critical transactions by hand."),
            ("A09", "Security Logging & Monitoring — requires internal review",
             "Whether attacks are logged and alerted on cannot be judged from outside. Confirm logging, "
             "alerting and retention with the ops/security team."),
            ("A10", "SSRF — requires authenticated / parameter review",
             "Server-Side Request Forgery usually needs a feature that fetches a user-supplied URL (webhooks, "
             "image fetchers, PDF renderers). Review any such endpoint manually, ideally with an out-of-band canary."),
        ]
        for owasp, title, body in notes:
            self.add(Finding(title, "Info", owasp, self.base, body,
                             "Covered by manual testing, not this automated pass.", confidence="Tentative"))


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

SEV_COLOR = {"Critical": "#b3123a", "High": "#e8512a", "Medium": "#e0a400",
             "Low": "#3a86c8", "Info": "#6b7280"}


def render_html(scanner: Scanner, findings) -> str:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] += 1
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows = []
    for i, f in enumerate(findings, 1):
        rows.append(f"""
        <tr class="sev-{f.severity.lower()}">
          <td>{i}</td>
          <td><span class="pill" style="background:{SEV_COLOR[f.severity]}">{f.severity}</span></td>
          <td>{html.escape(OWASP.get(f.owasp, f.owasp))}</td>
          <td class="title">{html.escape(f.title)}<div class="conf">{f.confidence}</div></td>
          <td class="url"><a href="{html.escape(f.url)}">{html.escape(f.url[:90])}</a></td>
          <td class="ev">{html.escape(f.evidence)}</td>
          <td class="rem">{html.escape(f.remediation)}</td>
        </tr>""")
    summary_cards = "".join(
        f'<div class="card" style="border-color:{SEV_COLOR[s]}"><div class="n" style="color:{SEV_COLOR[s]}">{counts[s]}</div><div class="l">{s}</div></div>'
        for s in SEVERITY_ORDER)
    pages = "".join(f"<li>{html.escape(u)}</li>" for u in scanner.visited[:60])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Aditya Scan — {html.escape(scanner.host)}</title>
<style>
 :root{{color-scheme:light dark}}
 *{{box-sizing:border-box}}
 body{{font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;color:#1b1f24;background:#f6f7f9}}
 header{{background:#0f1720;color:#e9eef5;padding:28px 32px}}
 header h1{{margin:0 0 4px;font-size:22px}}
 header .meta{{color:#9fb0c3;font-size:13px}}
 .wrap{{max-width:1200px;margin:0 auto;padding:24px 32px}}
 .cards{{display:flex;gap:12px;flex-wrap:wrap;margin:-40px 0 24px}}
 .card{{background:#fff;border-top:4px solid;border-radius:10px;padding:14px 20px;min-width:96px;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
 .card .n{{font-size:28px;font-weight:700}} .card .l{{font-size:12px;color:#5b6572;text-transform:uppercase;letter-spacing:.04em}}
 table{{width:100%;border-collapse:collapse;background:#fff;border-radius:10px;overflow:hidden;box-shadow:0 1px 3px rgba(0,0,0,.08)}}
 th,td{{text-align:left;padding:10px 12px;vertical-align:top;border-bottom:1px solid #eceef1;font-size:13px}}
 th{{background:#f0f2f5;font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:#5b6572}}
 .pill{{color:#fff;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;white-space:nowrap}}
 .title{{font-weight:600;max-width:220px}} .conf{{font-weight:400;color:#8a94a0;font-size:11px}}
 .url a{{color:#2563c9;text-decoration:none;word-break:break-all}} .ev,.rem{{max-width:300px;color:#39424d}}
 .notice{{background:#fff8e6;border:1px solid #f0d58a;border-radius:8px;padding:12px 16px;margin:18px 0;font-size:13px}}
 ul.pg{{columns:2;font-size:12px;color:#5b6572}} footer{{color:#8a94a0;font-size:12px;padding:20px 32px;text-align:center}}
 @media (prefers-color-scheme:dark){{body{{background:#10141a;color:#dce3ea}}.card,table{{background:#1a2029}}th{{background:#222a35;color:#9fb0c3}}td{{border-color:#273040}}.notice{{background:#2a2410;border-color:#5a4d1e}}}}
</style></head><body>
<header>
 <h1>Aditya Scan — OWASP Top 10 Report</h1>
 <div class="meta"><b>Target:</b> {html.escape(scanner.base)} &nbsp;·&nbsp; <b>Generated:</b> {now}
 &nbsp;·&nbsp; <b>Pages crawled:</b> {len(scanner.visited)} &nbsp;·&nbsp; <b>Findings:</b> {len(findings)}</div>
</header>
<div class="wrap">
 <div class="cards">{summary_cards}</div>
 <div class="notice"><b>Authorization:</b> {html.escape(scanner.args.auth_note)}<br>
 <b>Scan mode:</b> {html.escape(scanner.auth_desc)}<br>
 This report is from an automated, non-intrusive black-box pass. Confirm each finding manually before acting,
 and remember A04/A09/A10 need manual review.</div>
 <table>
  <thead><tr><th>#</th><th>Severity</th><th>OWASP</th><th>Finding</th><th>Location</th><th>Evidence</th><th>Remediation</th></tr></thead>
  <tbody>{''.join(rows) if rows else '<tr><td colspan=7>No findings.</td></tr>'}</tbody>
 </table>
 <h3>Pages crawled</h3><ul class="pg">{pages}</ul>
</div>
<footer>Generated by Aditya Scan — automated black-box scanner. Verify findings before reporting.</footer>
</body></html>"""


def render_console(scanner, findings):
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    print("\n" + "=" * 64)
    print(f"  Aditya Scan  |  OWASP Top 10  |  {scanner.base}")
    print("=" * 64)
    for s in SEVERITY_ORDER:
        if counts.get(s):
            print(f"  {s:<9} {counts[s]}")
    print("-" * 64)
    for f in findings:
        if f.severity == "Info":
            continue
        print(f"  [{f.severity:<8}] {f.title}")
        print(f"             {OWASP.get(f.owasp, f.owasp)}")
        print(f"             {f.url}")
        if f.evidence:
            print(f"             evidence: {f.evidence[:120]}")
        print()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def authorize(target, args) -> str:
    host = urlparse(target).netloc
    if args.authorized:
        return f"Confirmed via --authorized flag for {host} at {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M UTC}."
    print("\n  AUTHORIZATION REQUIRED")
    print("  Only scan systems you own or are explicitly permitted to test.")
    print(f"  Target: {host}")
    try:
        ans = input(f'  Type the hostname "{host}" to confirm you are authorized: ').strip()
    except (EOFError, KeyboardInterrupt):
        ans = ""
    if ans != host:
        sys.exit("  Authorization not confirmed — aborting.")
    return f"Confirmed interactively for {host} at {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M UTC}."


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="aditya-scan",
        description="Aditya Scan — fast non-destructive OWASP Top 10 (2021) black-box scanner.",
        epilog="Only scan systems you are authorized to test.")
    ap.add_argument("target", help="Target URL, e.g. https://example.com")
    ap.add_argument("--authorized", action="store_true",
                    help="Assert you are authorized to scan the target (skips the prompt).")
    ap.add_argument("-o", "--output", default="aditya-report.html", help="HTML report path.")
    ap.add_argument("--json", dest="json_out", default=None, help="Also write findings as JSON to this path.")
    ap.add_argument("--url", dest="extra_url", action="append", metavar="URL", default=[],
                    help="Extra URL/endpoint to scan (repeatable). Use for API endpoints the crawler can't discover.")
    ap.add_argument("--urls", dest="urls_file", metavar="FILE", default=None,
                    help="File with one URL/endpoint per line to add to the scan (e.g. API endpoints).")
    ap.add_argument("--max-pages", type=int, default=25,
                    help="Max pages to crawl (default 25; --deep raises to 1000; use 0 for NO limit / whole site).")
    ap.add_argument("--max-depth", type=int, default=2, help="Max crawl depth (default 2).")
    ap.add_argument("--max-params", type=int, default=6, help="Max params to probe per page (default 6).")
    ap.add_argument("-c", "--concurrency", type=int, default=20, help="Concurrent requests (default 20).")
    ap.add_argument("--no-progress", action="store_true", help="Hide the live progress bar.")
    ap.add_argument("--timeout", type=float, default=12.0, help="Per-request timeout seconds (default 12).")
    ap.add_argument("--delay", type=float, default=0.0, help="Delay between requests in seconds (politeness).")
    ap.add_argument("--passive", action="store_true",
                    help="Passive only: no injection/redirect/form probes (headers, TLS, files, cookies).")
    ap.add_argument("--blind-sqli", action="store_true",
                    help="Also run time-based blind SQL injection probes (slower, slightly intrusive).")
    ap.add_argument("--deep", action="store_true",
                    help="DEEP scan: one command, maximum coverage — crawl far, probe every param, "
                         "forms, blind SQLi, robots/sitemap discovery. Takes much longer.")
    ap.add_argument("--insecure", action="store_true", help="Do not verify TLS certificates.")
    # --- authenticated scanning (scan behind a login) ---
    auth = ap.add_argument_group("authentication (scan behind a login)")
    auth.add_argument("--cookie", help='Session cookie(s), e.g. "SESSION=abc; other=1".')
    auth.add_argument("-H", "--header", action="append", metavar="K: V",
                      help='Extra header, repeatable, e.g. -H "Authorization: Bearer XYZ".')
    auth.add_argument("--auth-bearer", metavar="TOKEN", help="Shortcut for Authorization: Bearer TOKEN.")
    auth.add_argument("--auth-basic", metavar="USER:PASS", help="HTTP Basic auth credentials.")
    auth.add_argument("--login-url", metavar="URL", help="POST login form to this URL before scanning.")
    auth.add_argument("--login-data", metavar="DATA",
                      help='Form body for --login-url, e.g. "username=admin&password=pass".')
    auth.add_argument("--logged-in-marker", metavar="TEXT",
                      help='Text that appears only when logged in (e.g. "Logout") to verify the session.')
    ap.add_argument("--user-agent", default="aditya-scan/1.0 (authorized security testing)",
                    help="Custom User-Agent.")
    ap.add_argument("--debug", action="store_true", help="Print check errors to stderr.")
    args = ap.parse_args(argv)

    print(BANNER)

    target = args.target
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    if not urlparse(target).netloc:
        sys.exit("Invalid target URL.")

    args.auth_note = authorize(target, args)

    # Collect any explicitly-supplied URLs/endpoints (resolved against the target).
    extra = list(args.extra_url)
    if args.urls_file:
        try:
            with open(args.urls_file) as fh:
                extra += [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
        except OSError as e:
            sys.exit(f"Could not read --urls file: {e}")
    seen_e = set()
    args.extra_urls = []
    for u in extra:
        full = u if u.startswith(("http://", "https://")) else urljoin(target, u)
        if full not in seen_e:
            seen_e.add(full)
            args.extra_urls.append(full)
    if args.extra_urls:
        print(f"[*] {len(args.extra_urls)} extra URL(s) supplied — will scan these too.")

    # DEEP mode: one command, crank every knob for maximum coverage.
    if args.deep:
        # only raise limits the user didn't deliberately lower
        # raise only the limits the user didn't deliberately set higher/unlimited.
        # max_pages == 0 (unlimited) is kept as-is.
        if args.max_pages > 0:
            args.max_pages = max(args.max_pages, 1000)
        args.max_depth = max(args.max_depth, 6)
        args.max_params = max(args.max_params, 50)
        args.timeout = max(args.timeout, 20.0)
        args.blind_sqli = True
        print("[*] DEEP scan mode: full crawl, all params, forms, blind SQLi, "
              "robots/sitemap discovery. This can take a while.")

    scanner = Scanner(target, args)
    t0 = time.time()
    findings = scanner.run()
    dur = time.time() - t0

    render_console(scanner, findings)
    html_report = render_html(scanner, findings)
    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(html_report)
    print(f"  Scan finished in {dur:.1f}s — {len(findings)} finding(s).")
    print(f"  HTML report: {args.output}")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({
                "target": scanner.base,
                "generated": dt.datetime.now(dt.timezone.utc).isoformat(),
                "authorization": args.auth_note,
                "scan_mode": scanner.auth_desc,
                "pages_crawled": scanner.visited,
                "findings": [asdict(f) for f in findings],
            }, fh, indent=2)
        print(f"  JSON report: {args.json_out}")

    # exit code: 2 if High/Critical found, 1 if any, 0 if clean
    sev = {f.severity for f in findings}
    if sev & {"Critical", "High"}:
        return 2
    if sev - {"Info"}:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
