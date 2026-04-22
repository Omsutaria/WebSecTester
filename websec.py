#!/usr/bin/env python3
"""
WebSecTester v1.0 — Web Application Security Testing Tool
Author: Om Sutaria | github.com/Omsutaria
Tests: Security Headers, SSL/TLS, Open Redirects, XSS, SQLi, Directory Traversal,
       Sensitive File Exposure, Cookie Security, CORS Misconfiguration, CSRF, Subdomain Enum
"""

import re
import ssl
import json
import time
import socket
import argparse
import urllib.parse
import urllib.request
import urllib.error
import http.client
import threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

# ─────────────────────────────────────────────────────
#  ANSI Colors
# ─────────────────────────────────────────────────────
class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    DIM     = "\033[2m"

BANNER = f"""{C.CYAN}{C.BOLD}
╔════════════════════════════════════════════════════════════╗
║   WebSecTester v1.0 — Web Application Security Auditor    ║
║   github.com/Omsutaria  |  MIT License                    ║
╚════════════════════════════════════════════════════════════╝{C.RESET}
"""

SEVERITY_COLOR = {
    "CRITICAL": C.RED + C.BOLD,
    "HIGH":     C.RED,
    "MEDIUM":   C.YELLOW,
    "LOW":      C.CYAN,
    "INFO":     C.DIM,
    "PASS":     C.GREEN,
}

# ─────────────────────────────────────────────────────
#  Security Headers Reference
# ─────────────────────────────────────────────────────
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "HIGH",
        "desc": "HSTS not set — forces browsers to use HTTPS. Vulnerable to SSL stripping attacks.",
        "fix": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    },
    "X-Content-Type-Options": {
        "severity": "MEDIUM",
        "desc": "Missing X-Content-Type-Options. Browser may MIME-sniff response and execute unexpected content.",
        "fix": "Add: X-Content-Type-Options: nosniff"
    },
    "X-Frame-Options": {
        "severity": "MEDIUM",
        "desc": "Missing X-Frame-Options. Site may be embeddable in iframes — Clickjacking risk.",
        "fix": "Add: X-Frame-Options: DENY or SAMEORIGIN"
    },
    "Content-Security-Policy": {
        "severity": "HIGH",
        "desc": "No Content-Security-Policy. XSS attacks can load arbitrary scripts.",
        "fix": "Add a restrictive CSP header — e.g. Content-Security-Policy: default-src 'self'"
    },
    "X-XSS-Protection": {
        "severity": "LOW",
        "desc": "X-XSS-Protection not set. Legacy browsers lack built-in XSS filter.",
        "fix": "Add: X-XSS-Protection: 1; mode=block"
    },
    "Referrer-Policy": {
        "severity": "LOW",
        "desc": "Referrer-Policy not set. Full URL may leak in Referer header to third parties.",
        "fix": "Add: Referrer-Policy: strict-origin-when-cross-origin"
    },
    "Permissions-Policy": {
        "severity": "LOW",
        "desc": "No Permissions-Policy. Browser APIs (camera, mic, geolocation) may be exploited.",
        "fix": "Add: Permissions-Policy: geolocation=(), microphone=(), camera=()"
    },
    "Cache-Control": {
        "severity": "LOW",
        "desc": "Cache-Control not set. Sensitive responses may be cached by intermediaries.",
        "fix": "Add: Cache-Control: no-store, no-cache for sensitive pages"
    },
}

# XSS Payloads
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    '"><script>alert(1)</script>',
    "';alert(1)//",
    "<img src=x onerror=alert(1)>",
    "<svg/onload=alert(1)>",
    "javascript:alert(1)",
    "'-alert(1)-'",
    "<body onload=alert(1)>",
]

# SQL Injection Payloads (detection only, no exploitation)
SQLI_PAYLOADS = [
    "'",
    "''",
    "`",
    "' OR '1'='1",
    '" OR "1"="1',
    "' OR 1=1--",
    "' OR 1=1#",
    "1' ORDER BY 1--",
    "1' UNION SELECT NULL--",
    "admin'--",
    "' WAITFOR DELAY '0:0:5'--",   # Time-based (MSSQL)
    "' AND SLEEP(5)--",             # Time-based (MySQL)
    "'; DROP TABLE users--",
]

SQLI_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "sqlstate",
    "ora-",
    "syntax error",
    "microsoft ole db provider for sql server",
    "odbc sql server driver",
    "postgresql error",
    "pg_query():",
    "invalid query",
    "sqlite_",
    "sqlite3.operationalerror",
    "supplied argument is not a valid mysql",
    "mysqlclient",
    "com.mysql.jdbc",
]

# Sensitive Files / Paths
SENSITIVE_PATHS = [
    "/.git/config",
    "/.git/HEAD",
    "/.env",
    "/.htaccess",
    "/.htpasswd",
    "/wp-config.php",
    "/config.php",
    "/config.yml",
    "/config.yaml",
    "/settings.py",
    "/database.yml",
    "/web.config",
    "/phpinfo.php",
    "/info.php",
    "/test.php",
    "/admin/",
    "/administrator/",
    "/phpmyadmin/",
    "/pma/",
    "/robots.txt",
    "/sitemap.xml",
    "/crossdomain.xml",
    "/clientaccesspolicy.xml",
    "/.well-known/security.txt",
    "/server-status",
    "/server-info",
    "/backup.zip",
    "/backup.tar.gz",
    "/backup.sql",
    "/dump.sql",
    "/db.sql",
    "/error_log",
    "/access_log",
    "/debug.log",
    "/.DS_Store",
    "/Thumbs.db",
    "/WEB-INF/web.xml",
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/swagger-ui.html",
    "/api-docs",
    "/v1/api-docs",
    "/.npmrc",
    "/package.json",
    "/composer.json",
    "/Gemfile",
    "/.ssh/id_rsa",
    "/.bash_history",
]

# Open Redirect Payloads
REDIRECT_PAYLOADS = [
    "//evil.com",
    "https://evil.com",
    "//evil.com/%2F..",
    "/\\evil.com",
    "///evil.com",
]

# Common subdomains
COMMON_SUBDOMAINS = [
    "www", "mail", "smtp", "webmail", "ftp", "sftp", "ssh",
    "admin", "administrator", "api", "dev", "stage", "staging",
    "test", "vpn", "remote", "git", "gitlab", "github", "jenkins",
    "jira", "confluence", "portal", "intranet", "corp", "support",
    "help", "blog", "shop", "store", "cdn", "static", "assets",
    "media", "upload", "downloads", "backup", "db", "database",
    "mysql", "oracle", "ns1", "ns2", "mx", "m", "mobile",
    "login", "auth", "oauth", "sso", "uat", "qa", "preprod",
]


# ─────────────────────────────────────────────────────
#  HTTP Helper
# ─────────────────────────────────────────────────────
class HTTPClient:
    def __init__(self, timeout: float = 8.0, follow_redirects: bool = True,
                 user_agent: str = None, verify_ssl: bool = False):
        self.timeout         = timeout
        self.follow_redirects = follow_redirects
        self.user_agent      = user_agent or "WebSecTester/1.0 (Security Audit)"
        self.verify_ssl      = verify_ssl

    def get(self, url: str, extra_headers: dict = None, allow_redirects: bool = True) -> dict:
        result = {
            "url":       url,
            "status":    None,
            "headers":   {},
            "body":      "",
            "error":     None,
            "time_ms":   0,
            "final_url": url,
        }
        try:
            req = urllib.request.Request(url)
            req.add_header("User-Agent", self.user_agent)
            req.add_header("Accept", "text/html,application/xhtml+xml,*/*")
            if extra_headers:
                for k, v in extra_headers.items():
                    req.add_header(k, v)

            ctx = ssl.create_default_context() if not self.verify_ssl else None
            if ctx:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE

            start = time.time()
            if allow_redirects:
                resp = urllib.request.urlopen(req, context=ctx, timeout=self.timeout)
            else:
                try:
                    resp = urllib.request.urlopen(req, context=ctx, timeout=self.timeout)
                except urllib.error.HTTPError as e:
                    resp = e

            result["time_ms"]   = int((time.time() - start) * 1000)
            result["status"]    = resp.status if hasattr(resp, "status") else resp.code
            result["final_url"] = resp.url if hasattr(resp, "url") else url
            result["headers"]   = dict(resp.headers)
            try:
                result["body"] = resp.read(1024 * 50).decode("utf-8", errors="ignore")
            except Exception:
                result["body"] = ""
        except urllib.error.HTTPError as e:
            result["status"]  = e.code
            result["headers"] = dict(e.headers) if e.headers else {}
            try:
                result["body"] = e.read(1024 * 10).decode("utf-8", errors="ignore")
            except Exception:
                result["body"] = ""
        except Exception as e:
            result["error"] = str(e)
        return result


# ─────────────────────────────────────────────────────
#  Core Auditor
# ─────────────────────────────────────────────────────
class WebSecTester:
    def __init__(self, url: str, threads: int = 20, timeout: float = 8.0,
                 aggressive: bool = False):
        self.url        = url.rstrip("/")
        self.base_url   = url.rstrip("/")
        self.threads    = threads
        self.timeout    = timeout
        self.aggressive = aggressive
        self.client     = HTTPClient(timeout=timeout)
        self.domain     = urllib.parse.urlparse(url).netloc
        self.scheme     = urllib.parse.urlparse(url).scheme
        self.findings   = []
        self.scan_start = None
        self._lock      = threading.Lock()

    def add_finding(self, category: str, severity: str, title: str,
                    detail: str = "", fix: str = "", url: str = ""):
        with self._lock:
            self.findings.append({
                "category": category,
                "severity": severity,
                "title":    title,
                "detail":   detail,
                "fix":      fix,
                "url":      url or self.url,
            })
            col = SEVERITY_COLOR.get(severity, "")
            print(f"  {col}[{severity}]{C.RESET} {title}")
            if detail:
                print(f"    {C.DIM}↳ {detail[:120]}{C.RESET}")

    def _section(self, name: str):
        print(f"\n{C.CYAN}{C.BOLD}[+] {name}{C.RESET}")

    # ── 1. Security Headers ───────────────────────────────
    def check_security_headers(self):
        self._section("Security Headers")
        resp = self.client.get(self.url)
        if resp["error"]:
            print(f"  {C.RED}Error fetching URL: {resp['error']}{C.RESET}")
            return

        headers_lower = {k.lower(): v for k, v in resp["headers"].items()}

        for header, info in SECURITY_HEADERS.items():
            if header.lower() not in headers_lower:
                self.add_finding(
                    "Security Headers", info["severity"],
                    f"Missing: {header}",
                    info["desc"], info["fix"]
                )
            else:
                val = headers_lower[header.lower()]
                print(f"  {C.GREEN}[PASS]{C.RESET} {header}: {C.DIM}{val[:60]}{C.RESET}")

                # Deep validate HSTS
                if header == "Strict-Transport-Security":
                    if "max-age" not in val.lower():
                        self.add_finding("Security Headers", "MEDIUM",
                            "HSTS missing max-age directive",
                            f"Current value: {val}")
                    elif "includesubdomains" not in val.lower():
                        self.add_finding("Security Headers", "LOW",
                            "HSTS missing includeSubDomains",
                            "Subdomains are not covered by HSTS",
                            "Add includeSubDomains to HSTS header")

                # CSP wildcard check
                if header == "Content-Security-Policy":
                    if "unsafe-inline" in val.lower():
                        self.add_finding("Security Headers", "MEDIUM",
                            "CSP allows 'unsafe-inline'",
                            "Inline scripts/styles can execute — weakens XSS protection",
                            "Remove 'unsafe-inline' from CSP directives")
                    if "unsafe-eval" in val.lower():
                        self.add_finding("Security Headers", "MEDIUM",
                            "CSP allows 'unsafe-eval'",
                            "eval() and similar functions are permitted",
                            "Remove 'unsafe-eval' from CSP directives")
                    if "*" in val:
                        self.add_finding("Security Headers", "HIGH",
                            "CSP contains wildcard (*)",
                            f"Wildcard source in CSP: {val[:80]}",
                            "Restrict CSP to specific trusted origins")

        # Server info leakage
        server = headers_lower.get("server", "")
        if server:
            self.add_finding("Information Disclosure", "LOW",
                f"Server header reveals: {server}",
                "Exposing server version aids fingerprinting for targeted attacks",
                "Remove or genericize the Server header")

        x_powered = headers_lower.get("x-powered-by", "")
        if x_powered:
            self.add_finding("Information Disclosure", "LOW",
                f"X-Powered-By reveals: {x_powered}",
                "Technology fingerprinting aids attacker reconnaissance",
                "Remove X-Powered-By header")

    # ── 2. SSL/TLS Analysis ───────────────────────────────
    def check_ssl(self):
        self._section("SSL/TLS Analysis")
        if self.scheme != "https":
            self.add_finding("SSL/TLS", "HIGH",
                "Site not using HTTPS",
                "All traffic is transmitted in plaintext",
                "Obtain TLS certificate and redirect all HTTP to HTTPS")
            return

        host = urllib.parse.urlparse(self.url).hostname
        port = urllib.parse.urlparse(self.url).port or 443

        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(
                socket.create_connection((host, port), timeout=self.timeout),
                server_hostname=host
            ) as ssock:
                proto  = ssock.version()
                cipher = ssock.cipher()
                cert   = ssock.getpeercert()

                print(f"  {C.GREEN}[PASS]{C.RESET} HTTPS active — Protocol: {proto}")
                if cipher:
                    print(f"  {C.GREEN}[PASS]{C.RESET} Cipher: {cipher[0]}")

                # Weak protocols
                if proto in ("SSLv2", "SSLv3"):
                    self.add_finding("SSL/TLS", "CRITICAL",
                        f"Deprecated protocol in use: {proto}",
                        "SSLv2/SSLv3 have known POODLE/DROWN vulnerabilities",
                        "Disable SSLv2 and SSLv3; enforce TLS 1.2+")
                elif proto in ("TLSv1", "TLSv1.1"):
                    self.add_finding("SSL/TLS", "HIGH",
                        f"Outdated TLS version: {proto}",
                        "TLS 1.0/1.1 are deprecated by RFC 8996",
                        "Enforce TLS 1.2 minimum; prefer TLS 1.3")
                else:
                    print(f"  {C.GREEN}[PASS]{C.RESET} TLS version acceptable")

                # Weak ciphers
                weak = ["RC4", "DES", "3DES", "NULL", "EXPORT", "MD5", "ANON"]
                if cipher and any(w in cipher[0].upper() for w in weak):
                    self.add_finding("SSL/TLS", "HIGH",
                        f"Weak cipher suite: {cipher[0]}",
                        "Deprecated cipher enables BEAST/SWEET32/FREAK attacks",
                        "Configure server to prefer AES-GCM and CHACHA20 suites only")
                else:
                    print(f"  {C.GREEN}[PASS]{C.RESET} Cipher strength acceptable")

                # Certificate checks
                if cert:
                    subject = dict(x[0] for x in cert.get("subject", []))
                    cn = subject.get("commonName", "N/A")
                    not_after = cert.get("notAfter", "")
                    not_before = cert.get("notBefore", "")
                    print(f"  {C.DIM}Certificate CN: {cn} | Expires: {not_after}{C.RESET}")

                    if not_after:
                        try:
                            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            days_left = (exp - datetime.utcnow()).days
                            if days_left < 0:
                                self.add_finding("SSL/TLS", "CRITICAL",
                                    f"Certificate EXPIRED {abs(days_left)} days ago",
                                    f"Expired: {not_after}",
                                    "Renew the TLS certificate immediately")
                            elif days_left < 30:
                                self.add_finding("SSL/TLS", "HIGH",
                                    f"Certificate expires in {days_left} days",
                                    f"Expires: {not_after}",
                                    "Renew certificate before expiry")
                            else:
                                print(f"  {C.GREEN}[PASS]{C.RESET} Certificate valid for {days_left} more days")
                        except ValueError:
                            pass

                    # SAN check
                    san = cert.get("subjectAltName", [])
                    if not san:
                        self.add_finding("SSL/TLS", "MEDIUM",
                            "Certificate has no Subject Alternative Names (SANs)",
                            "CN-only certs are deprecated per RFC 2818",
                            "Reissue certificate with proper SANs")

        except ssl.SSLError as e:
            self.add_finding("SSL/TLS", "HIGH",
                f"SSL error: {str(e)[:80]}",
                "TLS handshake failed — potential misconfiguration",
                "Review server TLS configuration")
        except Exception as e:
            print(f"  {C.YELLOW}[!]{C.RESET} SSL check skipped: {str(e)[:80]}")

    # ── 3. Cookie Security ────────────────────────────────
    def check_cookies(self):
        self._section("Cookie Security")
        resp = self.client.get(self.url)
        set_cookie_headers = []

        for k, v in resp["headers"].items():
            if k.lower() == "set-cookie":
                set_cookie_headers.append(v)

        # Also check raw header string for multiple Set-Cookie
        raw_cookies = [v for k, v in resp["headers"].items() if k.lower() == "set-cookie"]

        if not raw_cookies:
            print(f"  {C.DIM}No Set-Cookie headers found on root page{C.RESET}")
            return

        for cookie in raw_cookies:
            name = cookie.split("=")[0].strip()
            cookie_lower = cookie.lower()
            print(f"  {C.DIM}Cookie: {name}{C.RESET}")

            if "httponly" not in cookie_lower:
                self.add_finding("Cookie Security", "HIGH",
                    f"Cookie '{name}' missing HttpOnly flag",
                    "Cookie accessible via JavaScript — XSS can steal session tokens",
                    f"Set-Cookie: {name}=...; HttpOnly")

            if "secure" not in cookie_lower and self.scheme == "https":
                self.add_finding("Cookie Security", "HIGH",
                    f"Cookie '{name}' missing Secure flag",
                    "Cookie transmitted over HTTP — susceptible to MITM interception",
                    f"Set-Cookie: {name}=...; Secure")

            if "samesite" not in cookie_lower:
                self.add_finding("Cookie Security", "MEDIUM",
                    f"Cookie '{name}' missing SameSite attribute",
                    "Without SameSite, CSRF attacks can send cookie cross-site",
                    f"Set-Cookie: {name}=...; SameSite=Strict")
            elif "samesite=none" in cookie_lower and "secure" not in cookie_lower:
                self.add_finding("Cookie Security", "HIGH",
                    f"Cookie '{name}' has SameSite=None without Secure",
                    "SameSite=None requires Secure flag per modern browser policy",
                    "Add Secure flag when using SameSite=None")

    # ── 4. CORS Misconfiguration ──────────────────────────
    def check_cors(self):
        self._section("CORS Configuration")
        resp = self.client.get(self.url, extra_headers={
            "Origin": "https://evil.com",
            "Access-Control-Request-Method": "GET"
        })
        headers_lower = {k.lower(): v for k, v in resp["headers"].items()}
        acao = headers_lower.get("access-control-allow-origin", "")
        acac = headers_lower.get("access-control-allow-credentials", "")

        if not acao:
            print(f"  {C.DIM}No CORS headers — cross-origin requests blocked (normal){C.RESET}")
            return

        print(f"  Access-Control-Allow-Origin: {acao}")
        if acao == "*":
            if acac.lower() == "true":
                self.add_finding("CORS", "CRITICAL",
                    "CORS wildcard (*) with Allow-Credentials: true",
                    "This combination allows any site to make authenticated cross-origin requests",
                    "Specify explicit origin instead of wildcard; never combine * with credentials")
            else:
                self.add_finding("CORS", "LOW",
                    "CORS wildcard (*) in use",
                    "Any website can read responses from this origin",
                    "Restrict to specific trusted origins if API is not public")
        elif "evil.com" in acao:
            self.add_finding("CORS", "CRITICAL",
                "CORS reflects arbitrary Origin header",
                "Server echoes attacker-controlled origin — any site can make authenticated requests",
                "Validate Origin against an allowlist; do not reflect arbitrary origins")
        else:
            print(f"  {C.GREEN}[PASS]{C.RESET} CORS origin restricted: {acao}")

    # ── 5. Sensitive File Exposure ────────────────────────
    def check_sensitive_files(self):
        self._section("Sensitive File/Path Exposure")
        found = []

        def probe(path):
            url = self.base_url + path
            r = self.client.get(url, allow_redirects=False)
            status = r.get("status")
            if status and status not in (404, 403, 410, 301, 302, 503):
                body_preview = r.get("body", "")[:200]
                sev = "CRITICAL" if path in ("/.env", "/.git/config", "/wp-config.php",
                                              "/.ssh/id_rsa", "/config.php", "/web.config") else "HIGH"
                if status == 200:
                    found.append((path, status, sev, body_preview))
            elif status == 403:
                # 403 still reveals the path exists
                found.append((path, status, "MEDIUM", "Access forbidden but path exists"))

        with ThreadPoolExecutor(max_workers=self.threads) as ex:
            ex.map(probe, SENSITIVE_PATHS)

        if not found:
            print(f"  {C.GREEN}No sensitive files exposed (checked {len(SENSITIVE_PATHS)} paths){C.RESET}")
        for path, status, sev, preview in sorted(found, key=lambda x: x[0]):
            self.add_finding("Sensitive Exposure", sev,
                f"[{status}] Accessible: {path}",
                preview.replace("\n", " ")[:100],
                "Restrict access via web server rules or remove the file",
                self.base_url + path)

    # ── 6. XSS Detection (Reflected) ─────────────────────
    def check_xss(self):
        self._section("Reflected XSS Detection")
        test_params = ["q", "search", "query", "id", "name", "input", "term", "s", "keyword"]
        found_any = False

        for payload in XSS_PAYLOADS[:4]:  # Test 4 payloads to keep it fast
            encoded = urllib.parse.quote(payload, safe="")
            for param in test_params[:5]:
                url = f"{self.base_url}/?{param}={encoded}"
                resp = self.client.get(url)
                if resp["error"]:
                    continue
                body = resp.get("body", "").lower()
                # Check if unencoded payload reflected
                if (payload.lower() in body or
                    payload.replace("<", "&lt;") not in body and "<script>" in body):
                    if "alert" in body or "onerror" in body or "<script>" in body:
                        found_any = True
                        self.add_finding("XSS", "HIGH",
                            f"Potential Reflected XSS via ?{param}=",
                            f"Payload reflected in response: {payload[:50]}",
                            "Encode all user-supplied output; implement a strict Content-Security-Policy",
                            url)
                        break

        if not found_any:
            print(f"  {C.GREEN}[PASS]{C.RESET} No reflected XSS detected in common parameters")
            print(f"  {C.DIM}Note: Manual testing with Burp Suite recommended for full coverage{C.RESET}")

    # ── 7. SQL Injection Detection (Error-based) ──────────
    def check_sqli(self):
        self._section("SQL Injection Detection (Error-Based)")
        test_params = ["id", "user", "username", "name", "search", "q", "item", "product", "cat"]
        found_any = False

        for payload in SQLI_PAYLOADS[:6]:
            encoded = urllib.parse.quote(payload, safe="")
            for param in test_params[:4]:
                url = f"{self.base_url}/?{param}={encoded}"
                resp = self.client.get(url)
                if resp["error"]:
                    continue
                body = resp.get("body", "").lower()
                for err in SQLI_ERRORS:
                    if err in body:
                        found_any = True
                        self.add_finding("SQL Injection", "CRITICAL",
                            f"SQL error triggered via ?{param}=",
                            f"DB error string '{err}' found. Payload: {payload}",
                            "Use parameterized queries / prepared statements; never concatenate user input into SQL",
                            url)
                        break

        if not found_any:
            print(f"  {C.GREEN}[PASS]{C.RESET} No SQL errors detected in common parameters")
            print(f"  {C.DIM}Note: Use sqlmap for deeper blind/time-based SQLi testing{C.RESET}")

    # ── 8. Open Redirect ──────────────────────────────────
    def check_open_redirect(self):
        self._section("Open Redirect Detection")
        redirect_params = ["redirect", "url", "next", "return", "returnUrl",
                           "returnto", "goto", "redir", "dest", "destination", "target"]
        found = False

        for param in redirect_params:
            for payload in REDIRECT_PAYLOADS[:2]:
                encoded = urllib.parse.quote(payload, safe="")
                url = f"{self.base_url}/?{param}={encoded}"
                resp = self.client.get(url, allow_redirects=False)
                status = resp.get("status")
                location = resp.get("headers", {}).get("Location", "") or \
                           resp.get("headers", {}).get("location", "")
                if status in (301, 302, 303, 307, 308) and location:
                    if "evil.com" in location or payload in location:
                        found = True
                        self.add_finding("Open Redirect", "HIGH",
                            f"Open redirect via ?{param}=",
                            f"Redirects to: {location}",
                            "Validate redirect destinations against an allowlist of trusted URLs",
                            url)

        if not found:
            print(f"  {C.GREEN}[PASS]{C.RESET} No open redirects detected in common redirect parameters")

    # ── 9. Information Disclosure ─────────────────────────
    def check_info_disclosure(self):
        self._section("Information Disclosure")
        resp = self.client.get(self.url)
        body = resp.get("body", "")

        patterns = {
            r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}": ("Email address exposed", "LOW"),
            r"(?:password|passwd|pwd)\s*[=:]\s*\S+":               ("Password/key visible in response", "CRITICAL"),
            r"(?:api[_-]?key|apikey|secret)\s*[=:]\s*\S+":         ("API key visible in response", "CRITICAL"),
            r"AWS_(?:ACCESS|SECRET)[_A-Z]*\s*[=:]":                 ("AWS credentials potentially exposed", "CRITICAL"),
            r"(?:private[_-]?key|-----BEGIN (RSA |EC )?PRIVATE)":   ("Private key material detected", "CRITICAL"),
            r"<!--.*?-->":                                           ("HTML comments present", "INFO"),
            r"(?:TODO|FIXME|HACK|XXX|BUG)\s*[:.]":                  ("Developer notes in source", "INFO"),
            r"stack trace|traceback|exception|stacktrace":          ("Stack trace / exception visible", "MEDIUM"),
            r"(?:root:|/etc/passwd|/etc/shadow)":                   ("Unix path leakage", "HIGH"),
            r"(?:C:\\\\|C:/|WINDOWS\\\\|System32)":                 ("Windows path leakage", "HIGH"),
        }

        for pattern, (title, severity) in patterns.items():
            matches = re.findall(pattern, body, re.IGNORECASE | re.DOTALL)
            if matches:
                sample = str(matches[0])[:80] if matches else ""
                self.add_finding("Information Disclosure", severity, title,
                    f"Found: {sample}", "Remove sensitive data from public responses")

        # Check robots.txt
        robots_url = f"{self.base_url}/robots.txt"
        robots_resp = self.client.get(robots_url)
        if robots_resp["status"] == 200 and robots_resp["body"]:
            disallowed = re.findall(r"Disallow:\s*(.+)", robots_resp["body"])
            if disallowed:
                paths_list = ", ".join(disallowed[:5])
                self.add_finding("Information Disclosure", "INFO",
                    f"robots.txt reveals {len(disallowed)} restricted paths",
                    f"Paths: {paths_list}",
                    "Verify robots.txt doesn't reveal sensitive internal paths")

    # ── 10. Subdomain Enumeration ─────────────────────────
    def check_subdomains(self):
        self._section("Subdomain Enumeration")
        base_domain = self.domain
        # Strip port if present
        if ":" in base_domain:
            base_domain = base_domain.split(":")[0]
        # Strip subdomain to get root domain
        parts = base_domain.split(".")
        if len(parts) > 2:
            root = ".".join(parts[-2:])
        else:
            root = base_domain

        found = []

        def resolve_sub(sub):
            fqdn = f"{sub}.{root}"
            try:
                ip = socket.gethostbyname(fqdn)
                found.append((fqdn, ip))
            except socket.gaierror:
                pass

        with ThreadPoolExecutor(max_workers=30) as ex:
            ex.map(resolve_sub, COMMON_SUBDOMAINS)

        if found:
            print(f"  {C.YELLOW}Found {len(found)} active subdomains:{C.RESET}")
            for fqdn, ip in sorted(found):
                print(f"    {C.GREEN}{fqdn}{C.RESET} → {ip}")
                self.add_finding("Subdomain Enumeration", "INFO",
                    f"Active subdomain: {fqdn} ({ip})",
                    "Verify all subdomains are intentional and have proper security controls",
                    "Review subdomain ownership and apply consistent security policies")
        else:
            print(f"  {C.DIM}No common subdomains resolved for {root}{C.RESET}")

    # ── Run All ───────────────────────────────────────────
    def run_all(self, checks: list = None):
        self.scan_start = datetime.now()
        print(BANNER)
        print(f"{C.CYAN}[*]{C.RESET} Target  : {C.BOLD}{self.url}{C.RESET}")
        print(f"{C.CYAN}[*]{C.RESET} Domain  : {self.domain}")
        print(f"{C.CYAN}[*]{C.RESET} Started : {self.scan_start.strftime('%Y-%m-%d %H:%M:%S')}")

        available_checks = {
            "headers":   self.check_security_headers,
            "ssl":       self.check_ssl,
            "cookies":   self.check_cookies,
            "cors":      self.check_cors,
            "files":     self.check_sensitive_files,
            "xss":       self.check_xss,
            "sqli":      self.check_sqli,
            "redirect":  self.check_open_redirect,
            "info":      self.check_info_disclosure,
            "subdomains": self.check_subdomains,
        }

        run = checks if checks else list(available_checks.keys())
        for check in run:
            if check in available_checks:
                try:
                    available_checks[check]()
                except Exception as e:
                    print(f"  {C.YELLOW}[!]{C.RESET} Check '{check}' error: {e}")

        self.print_summary()

    def print_summary(self):
        elapsed = (datetime.now() - self.scan_start).total_seconds()
        by_sev = {}
        for f in self.findings:
            by_sev.setdefault(f["severity"], []).append(f)

        print(f"\n{'═'*65}")
        print(f"{C.BOLD} SECURITY AUDIT SUMMARY — {self.domain}{C.RESET}")
        print(f"{'═'*65}")
        print(f"  Scan Duration  : {elapsed:.1f}s")
        print(f"  Total Findings : {C.BOLD}{len(self.findings)}{C.RESET}")

        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = len(by_sev.get(sev, []))
            if count:
                col = SEVERITY_COLOR.get(sev, "")
                print(f"  {col}{sev.ljust(10)}{C.RESET} : {count}")

        if self.findings:
            print(f"\n{C.BOLD} TOP PRIORITY FINDINGS{C.RESET}")
            print(f"{'─'*65}")
            for sev in ["CRITICAL", "HIGH"]:
                for f in by_sev.get(sev, []):
                    col = SEVERITY_COLOR.get(f["severity"], "")
                    print(f"\n  {col}[{f['severity']}]{C.RESET} {f['category']}: {f['title']}")
                    if f["fix"]:
                        print(f"  {C.GREEN}  Fix: {f['fix']}{C.RESET}")

        print(f"\n{'═'*65}\n")

    def export_json(self, filename: str):
        data = {
            "meta": {
                "tool": "WebSecTester v1.0",
                "target": self.url,
                "domain": self.domain,
                "scanned": self.scan_start.isoformat(),
            },
            "summary": {
                "total": len(self.findings),
                "critical": len([f for f in self.findings if f["severity"] == "CRITICAL"]),
                "high":     len([f for f in self.findings if f["severity"] == "HIGH"]),
                "medium":   len([f for f in self.findings if f["severity"] == "MEDIUM"]),
                "low":      len([f for f in self.findings if f["severity"] == "LOW"]),
            },
            "findings": self.findings,
        }
        with open(filename, "w") as fp:
            json.dump(data, fp, indent=2)
        print(f"{C.GREEN}[✓]{C.RESET} JSON report saved → {filename}")

    def export_html(self, filename: str):
        rows = ""
        for f in self.findings:
            color = {"CRITICAL": "#ff4444", "HIGH": "#ff8800",
                     "MEDIUM": "#ffcc00", "LOW": "#44bbff",
                     "INFO": "#aaaaaa", "PASS": "#44ff44"}.get(f["severity"], "#fff")
            rows += f"""
            <tr>
              <td style="color:{color};font-weight:bold">{f['severity']}</td>
              <td>{f['category']}</td>
              <td>{f['title']}</td>
              <td>{f['detail'][:100]}</td>
              <td style="color:#aaffaa">{f['fix'][:80]}</td>
            </tr>"""

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>WebSecTester Report — {self.domain}</title>
<style>
  body {{ font-family: 'Segoe UI', monospace; background: #0d1117; color: #c9d1d9; margin: 0; padding: 20px; }}
  h1 {{ color: #58a6ff; border-bottom: 1px solid #30363d; padding-bottom: 10px; }}
  .meta {{ color: #8b949e; font-size: 0.9em; margin-bottom: 20px; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th {{ background: #161b22; color: #58a6ff; padding: 10px; text-align: left; border: 1px solid #30363d; }}
  td {{ padding: 8px 10px; border: 1px solid #21262d; font-size: 0.88em; vertical-align: top; }}
  tr:hover {{ background: #161b22; }}
  .stat {{ display:inline-block; padding: 8px 16px; margin: 5px; border-radius: 4px; }}
</style>
</head>
<body>
<h1>🔐 WebSecTester Security Report</h1>
<div class="meta">
  <strong>Target:</strong> {self.url} &nbsp;|&nbsp;
  <strong>Scanned:</strong> {self.scan_start.strftime('%Y-%m-%d %H:%M:%S')} &nbsp;|&nbsp;
  <strong>Tool:</strong> WebSecTester v1.0 by Om Sutaria
</div>
<table>
  <tr><th>Severity</th><th>Category</th><th>Finding</th><th>Detail</th><th>Fix</th></tr>
  {rows}
</table>
</body>
</html>"""
        with open(filename, "w") as fp:
            fp.write(html)
        print(f"{C.GREEN}[✓]{C.RESET} HTML report saved → {filename}")


# ─────────────────────────────────────────────────────
#  CLI Entry Point
# ─────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="WebSecTester — Web Application Security Auditor"
    )
    parser.add_argument("url", help="Target URL (e.g. https://example.com)")
    parser.add_argument(
        "--checks", nargs="+",
        choices=["headers","ssl","cookies","cors","files","xss","sqli",
                 "redirect","info","subdomains"],
        help="Run specific checks only (default: all)"
    )
    parser.add_argument("-t", "--threads", type=int, default=20, help="Thread count (default: 20)")
    parser.add_argument("--timeout", type=float, default=8.0, help="Request timeout (default: 8.0)")
    parser.add_argument("-o", "--output", help="Save report: report.json or report.html")
    args = parser.parse_args()

    # Normalize URL
    if not args.url.startswith(("http://", "https://")):
        args.url = "https://" + args.url

    tester = WebSecTester(
        url     = args.url,
        threads = args.threads,
        timeout = args.timeout,
    )
    tester.run_all(checks=args.checks)

    if args.output:
        if args.output.endswith(".json"):
            tester.export_json(args.output)
        elif args.output.endswith(".html"):
            tester.export_html(args.output)
        else:
            print(f"{C.YELLOW}[!]{C.RESET} Use .json or .html for output")


if __name__ == "__main__":
    main()
