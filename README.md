# 🛡️ WebSecTester v1.0

> **Web Application Security Auditor** — Automated checks for security headers, SSL/TLS, cookies, CORS, SQLi, XSS, open redirects, sensitive file exposure, information disclosure, and subdomain enumeration. Zero external dependencies.

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)]()
[![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010-red.svg)](https://owasp.org/www-project-top-ten/)

---

## 🚀 What It Tests

| Check | What's Detected |
|---|---|
| **Security Headers** | Missing HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy; weak CSP (unsafe-inline, wildcard) |
| **SSL/TLS Analysis** | Expired certs, TLS 1.0/1.1, SSLv2/SSLv3, weak ciphers (RC4, DES, NULL), missing SANs |
| **Cookie Security** | Missing HttpOnly, Secure, SameSite flags; SameSite=None without Secure |
| **CORS Misconfiguration** | Wildcard ACAO + credentials, reflected Origin, over-permissive policies |
| **Sensitive File Exposure** | `.env`, `.git/config`, `wp-config.php`, `phpinfo.php`, `/admin`, API docs, backup files, 40+ paths |
| **Reflected XSS** | Common parameters tested with 8 payloads; detects reflection in response |
| **SQL Injection** | Error-based detection via 13 payloads across common GET parameters |
| **Open Redirect** | Common redirect params tested against external domain payloads |
| **Information Disclosure** | Emails, passwords, API keys, stack traces, AWS creds, robots.txt analysis |
| **Subdomain Enumeration** | DNS resolution of 40+ common subdomains |

---

## 📦 Installation

```bash
git clone https://github.com/Omsutaria/WebSecTester
cd WebSecTester
# No dependencies — pure Python stdlib
python3 websec.py --help
```

---

## 🔧 Usage

### Full audit (all checks)
```bash
python3 websec.py https://example.com
```

### Specific checks only
```bash
python3 websec.py https://example.com --checks headers ssl cookies cors
```

### Export HTML report
```bash
python3 websec.py https://example.com -o report.html
```

### Export JSON report
```bash
python3 websec.py https://example.com -o report.json
```

### All options
```bash
python3 websec.py https://example.com --checks headers ssl files -t 30 --timeout 10 -o report.json
```

---

## 📋 Example Output

```
╔════════════════════════════════════════════════════════════╗
║   WebSecTester v1.0 — Web Application Security Auditor    ║
╚════════════════════════════════════════════════════════════╝

[*] Target  : https://example.com
[*] Started : 2025-01-01 12:00:00

[+] Security Headers
  [PASS] Strict-Transport-Security: max-age=31536000; includeSubDomains
  [HIGH] Missing: Content-Security-Policy
    ↳ No Content-Security-Policy. XSS attacks can load arbitrary scripts.
  [MEDIUM] Missing: X-Frame-Options
  [LOW] Server header reveals: Apache/2.4.51 (Ubuntu)

[+] SSL/TLS Analysis
  [PASS] HTTPS active — Protocol: TLSv1.3
  [PASS] Certificate valid for 287 more days

[+] Sensitive File/Path Exposure
  [CRITICAL] [200] Accessible: /.env
    ↳ DB_PASSWORD=supersecret123 APP_KEY=base64:...
  [HIGH] [200] Accessible: /phpinfo.php

[+] Cookie Security
  [HIGH] Cookie 'session' missing HttpOnly flag
  [HIGH] Cookie 'session' missing Secure flag
  [MEDIUM] Cookie 'session' missing SameSite attribute

═════════════════════════════════════════════════════════════
 SECURITY AUDIT SUMMARY — example.com
═════════════════════════════════════════════════════════════
  Scan Duration  : 12.4s
  Total Findings : 14
  CRITICAL   : 2
  HIGH       : 5
  MEDIUM     : 4
  LOW        : 3
```

---

## 🗂️ CLI Reference

```
usage: websec.py [-h] [--checks ...] [-t THREADS] [--timeout TIMEOUT] [-o OUTPUT] url

positional arguments:
  url                Target URL (e.g. https://example.com)

optional arguments:
  --checks           Run specific checks: headers ssl cookies cors files xss sqli redirect info subdomains
  -t, --threads      Thread count for file/subdomain probing (default: 20)
  --timeout          Request timeout in seconds (default: 8.0)
  -o, --output       Save report: report.json or report.html
```

---

## 📊 JSON Report Schema

```json
{
  "meta": {
    "tool": "WebSecTester v1.0",
    "target": "https://example.com",
    "scanned": "2025-01-01T12:00:00"
  },
  "summary": {
    "total": 14,
    "critical": 2,
    "high": 5,
    "medium": 4,
    "low": 3
  },
  "findings": [
    {
      "category": "Sensitive Exposure",
      "severity": "CRITICAL",
      "title": "[200] Accessible: /.env",
      "detail": "DB_PASSWORD=...",
      "fix": "Restrict access via web server rules",
      "url": "https://example.com/.env"
    }
  ]
}
```

---

## 🎯 OWASP Top 10 Coverage

| OWASP Category | Covered |
|---|---|
| A01 - Broken Access Control | ✅ Sensitive path exposure, CORS |
| A02 - Cryptographic Failures | ✅ SSL/TLS, weak ciphers, HTTPS enforcement |
| A03 - Injection | ✅ SQL injection detection |
| A04 - Insecure Design | ✅ Security headers audit |
| A05 - Security Misconfiguration | ✅ Headers, CORS, cookies, info disclosure |
| A06 - Vulnerable Components | ✅ Server version disclosure |
| A07 - Identity & Auth Failures | ✅ Cookie flags (HttpOnly, Secure) |
| A09 - Security Logging | ✅ Exposed log files |
| A10 - SSRF | ✅ Open redirect (partial) |

---

## ⚠️ Legal Disclaimer

> This tool is intended for **authorized security audits, bug bounty programs, CTF challenges, and educational use only**.  
> Testing websites without explicit written permission is illegal under CFAA, Computer Misuse Act, and equivalent laws.  
> The author assumes **no liability** for unauthorized use.

---

## 👤 Author

**Om Sutaria** — B.Tech CSE (Cybersecurity)  
🔗 [LinkedIn](https://linkedin.com/in/om-sutaria-cybersecurity) | [GitHub](https://github.com/Omsutaria)  
📧 omsutaria.om@gmail.com

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
