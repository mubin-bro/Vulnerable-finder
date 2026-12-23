# MUBIN BRO — Vulnerability Finder

**Dev by MUBIN BRO** · v1.0 · Python 3 standard library only (no pip installs)

A fast, easy-to-use, non-destructive web security posture scanner with a premium
terminal banner and a premium HTML report.

```
 __  __ _   _ ____ ___ _   _   ____  ____   ___
|  \/  | | | | __ )_ _| \ | | | __ )|  _ \ / _ \                                        | |\/| | | | |  _ \| ||  \| | |  _ \| |_) | | | |
| |  | | |_| | |_) | || |\  | | |_) |  _ <| |_| |                                       |_|  |_|\___/|____/___|_| \_| |____/|_| \_\\___/
        V U L N E R A B I L I T Y   F I N D E R
```

---

## Quick start                                                                          
```bash
cd /root/mubin-vulnfinder

# 1) Easiest way: interactive menu with banner
python3 mubin_vulnfinder.py
                                                                                        # or use the launcher
./run.sh
```

Menu options:

| Option | What it does |                                                               |--------|--------------|
| 1 | Quick Scan — passive posture review |
| 2 | Deep Scan — Quick + safe active probes |
| 3 | Quick Scan + save premium HTML report |
| 4 | Deep Scan + save premium HTML report |
| 5 | Exit |
                                                                                        ## One-line CLI usage

```bash
# Quick scan (passive)
./run.sh -u https://example.com
                                                                                        # Deep scan + saved reports (HTML + JSON)
./run.sh -u https://example.com -m deep -r

# With explicit authorization confirmation (required for non-interactive runs)
./run.sh -u https://example.com -m deep -r --yes

# Force colors even outside a TTY / CI logs                                             ./run.sh -u https://example.com --color --yes                                           ```
                                                                                        ### Options

| Flag | Meaning |
|------|---------|
| `-u, --url` | Target URL (`https://` is added automatically if missing) |
| `-m, --mode` | `quick` (default) or `deep` |
| `-r, --report` | Save premium HTML report + JSON report into `./reports/` |           | `--yes` | Confirm written authorization (needed for non-interactive runs) |
| `--timeout` | HTTP timeout in seconds (default 12) |
| `--menu` | Always open the interactive menu |
| `--no-color` | Disable ANSI colors |
| `--color` | Force ANSI colors |
| `--outdir` | Custom directory for reports |
| `--version` | Print version |                                                         
---

## What it checks

### Quick Scan (passive, low-impact HTTP requests)
                                                                                        - Missing security headers: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`
- Server / stack version disclosure (`Server`, `X-Powered-By`, etc.)
- Cookie protections: `Secure`, `HttpOnly`, `SameSite`
- TLS / transport review: HTTPS usage, certificate validity & expiry, protocol version, cipher strength
- Mixed content on HTTPS pages
- HTML forms: login credential transport, anti-CSRF token presence
- Sensitive files: exposed `.git`, `.env`, backup archives, database dumps, `.svn`, `.DS_Store`, `phpinfo.php`, Adminer, dependency manifests
- Directory listing / auto-index
- `robots.txt` hints and `security.txt` presence
- CORS policy (Origin reflection, wildcard, null origin, credentials)

### Deep Scan (adds bounded, safe active checks)

- SQL error probes on query parameters (single quote canary) — changes only the test value, reads only the response
- Unencoded reflection / XSS risk probe (`<mbx9>` canary)
- Login form probes: SQL error signature check, server-error-on-quote check
- Light rate-limit observation: **6** rapid invalid logins, no dictionary or brute force
- Open redirect probe on parameters named like `next`, `url`, `redirect`, `return`, etc.

**Safety design**

- No `DELETE`, `PUT`, `PATCH` requests
- No file uploads, no password changes, no data deletion
- Non-login POST forms are **not** submitted
- Active checks are strictly bounded (small request counts, no exploitation, no data extraction)
- Requires explicit authorization confirmation

---

## Output

- **Terminal:** colored banner, live progress, summary counters, detailed findings with category, URL, evidence and recommended fix.
- **HTML report (`reports/mubin_report_<host>_<timestamp>.html`):** self-contained premium dark UI, gradient brand header, severity stat cards, finding cards with badges, evidence and fix sections. No external assets — open it in any browser.
- **JSON report (`reports/mubin_report_<host>_<timestamp>.json`):** machine-readable findings for automation or tickets.

Findings are ranked using four labels: `HIGH`, `MEDIUM`, `LOW`, `INFO`.

---

## Project files

```
mubin-vulnfinder/
├── mubin_vulnfinder.py   # main scanner (single file, stdlib only)
├── run.sh                # convenience launcher
├── README.md
└── reports/              # generated HTML + JSON reports
```

## Requirements

- Python 3.8+ (tested on Python 3.14)
- No third-party packages

## Customize

- Add sensitive paths to `COMMON_PATHS` / `DEEP_PATHS` in `mubin_vulnfinder.py`
- Add SQL error signatures to `SQL_ERROR_SIGNATURES`
- Adjust rate-limit observation count in `check_login_forms()` (`attempts = 6`)
- Tweak report look in `build_html_report()` (CSS variables at the top)

---

## Legal / responsible use

Use **MUBIN BRO Vulnerability Finder** only on systems you own or have explicit
written permission to test. Automated checks are a starting point — manually
validate every finding before reporting it.

**Dev by MUBIN BRO**
