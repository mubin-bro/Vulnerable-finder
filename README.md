# 🛡️ MUBIN BRO — Vulnerability Finder

> **Premium lightweight web security posture scanner**
> Dev by **MUBIN BRO**

A fast, dependency-free Python 3 scanner that reviews the security posture of a web target — headers, cookies, TLS, forms, exposed files, CORS and (in deep mode) safe active probes for injection, open redirects and login rate limiting.

> ⚠️ **Authorized testing only.** All checks are non-destructive: nothing is deleted or modified, no passwords are changed, no files are uploaded, and no brute-forcing is performed.

---

## ✨ Features

| Category | What it checks |
|---|---|
| **Security Headers** | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| **Information Disclosure** | `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`, HTML comment secrets |
| **Cookies & Sessions** | `Secure`, `HttpOnly`, `SameSite` flags |
| **Transport Security** | TLS version, cipher strength, certificate validity & expiry, plain HTTP detection |
| **Content Security** | Mixed content (HTTP resources on HTTPS pages) |
| **Authentication** | Login form method, anti-CSRF token presence, insecure action URL, rate limiting |
| **Sensitive Files** | `.git`, `.env`, `.svn`, `.DS_Store`, backups, SQL dumps, `phpinfo()`, Adminer, `composer.json` |
| **Configuration** | Directory listing, `robots.txt` leaks, `security.txt` |
| **CORS** | Origin reflection, wildcard + credentials, `null` origin |
| **Injection (deep)** | SQL error signatures, reflected XSS probes, server errors on quote input |
| **Redirects (deep)** | Open redirect via common parameter names |

**Output:** colored terminal report + premium **HTML report** + machine-readable **JSON report**.

---

## 📦 Requirements

- Python **3.8+**
- Standard library only — **no pip installs needed**

---

## 🚀 Installation

```bash
git clone https://github.com/mubin-bro/Vulnerable-finder.git
cd Vulnerable-finder
chmod +x run.sh
```

---

## 🧭 Usage

### Interactive menu (easiest)

```bash
./run.sh
# or
python3 mubin_vulnfinder.py
```

### CLI — quick scan

```bash
python3 mubin_vulnfinder.py -u https://example.com --yes
```

### CLI — deep scan with reports

```bash
python3 mubin_vulnfinder.py -u https://example.com -m deep -r --yes
```

### CLI — force interactive menu

```bash
python3 mubin_vulnfinder.py --menu
```

---

## ⚙️ Options

| Flag | Description |
|---|---|
| `-u`, `--url` | Target URL to scan |
| `-m`, `--mode` | `quick` (default, passive) or `deep` (quick + safe active probes) |
| `-r`, `--report` | Save HTML + JSON reports to `./reports/` |
| `--yes` | Confirm you have written authorization (required for non-interactive runs) |
| `--timeout` | HTTP timeout in seconds (default `12`) |
| `--menu` | Always open the interactive menu |
| `--no-color` | Disable colored output |
| `--color` | Force colored output even when not a TTY |
| `--outdir` | Directory for saved reports (default `./reports`) |
| `--version` | Show version |
| `-h`, `--help` | Show help |

---

## 🖥️ Interactive Menu

```
1  Quick Scan                     Passive posture review
2  Deep Scan                      Quick + safe active probes
3  Quick Scan + HTML Report       Save premium report
4  Deep Scan + HTML Report        Save premium report
5  Exit
```

Every scan asks for **authorization confirmation** before running.

---

## 📁 Project Structure

```
Vulnerable-finder/
├── mubin_vulnfinder.py    # Main scanner
├── run.sh                 # Launcher script
├── reports/               # Generated HTML + JSON reports
└── README.md
```

---

## 📄 Reports

Reports are saved as:

```
reports/mubin_report_<host>_<YYYYMMDD_HHMMSS>.html
reports/mubin_report_<host>_<YYYYMMDD_HHMMSS>.json
```

Open the **HTML** file in any browser for the premium dark-themed report view with severity badges, evidence blocks and recommended fixes.

---

## 🔍 What "Quick" vs "Deep" means

**Quick (passive):**
- Security headers, server fingerprint, cookies, TLS, mixed content, forms, sensitive paths, directory listing, CORS

**Deep (quick + safe active):**
- Everything in Quick, plus:
  - SQL error signature probes on query parameters
  - Reflected XSS probes (`<mbx9>`)
  - Open redirect probes via common redirect parameters
  - Bounded login form probes (quote input + 6 light rate-limit attempts — **no brute force**)

---

## 🛡️ Severity Levels

| Level | Meaning |
|---|---|
| 🔴 **HIGH** | Serious exposure — fix immediately |
| 🟠 **MEDIUM** | Notable weakness — fix soon |
| 🟡 **LOW** | Minor issue / hardening opportunity |
| 🔵 **INFO** | Observation, no direct risk |

---

## ⚠️ Legal & Ethical Notice

This tool is built for **authorized security testing only**.

- Only scan systems you **own** or have **explicit written permission** to test.
- All checks are **non-destructive** — no data is deleted, changed, or exfiltrated.
- Automated results are a **starting point**. Always validate findings manually.
- The author (**MUBIN BRO**) is **not responsible** for misuse or damage caused by this tool.

---

## 🧑‍💻 Author

**MUBIN BRO**

- GitHub: [@mubin-bro](https://github.com/mubin-bro)

---

## 📜 License

Provided as-is for educational and authorized security testing purposes.

---

<p align="center">
  <strong>MUBIN BRO — Vulnerability Finder v1.0</strong><br>
  <em>Dev by MUBIN BRO · Test responsibly · Validate findings manually.</em>
</p>
