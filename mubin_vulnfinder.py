#!/usr/bin/env bash
# MUBIN BRO - Vulnerability Finder launcher
# Dev by MUBIN BRO
cd "$(dirname "$0")" || exit 1
exec python3 mubin_vulnfinder.py "$@"
root@localhost:~/mubin-vulnfinder# cat mubin_vulnfinder.py
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
MUBIN BRO - Vulnerability Finder
Premium lightweight web security posture scanner.

Dev by MUBIN BRO

Built for AUTHORIZED security testing only.
All checks are non-destructive: no data is deleted or changed, no password
is modified, no files are uploaded and no account brute-forcing is done.
"""

from __future__ import annotations

import argparse
import datetime as dt
import html as html_lib
import json
import os
import random
import re
import socket
import ssl
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple

TOOL_NAME = "MUBIN BRO Vulnerability Finder"
VERSION = "1.0"
USER_AGENT = "MubinBro-Finder/1.0 (authorized security assessment)"
MAX_BODY = 600_000
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPORT_DIR = os.path.join(BASE_DIR, "reports")

USE_COLOR = True

SEV_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
SEV_LABEL = {
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFO",
}

# ---------------------------------------------------------------------------
# Terminal styling
# ---------------------------------------------------------------------------

def _color(code: str, text: str) -> str:
    if not USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def bold(text: str) -> str:
    return _color("1", text)


def dim(text: str) -> str:
    return _color("2", text)


def cyan(text: str) -> str:
    return _color("38;5;51", text)


def violet(text: str) -> str:
    return _color("38;5;141", text)


def pink(text: str) -> str:
    return _color("38;5;213", text)


def green(text: str) -> str:
    return _color("38;5;48", text)


def yellow(text: str) -> str:
    return _color("38;5;220", text)


def orange(text: str) -> str:
    return _color("38;5;208", text)


def red(text: str) -> str:
    return _color("38;5;203", text)


def blue(text: str) -> str:
    return _color("38;5;39", text)


def gradient_text(text: str, index: int, total: int) -> str:
    if not USE_COLOR:
        return text
    palette = [51, 45, 39, 38, 32, 31, 98, 135, 171, 206]
    pos = index / max(1, total - 1)
    idx = int(pos * (len(palette) - 1))
    return f"\033[38;5;{palette[idx]}m{text}\033[0m"


FIGLET_LEFT = [
    r" __  __ _   _ ____ ___ _   _ ",
    r"|  \/  | | | | __ )_ _| \ | |",
    r"| |\/| | | | |  _ \| ||  \| |",
    r"| |  | | |_| | |_) | || |\  |",
    r"|_|  |_|\___/|____/___|_| \_|",
]
FIGLET_RIGHT = [
    r" ____  ____   ___ ",
    r"| __ )|  _ \ / _ \ ",
    r"|  _ \| |_) | | | |",
    r"| |_) |  _ <| |_| |",
    r"|____/|_| \_\\___/ ",
]


def _fit(plain: str, styled: str, width: int) -> str:
    pad = max(0, width - len(plain))
    return styled + " " * pad


def print_banner(subtitle: str = "V U L N E R A B I L I T Y   F I N D E R") -> None:
    lines: List[str] = []
    left_w = max(len(x) for x in FIGLET_LEFT)
    for i in range(max(len(FIGLET_LEFT), len(FIGLET_RIGHT))):
        left = FIGLET_LEFT[i] if i < len(FIGLET_LEFT) else ""
        right = FIGLET_RIGHT[i] if i < len(FIGLET_RIGHT) else ""
        lines.append(gradient_text(left.ljust(left_w) + " " + right, i, 5))

    print()
    for line in lines:
        print("  " + line)
    print()
    width = 72
    print("  " + cyan("╭" + "─" * width + "╮"))
    inner1_plain = "  MUBIN BRO  │  " + subtitle
    inner1_styled = "  " + bold(pink("MUBIN BRO")) + "  " + cyan("│") + "  " + bold(subtitle)
    print("  " + cyan("│") + _fit(inner1_plain, inner1_styled, width) + cyan("│"))
    inner2_plain = "  Dev by MUBIN BRO   •  v" + VERSION + "  •  Safe & Authorized Testing"
    inner2_styled = (
        "  " + dim("Dev by MUBIN BRO") + "   " + cyan("•") + "  " + f"v{VERSION}"
        + "  " + cyan("•") + "  " + dim("Safe & Authorized Testing")
    )
    print("  " + cyan("│") + _fit(inner2_plain, inner2_styled, width) + cyan("│"))
    print("  " + cyan("╰" + "─" * width + "╯"))
    print()


def print_section(title: str) -> None:
    print()
    print("  " + cyan("▌") + " " + bold(violet(title)))
    print("  " + dim("─" * 68))


def sev_colored(sev: str) -> str:
    if sev == "HIGH":
        return red(bold("HIGH"))
    if sev == "MEDIUM":
        return orange(bold("MEDIUM"))
    if sev == "LOW":
        return yellow(bold("LOW"))
    return blue(bold("INFO"))


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

@dataclass
class HttpResult:
    status: int = 0
    headers: object = None
    body: bytes = b""
    url: str = ""
    elapsed: float = 0.0
    error: str = ""

    def header(self, name: str) -> str:
        if self.headers is None:
            return ""
        try:
            value = self.headers.get(name)
            return "" if value is None else str(value)
        except Exception:
            return ""

    def header_all(self, name: str) -> List[str]:
        if self.headers is None:
            return []
        try:
            if hasattr(self.headers, "get_all"):
                values = self.headers.get_all(name) or []
                return [str(v) for v in values]
            value = self.headers.get(name)
            return [] if value is None else [str(value)]
        except Exception:
            return []

    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def snippet(self, limit: int = 180) -> str:
        data = self.text()
        data = re.sub(r"\s+", " ", data).strip()
        return data[:limit]


def normalize_url(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("Empty target URL")
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    p = urllib.parse.urlparse(raw)
    if not p.netloc:
        raise ValueError("Invalid target URL")
    path = p.path or "/"
    return urllib.parse.urlunparse((p.scheme.lower(), p.netloc, path, p.params, p.query, ""))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


SQL_ERROR_SIGNATURES = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "mysqli_fetch",
    "mysqli_num_rows",
    "unclosed quotation mark after the character string",
    "sqlite3.operationalerror",
    "sqlite error",
    "quoted string not properly terminated",
    "syntax error at or near",
    "pg_query()",
    "pdoexception",
    "ora-01756",
    "ora-00933",
    "odbc sql server driver",
    "microsoft ole db provider",
    "supplied argument is not a valid mysql",
    "unknown column",
    "sql syntax",
    "dberror",
]

HEADER_CHECKS = [
    (
        "Content-Security-Policy",
        "MEDIUM",
        "Restricts script and content sources. Define a strict policy and avoid unsafe-inline where possible.",
    ),
    (
        "Strict-Transport-Security",
        "MEDIUM",
        "Enforces HTTPS for future requests. Use max-age=31536000; includeSubDomains after HTTPS is fully working.",
    ),
    (
        "X-Frame-Options",
        "MEDIUM",
        "Prevents clickjacking framing. Set DENY or SAMEORIGIN (or use CSP frame-ancestors).",
    ),
    (
        "X-Content-Type-Options",
        "LOW",
        "Stops MIME type guessing. Set the header to nosniff.",
    ),
    (
        "Referrer-Policy",
        "LOW",
        "Limits referrer leakage. Set strict-origin-when-cross-origin or no-referrer.",
    ),
    (
        "Permissions-Policy",
        "LOW",
        "Limits powerful browser features. Restrict camera, microphone, geolocation and similar APIs.",
    ),
]

COMMON_PATHS = [
    ("robots.txt", "robots"),
    (".well-known/security.txt", "securitytxt"),
    (".git/HEAD", "git"),
    (".env", "env"),
    ("backup.zip", "archive"),
]

DEEP_PATHS = [
    ("config.php.bak", "backup"),
    ("login.php.bak", "backup"),
    ("index.php.bak", "backup"),
    ("backup.sql", "sql"),
    ("db.sql", "sql"),
    (".svn/entries", "svn"),
    (".DS_Store", "dsstore"),
    ("phpinfo.php", "phpinfo"),
    ("adminer.php", "adminer"),
    ("composer.json", "json"),
]

REDIRECT_PARAM_HINTS = (
    "url", "next", "redirect", "redirect_uri", "return", "returnto", "return_to",
    "redir", "goto", "target", "dest", "destination", "continue", "callback",
)


class FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: List[Dict] = []
        self.current: Optional[Dict] = None

    def handle_starttag(self, tag, attrs):
        d = {k.lower(): (v if v is not None else "") for k, v in attrs}
        if tag == "form":
            self.current = {
                "action": d.get("action", ""),
                "method": (d.get("method") or "get").lower(),
                "inputs": [],
            }
        elif tag in ("input", "textarea", "select", "button") and self.current is not None:
            itype = (d.get("type") or ("textarea" if tag == "textarea" else "text")).lower()
            self.current["inputs"].append(
                {
                    "name": d.get("name", ""),
                    "type": itype,
                    "value": d.get("value", ""),
                }
            )

    def handle_endtag(self, tag):
        if tag == "form" and self.current is not None:
            self.forms.append(self.current)
            self.current = None


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: List[str] = []

    def handle_starttag(self, tag, attrs):
        if tag in ("a", "link", "script", "iframe"):
            d = dict(attrs)
            for key in ("href", "src"):
                if d.get(key):
                    self.links.append(d[key])


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class Finder:
    def __init__(self, target: str, mode: str = "quick", timeout: float = 12.0) -> None:
        self.target = normalize_url(target)
        self.mode = "deep" if mode == "deep" else "quick"
        self.deep = self.mode == "deep"
        self.timeout = timeout
        self.findings: List[Dict] = []
        self.page = HttpResult()
        self.forms: List[Dict] = []
        self.login_forms: List[Dict] = []
        self.links: List[str] = []
        self.scan_started = time.time()

        parsed = urllib.parse.urlparse(self.target)
        self.parsed = parsed
        self.scheme = parsed.scheme.lower()
        self.netloc = parsed.netloc
        self.host = parsed.hostname or ""
        try:
            self.port = parsed.port or (443 if self.scheme == "https" else 80)
        except ValueError:
            self.port = 443 if self.scheme == "https" else 80
        self.origin = f"{self.scheme}://{self.netloc}"

    # -- finding helpers ---------------------------------------------------

    def add(self, title: str, severity: str, category: str,
            evidence: str, remediation: str, url: str = "") -> None:
        if severity not in SEV_ORDER:
            severity = "INFO"
        self.findings.append(
            {
                "title": title,
                "severity": severity,
                "category": category,
                "evidence": str(evidence),
                "remediation": str(remediation),
                "url": url or self.target,
            }
        )

    def sorted_findings(self) -> List[Dict]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["category"], f["title"]))

    # -- network -----------------------------------------------------------

    def fetch(self, url: str, method: str = "GET", data=None,
              headers: Optional[Dict[str, str]] = None,
              follow: bool = True) -> HttpResult:
        hdrs = {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "close",
        }
        if headers:
            hdrs.update(headers)
        if isinstance(data, dict):
            data = urllib.parse.urlencode(data).encode("utf-8")
        elif isinstance(data, str):
            data = data.encode("utf-8")

        ctx = ssl.create_default_context()
        handlers = [urllib.request.HTTPSHandler(context=ctx)]
        if not follow:
            handlers.append(_NoRedirect())
        opener = urllib.request.build_opener(*handlers)
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)

        t0 = time.time()
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                body = resp.read(MAX_BODY)
                return HttpResult(
                    status=getattr(resp, "status", resp.getcode()),
                    headers=resp.headers,
                    body=body,
                    url=resp.geturl(),
                    elapsed=time.time() - t0,
                )
        except urllib.error.HTTPError as exc:
            try:
                body = exc.read(MAX_BODY)
            except Exception:
                body = b""
            return HttpResult(
                status=exc.code,
                headers=exc.headers,
                body=body,
                url=exc.geturl() if hasattr(exc, "geturl") else url,
                elapsed=time.time() - t0,
            )
        except Exception as exc:  # noqa: BLE001
            return HttpResult(status=0, headers=None, body=b"", url=url,
                              elapsed=time.time() - t0, error=str(exc))

    # -- checks ------------------------------------------------------------

    def check_headers(self) -> None:
        if not self.page.status:
            return
        for header, sev, fix in HEADER_CHECKS:
            if not self.page.header(header):
                if header == "Strict-Transport-Security" and self.scheme != "https":
                    continue
                self.add(
                    title=f"Missing {header} header",
                    severity=sev,
                    category="Security Headers",
                    evidence=f"{header} is not present in the response headers.",
                    remediation=fix,
                )

    def check_server_info(self) -> None:
        disclosed = []
        for hname in ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
                      "X-Generator", "X-Runtime", "X-Drupal-Cache"):
            value = self.page.header(hname)
            if value:
                disclosed.append(f"{hname}: {value}")
        if disclosed:
            server = self.page.header("Server")
            looks_versioned = bool(re.search(r"\d", server)) or any(
                x.lower().startswith("x-powered-by") for x in disclosed
            )
            if looks_versioned or len(disclosed) > 1:
                self.add(
                    title="Technology / version information disclosed",
                    severity="LOW",
                    category="Information Disclosure",
                    evidence="; ".join(disclosed)[:300],
                    remediation="Remove or generalize version headers in production and keep the stack patched.",
                )

    def check_cookies(self) -> None:
        cookies = self.page.header_all("Set-Cookie")
        for raw in cookies:
            name = raw.split("=", 1)[0].strip() or "unnamed"
            low = raw.lower()
            missing = []
            if self.scheme == "https" and "secure" not in low:
                missing.append("Secure")
            if "httponly" not in low:
                missing.append("HttpOnly")
            if "samesite" not in low:
                missing.append("SameSite")
            if missing:
                sev = "MEDIUM" if "Secure" in missing else "LOW"
                self.add(
                    title=f"Cookie '{name}' missing protections: {', '.join(missing)}",
                    severity=sev,
                    category="Cookies & Sessions",
                    evidence=raw[:240],
                    remediation="Set Secure, HttpOnly and SameSite=Lax or Strict on session cookies; regenerate the session ID after login.",
                )

    def _tls_connect(self, verify: bool) -> Tuple[str, object, Dict]:
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=self.host) as ssock:
                return ssock.version(), ssock.cipher(), ssock.getpeercert()

    def check_tls(self) -> None:
        if self.scheme != "https":
            self.add(
                title="Target is served over plain HTTP",
                severity="MEDIUM",
                category="Transport Security",
                evidence=self.target,
                remediation="Serve all traffic over HTTPS and redirect HTTP requests to HTTPS with HSTS.",
            )
            return
        version = ""
        cipher = None
        cert = None
        try:
            version, cipher, cert = self._tls_connect(True)
        except ssl.SSLCertVerificationError as exc:
            self.add(
                title="TLS certificate validation failed",
                severity="MEDIUM",
                category="Transport Security",
                evidence=str(exc)[:240],
                remediation="Install a valid certificate chain for the hostname and renew it before expiration.",
            )
        except Exception as exc:  # noqa: BLE001
            self.add(
                title="TLS handshake could not be completed",
                severity="LOW",
                category="Transport Security",
                evidence=str(exc)[:240],
                remediation="Confirm the TLS listener, protocol versions and certificate chain.",
            )
            return

        if not version:
            try:
                version, cipher, cert = self._tls_connect(False)
            except Exception as exc:  # noqa: BLE001
                self.add(
                    title="TLS handshake could not be completed",
                    severity="LOW",
                    category="Transport Security",
                    evidence=str(exc)[:240],
                    remediation="Confirm the TLS listener, protocol versions and certificate chain.",
                )
                return

        if version in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
            self.add(
                title=f"Outdated TLS protocol negotiated ({version})",
                severity="HIGH",
                category="Transport Security",
                evidence=f"Negotiated {version} with cipher {cipher}",
                remediation="Disable TLS 1.0/1.1 and SSL; allow TLS 1.2 and TLS 1.3 only.",
            )

        if cipher and isinstance(cipher, tuple) and len(cipher) >= 3:
            try:
                if int(cipher[2]) < 128:
                    self.add(
                        title="Weak TLS cipher strength",
                        severity="MEDIUM",
                        category="Transport Security",
                        evidence=f"Cipher {cipher[0]} uses {cipher[2]} bits",
                        remediation="Prefer AEAD cipher suites with at least 128-bit strength.",
                    )
            except Exception:
                pass

        if cert and isinstance(cert, dict):
            not_after = cert.get("notAfter", "")
            subject = ""
            try:
                subject = ", ".join("=".join(part) for rdn in cert.get("subject", ()) for part in rdn)
            except Exception:
                subject = ""
            if not_after:
                try:
                    exp = ssl.cert_time_to_seconds(not_after)
                    days_left = (exp - time.time()) / 86400.0
                    if days_left < 0:
                        self.add(
                            title="TLS certificate has expired",
                            severity="HIGH",
                            category="Transport Security",
                            evidence=f"Expired {not_after} (subject: {subject or 'n/a'})",
                            remediation="Renew and deploy the certificate immediately; automate renewal and expiry monitoring.",
                        )
                    elif days_left < 30:
                        self.add(
                            title=f"TLS certificate expires in {int(days_left)} days",
                            severity="MEDIUM",
                            category="Transport Security",
                            evidence=f"notAfter={not_after} (subject: {subject or 'n/a'})",
                            remediation="Renew the certificate before expiry and enable automated renewal alerts.",
                        )
                    else:
                        self.add(
                            title="TLS certificate is valid",
                            severity="INFO",
                            category="Transport Security",
                            evidence=f"{version} · expires {not_after} ({int(days_left)} days)",
                            remediation="No action needed. Keep renewal automation in place.",
                        )
                except Exception:
                    pass

    def check_html(self) -> None:
        text = self.page.text()
        parser = FormParser()
        try:
            parser.feed(text)
        except Exception:
            pass
        self.forms = parser.forms

        link_parser = LinkParser()
        try:
            link_parser.feed(text)
        except Exception:
            pass
        self.links = [urllib.parse.urljoin(self.target, href) for href in link_parser.links]

        # Mixed content
        if self.scheme == "https":
            mixed = re.findall(r"""(?:src|href|action)\s*=\s*["'](http://[^"']+)["']""", text, re.I)
            cleaned = []
            for item in mixed:
                host = urllib.parse.urlparse(item).hostname or ""
                if host not in ("localhost", "127.0.0.1", self.host):
                    cleaned.append(item)
            if cleaned:
                self.add(
                    title="Mixed content: insecure HTTP resources on an HTTPS page",
                    severity="MEDIUM",
                    category="Content Security",
                    evidence="; ".join(sorted(set(cleaned))[:5])[:320],
                    remediation="Load all scripts, styles, forms and assets over HTTPS (or use relative URLs).",
                )

        # Forms
        for form in self.forms:
            action_raw = form.get("action", "")
            method = (form.get("method") or "get").upper()
            action = urllib.parse.urljoin(self.target, action_raw) if action_raw else self.target
            inputs = form.get("inputs", [])
            names = [i["name"] for i in inputs if i.get("name")]
            types = [i["type"] for i in inputs]
            is_login = "password" in types
            form["action_resolved"] = action
            form["is_login"] = is_login

            if is_login:
                self.login_forms.append(form)
                if method == "GET":
                    self.add(
                        title="Login form sends credentials via GET",
                        severity="MEDIUM",
                        category="Authentication",
                        evidence=f"Form action: {action} (method=GET)",
                        remediation="Use method=POST and transmit credentials only inside an encrypted body.",
                        url=action,
                    )
                has_token = any(
                    re.search(r"(csrf|xsrf|token|authenticity|nonce)", n, re.I)
                    for n in names
                )
                if not has_token:
                    self.add(
                        title="Login form has no visible anti-CSRF token",
                        severity="LOW",
                        category="Authentication",
                        evidence="No hidden input named like csrf/token/authenticity/nonce was found in the login form.",
                        remediation="Add a per-session anti-CSRF token and validate it server-side on login.",
                        url=action,
                    )
                if re.match(r"^http://", action, re.I) and self.scheme == "https":
                    self.add(
                        title="Login form posts to an insecure HTTP action",
                        severity="HIGH",
                        category="Authentication",
                        evidence=f"Form action: {action}",
                        remediation="Serve the login endpoint over HTTPS only and update the action URL.",
                        url=action,
                    )

        # Sensitive content hints in HTML comments
        comments = re.findall(r"<!--(.*?)-->", text, re.S)
        for comment in comments:
            if re.search(r"(password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]", comment, re.I):
                self.add(
                    title="Sensitive-looking hint inside an HTML comment",
                    severity="LOW",
                    category="Information Disclosure",
                    evidence="HTML comment contains a key/value-like secret or password hint.",
                    remediation="Remove developer comments from production HTML and rotate any exposed secret.",
                )
                break

    def _check_directory_listing(self, url: str) -> None:
        r = self.fetch(url)
        if r.status == 200 and "index of /" in r.text()[:2000].lower():
            self.add(
                title="Directory listing is enabled",
                severity="MEDIUM",
                category="Configuration",
                evidence=f"Auto-index page detected at {url}",
                remediation="Disable auto-indexing (nginx: autoindex off; Apache: Options -Indexes) and add a default index.",
                url=url,
            )

    def check_paths(self) -> None:
        self._check_directory_listing(self.origin + "/")
        page_dir = self.target.rsplit("/", 1)[0] + "/"
        if page_dir != self.origin + "/":
            self._check_directory_listing(page_dir)

        paths = list(COMMON_PATHS) + (list(DEEP_PATHS) if self.deep else [])
        for path, kind in paths:
            url = urllib.parse.urljoin(self.origin + "/", path)
            r = self.fetch(url)
            if r.status not in (200, 206):
                continue
            body = r.text()
            low = body.lower()

            if kind == "robots":
                disallow = re.findall(r"(?im)^\s*disallow\s*:\s*(\S+)", body)
                interesting = [d for d in disallow if re.search(r"admin|backup|config|private|db|sql|login|internal|secret", d, re.I)]
                if interesting:
                    self.add(
                        title="robots.txt reveals interesting paths",
                        severity="INFO",
                        category="Information Disclosure",
                        evidence="Disallow entries: " + ", ".join(interesting[:8]),
                        remediation="Keep sensitive areas protected by authentication, not by robots.txt obscurity.",
                        url=url,
                    )
                continue

            if kind == "securitytxt":
                self.add(
                    title="security.txt is published",
                    severity="INFO",
                    category="Information Disclosure",
                    evidence=f"Found at {url}",
                    remediation="No action needed; ensure the contact channel is monitored.",
                    url=url,
                )
                continue

            if kind == "git" and (low.startswith("ref:") or "[core]" in low or "repositoryformatversion" in low):
                self.add(
                    title="Exposed .git metadata",
                    severity="HIGH",
                    category="Sensitive Files",
                    evidence=f"HTTP {r.status} at {url}: {r.snippet(80)}",
                    remediation="Block dotfiles at the web server and remove .git from the deployed web root.",
                    url=url,
                )
                continue

            if kind == "env" and re.search(r"(?m)^[A-Z0-9_]{3,}\s*=\s*\S+", body):
                count = len(re.findall(r"(?m)^[A-Z0-9_]{3,}\s*=\s*\S+", body))
                self.add(
                    title="Exposed environment file (.env)",
                    severity="HIGH",
                    category="Sensitive Files",
                    evidence=f"HTTP {r.status} at {url}: {count} environment-style variables detected (values not displayed).",
                    remediation="Remove .env from the web root, deny dotfiles in nginx/Apache and rotate all exposed secrets.",
                    url=url,
                )
                continue

            if kind in ("archive", "backup", "sql", "json") and len(r.body) > 120:
                if kind == "json":
                    if '"name"' in body or '"require"' in body or '"scripts"' in body:
                        self.add(
                            title="Publicly accessible metadata file",
                            severity="LOW",
                            category="Sensitive Files",
                            evidence=f"HTTP {r.status} at {url} ({len(r.body)} bytes)",
                            remediation="Remove dependency/composer metadata files from production if they are not required.",
                            url=url,
                        )
                    continue
                if kind == "backup" and ("<html" in low or "<!doctype" in low) and len(r.body) < 3000:
                    continue
                title_map = {
                    "archive": "Exposed backup archive",
                    "backup": "Exposed backup file",
                    "sql": "Exposed database dump",
                }
                self.add(
                    title=title_map.get(kind, "Exposed sensitive file"),
                    severity="HIGH",
                    category="Sensitive Files",
                    evidence=f"HTTP {r.status} at {url} ({len(r.body)} bytes)",
                    remediation="Delete backups from the web root, restrict access and never store credentials or dumps publicly.",
                    url=url,
                )
                continue

            if kind == "svn" and ("dir" in low or "svn" in low):
                self.add(
                    title="Exposed .svn metadata",
                    severity="HIGH",
                    category="Sensitive Files",
                    evidence=f"HTTP {r.status} at {url}",
                    remediation="Remove version-control directories from deployment and block dot-directories.",
                    url=url,
                )
                continue

            if kind == "dsstore" and body[:4] == "\x00\x00\x00\x01":
                self.add(
                    title="Exposed .DS_Store file",
                    severity="LOW",
                    category="Sensitive Files",
                    evidence=f"HTTP {r.status} at {url}",
                    remediation="Remove .DS_Store from deployments and block dotfiles.",
                    url=url,
                )
                continue

            if kind == "phpinfo" and "phpinfo()" in low:
                self.add(
                    title="Exposed phpinfo() page",
                    severity="HIGH",
                    category="Sensitive Files",
                    evidence=f"HTTP {r.status} at {url}",
                    remediation="Delete phpinfo scripts from production; they disclose configuration and paths.",
                    url=url,
                )
                continue

            if kind == "adminer" and ("adminer" in low):
                self.add(
                    title="Exposed database management interface (Adminer)",
                    severity="HIGH",
                    category="Sensitive Files",
                    evidence=f"HTTP {r.status} at {url}",
                    remediation="Remove Adminer from production or restrict it to trusted IPs behind strong authentication.",
                    url=url,
                )

    def check_cors(self) -> None:
        probe_origin = "https://mubin-probe.example"
        r = self.fetch(self.target, headers={"Origin": probe_origin})
        if not r.status:
            return
        acao = r.header("Access-Control-Allow-Origin").strip()
        acac = r.header("Access-Control-Allow-Credentials").strip().lower()
        if not acao:
            return
        if acao == probe_origin:
            sev = "HIGH" if acac == "true" else "MEDIUM"
            self.add(
                title="CORS reflects arbitrary Origin" + (" with credentials" if acac == "true" else ""),
                severity=sev,
                category="CORS",
                evidence=f"Origin: {probe_origin} → Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac or 'absent'}",
                remediation="Allow only an explicit list of trusted origins and never reflect arbitrary Origin values when credentials are enabled.",
            )
        elif acao == "*" and acac == "true":
            self.add(
                title="Wildcard CORS with credentials",
                severity="HIGH",
                category="CORS",
                evidence="Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
                remediation="Use exact trusted origins with credentials; wildcard plus credentials is unsafe.",
            )
        elif acao == "*":
            self.add(
                title="Wildcard CORS policy",
                severity="LOW",
                category="CORS",
                evidence="Access-Control-Allow-Origin: *",
                remediation="Restrict CORS to trusted origins if the response contains non-public data.",
            )
        elif acao == "null":
            self.add(
                title="CORS allows the null origin",
                severity="MEDIUM",
                category="CORS",
                evidence="Access-Control-Allow-Origin: null",
                remediation="Do not allow the null origin; use an explicit allow-list of trusted origins.",
            )

    # -- deep (safe active) checks ----------------------------------------

    def _candidate_urls(self, limit: int = 6) -> List[str]:
        urls: List[str] = []
        if urllib.parse.urlparse(self.target).query:
            urls.append(self.target)
        for link in self.links:
            p = urllib.parse.urlparse(link)
            if p.scheme in ("http", "https") and p.netloc == self.netloc and p.query:
                clean = urllib.parse.urlunparse((p.scheme, p.netloc, p.path or "/", p.params, p.query, ""))
                if clean not in urls:
                    urls.append(clean)
            if len(urls) >= limit:
                break
        return urls[:limit]

    @staticmethod
    def _replace_param(url: str, name: str, value: str) -> str:
        parts = urllib.parse.urlsplit(url)
        pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
        pairs = [(k, value if k == name else v) for k, v in pairs]
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(pairs), ""))

    @staticmethod
    def _find_sql_signature(text: str) -> str:
        low = text.lower()
        for sig in SQL_ERROR_SIGNATURES:
            if sig in low:
                return sig
        return ""

    def check_params(self) -> None:
        candidates = self._candidate_urls()
        if not candidates:
            return
        base_status = self.page.status or 200
        probed = 0
        for url in candidates:
            params = urllib.parse.parse_qsl(urllib.parse.urlparse(url).query, keep_blank_values=True)
            for name, _ in params:
                if probed >= 6:
                    return
                probed += 1

                sql_url = self._replace_param(url, name, "mbx9'")
                r1 = self.fetch(sql_url)
                sig = self._find_sql_signature(r1.text())
                if sig:
                    self.add(
                        title=f"Possible SQL injection in parameter '{name}'",
                        severity="HIGH",
                        category="Injection",
                        evidence=f"Payload: mbx9' · signature: '{sig}' · HTTP {r1.status}",
                        remediation="Use parameterized queries / prepared statements and validate input server-side.",
                        url=sql_url,
                    )
                elif r1.status >= 500 and base_status < 500:
                    self.add(
                        title=f"Server error on quote input in parameter '{name}'",
                        severity="MEDIUM",
                        category="Injection",
                        evidence=f"Payload: mbx9' · HTTP {r1.status} (baseline HTTP {base_status})",
                        remediation="Inspect the SQL query for unsafe interpolation and use parameterized statements.",
                        url=sql_url,
                    )

                xss_url = self._replace_param(url, name, "<mbx9>")
                r2 = self.fetch(xss_url)
                if "<mbx9>" in r2.text():
                    self.add(
                        title=f"Unencoded reflection in parameter '{name}' (XSS risk)",
                        severity="MEDIUM",
                        category="Injection",
                        evidence="Probe value <mbx9> was reflected verbatim inside the HTML response.",
                        remediation="HTML-encode output in the correct context and apply a strict Content-Security-Policy.",
                        url=xss_url,
                    )

    def check_open_redirects(self) -> None:
        candidates = self._candidate_urls(limit=8)
        checked = 0
        for url in candidates:
            params = urllib.parse.parse_qsl(urllib.parse.urlparse(url).query, keep_blank_values=True)
            for name, _ in params:
                if name.lower() not in REDIRECT_PARAM_HINTS:
                    continue
                if checked >= 4:
                    return
                checked += 1
                target = "https://example.com/mubin-redirect-check"
                test_url = self._replace_param(url, name, target)
                r = self.fetch(test_url, follow=False)
                location = r.header("Location").strip()
                if r.status in (301, 302, 303, 307, 308) and location.startswith("https://example.com"):
                    self.add(
                        title=f"Possible open redirect via parameter '{name}'",
                        severity="MEDIUM",
                        category="Redirects",
                        evidence=f"HTTP {r.status} · Location: {location}",
                        remediation="Allow only relative paths or an explicit allow-list of redirect destinations.",
                        url=test_url,
                    )

    def _login_form_data(self, form: Dict, username: str = "", password: str = "") -> Tuple[str, Dict[str, str], Dict[str, str]]:
        action = form.get("action_resolved") or self.target
        method = (form.get("method") or "get").upper()
        data: Dict[str, str] = {}
        headers: Dict[str, str] = {}
        password_seen = False
        for inp in form.get("inputs", []):
            name = inp.get("name", "")
            if not name:
                continue
            itype = (inp.get("type") or "text").lower()
            if itype == "hidden":
                data[name] = inp.get("value", "")
            elif itype == "submit":
                continue
            elif itype == "password":
                data[name] = password if not password_seen else password
                password_seen = True
            elif itype in ("text", "email", "search", "tel", "url", "textarea", "number"):
                data[name] = username
            else:
                data[name] = inp.get("value", "")
        return action, method, data

    def check_login_forms(self) -> None:
        if not self.login_forms:
            return
        for form in self.login_forms[:2]:
            action, method, data = self._login_form_data(form, "mbx9'", "mbx9'")
            if method == "GET":
                r = self.fetch(action + ("&" if "?" in action else "?") + urllib.parse.urlencode(data))
            else:
                r = self.fetch(action, method="POST", data=data)

            sig = self._find_sql_signature(r.text())
            if sig:
                self.add(
                    title="Possible SQL injection in login form",
                    severity="HIGH",
                    category="Injection",
                    evidence=f"Quote payload caused SQL error signature '{sig}' · HTTP {r.status}",
                    remediation="Use prepared statements for credential lookup; never concatenate login input into SQL.",
                    url=action,
                )
            elif r.status >= 500:
                self.add(
                    title="Login endpoint returns a server error on quote input",
                    severity="MEDIUM",
                    category="Injection",
                    evidence=f"Quote payload in login fields returned HTTP {r.status}.",
                    remediation="Use parameterized queries and handle input errors without server exceptions.",
                    url=action,
                )

        # Light, bounded rate-limit observation (6 attempts, no dictionary attack)
        form = self.login_forms[0]
        action = form.get("action_resolved") or self.target
        method = (form.get("method") or "get").upper()
        statuses: List[int] = []
        protected = False
        attempts = 6
        for i in range(attempts):
            rnd = "".join(random.choices(string.ascii_lowercase + string.digits, k=8))
            action, method, data = self._login_form_data(form, f"mbx_probe_{rnd}", f"Wrong!{rnd}")
            if method == "GET":
                r = self.fetch(action + ("&" if "?" in action else "?") + urllib.parse.urlencode(data))
            else:
                r = self.fetch(action, method="POST", data=data)
            statuses.append(r.status)
            low = r.text().lower()
            if r.status in (429, 423, 403, 503) or any(
                k in low for k in ("too many requests", "rate limit", "locked", "captcha", "try again later", "blocked")
            ):
                protected = True
                break
        if not protected:
            self.add(
                title="No visible rate limiting on login form",
                severity="LOW",
                category="Authentication",
                evidence=f"{attempts}/{attempts} rapid invalid logins returned HTTP {', '.join(str(s) for s in statuses)} with no throttling, lockout or challenge message. (Light check only; no brute force performed.)",
                remediation="Add per-account and per-IP rate limiting, progressive delays, lockout/backoff and MFA for admin accounts.",
                url=action,
            )
        else:
            self.add(
                title="Login rate limiting / protection detected",
                severity="INFO",
                category="Authentication",
                evidence=f"Protection response after {len(statuses)} attempt(s): HTTP {statuses[-1]}",
                remediation="No action needed; keep thresholds tuned and monitor failed-login patterns.",
                url=action,
            )

    # -- runner ------------------------------------------------------------

    def run(self) -> "Finder":
        if not USE_COLOR:
            pass
        print()
        print("  " + cyan("◆") + " " + bold("Target ") + " " + self.target)
        mode_label = "DEEP (quick checks + safe active probes)" if self.deep else "QUICK (passive posture review)"
        print("  " + cyan("◆") + " " + bold("Mode   ") + " " + mode_label)
        print("  " + dim("  All checks are non-destructive and rate-conscious."))
        print()

        self.page = self.fetch(self.target)
        if self.page.status == 0:
            print("  " + red("✖") + " Target could not be reached: " + (self.page.error or "unknown error"))
            self.add(
                title="Target could not be reached",
                severity="INFO",
                category="Connectivity",
                evidence=self.page.error or "connection failed",
                remediation="Verify the URL, DNS, network access and TLS configuration.",
            )
            return self

        steps = [
            ("Security headers", self.check_headers),
            ("Server fingerprint", self.check_server_info),
            ("Cookie protections", self.check_cookies),
            ("TLS / transport configuration", self.check_tls),
            ("HTML content, mixed content and forms", self.check_html),
            ("Sensitive paths and directory listing", self.check_paths),
            ("CORS policy", self.check_cors),
        ]
        if self.deep:
            steps.extend(
                [
                    ("Parameter reflection and SQL error probes", self.check_params),
                    ("Login form probes (bounded, non-destructive)", self.check_login_forms),
                    ("Open redirect probes", self.check_open_redirects),
                ]
            )

        total = len(steps)
        live = sys.stdout.isatty()
        for idx, (label, fn) in enumerate(steps, start=1):
            prefix = f"  [{idx:02d}/{total:02d}] "
            if live:
                print(prefix + label + " " + dim("…"), end="", flush=True)
            else:
                print(prefix + label + " ...")
            before = len(self.findings)
            try:
                fn()
            except Exception as exc:  # noqa: BLE001
                msg = f"(skipped: {exc})"
                if live:
                    print("\r" + prefix + label + " " + yellow(msg))
                else:
                    print(" " * 4 + yellow(msg))
                continue
            added = len(self.findings) - before
            suffix = f"({added} finding{'s' if added != 1 else ''})"
            if live:
                print("\r" + prefix + label + " " + dim(suffix))
            else:
                print(" " * 4 + dim(suffix))

        print()
        print("  " + dim(f"Scan completed in {time.time() - self.scan_started:.1f}s · {len(self.findings)} raw observations"))
        return self

    # -- reporting ---------------------------------------------------------

    def counts(self) -> Dict[str, int]:
        result = {k: 0 for k in SEV_ORDER}
        for f in self.findings:
            result[f["severity"]] = result.get(f["severity"], 0) + 1
        return result

    def print_results(self) -> None:
        findings = self.sorted_findings()
        counts = self.counts()

        print_section("SCAN SUMMARY")
        print("  " + "   ".join(
            f"{sev_colored(k)} {bold(str(counts.get(k, 0)))}" for k in ("HIGH", "MEDIUM", "LOW", "INFO")
        ))
        print()

        if not findings:
            print("  " + green("✔ No issues were identified by the enabled checks."))
            print("  " + dim("  This is not a guarantee of security; manual review is still recommended."))
            return

        icons = {"HIGH": "▲", "MEDIUM": "◆", "LOW": "●", "INFO": "ℹ"}
        print_section("FINDINGS")
        for idx, f in enumerate(findings, start=1):
            sev = f["severity"]
            icon = icons.get(sev, "•")
            color_fn = {"HIGH": red, "MEDIUM": orange, "LOW": yellow, "INFO": blue}.get(sev, blue)
            header = f"{color_fn(icon + ' ' + sev):<20} {bold(f['title'])}"
            print(f"  {bold(f'{idx:02d}.')} {header}")
            print(f"      {dim('Category')} : {f['category']}")
            print(f"      {dim('URL')}      : {f['url']}")
            print(f"      {dim('Evidence')} : {f['evidence']}")
            print(f"      {dim('Fix')}      : {f['remediation']}")
            print()


# ---------------------------------------------------------------------------
# Report writers
# ---------------------------------------------------------------------------

def _safe_filename(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9._-]+", "_", text).strip("_") or "target"


def timestamp_slug() -> str:
    return dt.datetime.now().strftime("%Y%m%d_%H%M%S")


def build_json_report(finder: Finder) -> Dict:
    return {
        "tool": TOOL_NAME,
        "version": VERSION,
        "credit": "Dev by MUBIN BRO",
        "target": finder.target,
        "mode": finder.mode,
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "duration_seconds": round(time.time() - finder.scan_started, 2),
        "counts": finder.counts(),
        "findings": finder.sorted_findings(),
    }


def build_html_report(finder: Finder) -> str:
    findings = finder.sorted_findings()
    counts = finder.counts()
    target_e = html_lib.escape(finder.target)
    generated = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    duration = time.time() - finder.scan_started

    def badge(sev: str) -> str:
        cls = sev.lower()
        return f'<span class="badge badge-{cls}">{html_lib.escape(sev)}</span>'

    cards = []
    if not findings:
        cards.append(
            '<div class="empty"><div class="empty-icon">✓</div>'
            '<h3>No issues identified</h3>'
            '<p>The enabled checks did not observe a finding on this target. '
            'This does not prove security; manual review is still recommended.</p></div>'
        )
    else:
        for idx, f in enumerate(findings, start=1):
            sev = f["severity"].lower()
            cards.append(
                f"""
                <article class="finding sev-{sev}">
                  <div class="f-head">
                    <span class="f-num">{idx:02d}</span>
                    <span class="badge badge-{sev}">{html_lib.escape(f['severity'])}</span>
                    <h3>{html_lib.escape(f['title'])}</h3>
                  </div>
                  <div class="meta">
                    <span class="chip">{html_lib.escape(f['category'])}</span>
                    <span class="url">{html_lib.escape(f['url'])}</span>
                  </div>
                  <div class="block">
                    <div class="label">Evidence</div>
                    <pre>{html_lib.escape(f['evidence'])}</pre>
                  </div>
                  <div class="block fix">
                    <div class="label">Recommended fix</div>
                    <p>{html_lib.escape(f['remediation'])}</p>
                  </div>
                </article>
                """
            )

    stat_cards = ""
    for key in ("HIGH", "MEDIUM", "LOW", "INFO"):
        stat_cards += f"""
        <div class="stat stat-{key.lower()}">
          <div class="stat-num">{counts.get(key, 0)}</div>
          <div class="stat-label">{key}</div>
        </div>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MUBIN BRO • Vulnerability Report</title>
<style>
  :root {{
    --bg: #060913;
    --card: rgba(17, 24, 43, .82);
    --line: rgba(148, 163, 184, .18);
    --txt: #e8eefc;
    --muted: #93a4c3;
    --cyan: #22d3ee;
    --violet: #a78bfa;
    --pink: #f472b6;
    --high: #ff5c7a;
    --medium: #ffab4c;
    --low: #f6d365;
    --info: #4cc9f0;
  }}
  * {{ box-sizing: border-box; }}
  html, body {{ margin: 0; padding: 0; }}
  body {{
    font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    color: var(--txt);
    background:
      radial-gradient(900px 480px at 12% -8%, rgba(34, 211, 238, .17), transparent 60%),
      radial-gradient(900px 520px at 88% 0%, rgba(244, 114, 182, .14), transparent 60%),
      radial-gradient(1000px 700px at 50% 110%, rgba(167, 139, 250, .13), transparent 60%),
      var(--bg);
    min-height: 100vh;
    padding: 36px 18px 64px;
  }}
  .wrap {{ max-width: 1080px; margin: 0 auto; }}
  .hero {{
    position: relative;
    text-align: center;
    padding: 42px 24px 34px;
    border: 1px solid var(--line);
    border-radius: 26px;
    background: linear-gradient(160deg, rgba(18, 26, 48, .9), rgba(9, 13, 26, .86));
    box-shadow: 0 30px 80px rgba(0, 0, 0, .45), inset 0 1px 0 rgba(255,255,255,.04);
    overflow: hidden;
  }}
  .hero::before {{
    content: "";
    position: absolute; inset: 0;
    background: linear-gradient(90deg, transparent, rgba(34,211,238,.08), rgba(167,139,250,.10), rgba(244,114,182,.08), transparent);
    pointer-events: none;
  }}
  .brand {{
    font-size: clamp(36px, 7vw, 64px);
    font-weight: 900;
    letter-spacing: .16em;
    line-height: 1.05;
    background: linear-gradient(95deg, var(--cyan), var(--violet) 48%, var(--pink));
    -webkit-background-clip: text;
    background-clip: text;
    color: transparent;
    filter: drop-shadow(0 0 24px rgba(34, 211, 238, .22));
  }}
  .tagline {{
    margin-top: 10px;
    font-size: 14px;
    letter-spacing: .42em;
    color: #c7d6f4;
    text-transform: uppercase;
  }}
  .sub {{ color: var(--muted); font-size: 14px; margin: 12px 0 0; }}
  .target {{
    display: inline-block;
    margin-top: 20px;
    padding: 10px 18px;
    border-radius: 999px;
    border: 1px solid rgba(34, 211, 238, .35);
    background: rgba(34, 211, 238, .08);
    color: #a5f3fc;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 13px;
    word-break: break-all;
  }}
  .stats {{
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 14px;
    margin: 22px 0 10px;
  }}
  .stat {{
    border: 1px solid var(--line);
    border-radius: 18px;
    padding: 18px 16px;
    background: var(--card);
    text-align: center;
    box-shadow: 0 16px 40px rgba(0,0,0,.25);
  }}
  .stat-num {{ font-size: 32px; font-weight: 800; line-height: 1; }}
  .stat-label {{ margin-top: 7px; font-size: 11px; letter-spacing: .22em; color: var(--muted); }}
  .stat-high .stat-num {{ color: var(--high); }}
  .stat-medium .stat-num {{ color: var(--medium); }}
  .stat-low .stat-num {{ color: var(--low); }}
  .stat-info .stat-num {{ color: var(--info); }}
  .meta-row {{
    display: flex; flex-wrap: wrap; gap: 10px 18px; justify-content: space-between;
    color: var(--muted); font-size: 12px; margin: 14px 4px 22px;
  }}
  .finding {{
    position: relative;
    border: 1px solid var(--line);
    border-radius: 20px;
    background: var(--card);
    padding: 22px 22px 18px;
    margin-bottom: 16px;
    box-shadow: 0 18px 46px rgba(0,0,0,.28);
    backdrop-filter: blur(8px);
    overflow: hidden;
  }}
  .finding::before {{
    content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 4px;
    background: linear-gradient(180deg, var(--cyan), var(--violet));
  }}
  .finding.sev-high::before {{ background: linear-gradient(180deg, #ff5c7a, #ff9a62); }}
  .finding.sev-medium::before {{ background: linear-gradient(180deg, #ffab4c, #f6d365); }}
  .finding.sev-low::before {{ background: linear-gradient(180deg, #f6d365, #a3e635); }}
  .finding.sev-info::before {{ background: linear-gradient(180deg, #4cc9f0, #818cf8); }}
  .f-head {{ display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }}
  .f-num {{
    font-family: ui-monospace, monospace; font-size: 12px; color: var(--muted);
    border: 1px solid var(--line); border-radius: 8px; padding: 3px 7px;
  }}
  .f-head h3 {{ margin: 0; font-size: 17px; line-height: 1.35; font-weight: 700; }}
  .badge {{
    display: inline-block; font-size: 10px; font-weight: 800; letter-spacing: .12em;
    padding: 5px 9px; border-radius: 999px; border: 1px solid transparent;
  }}
  .badge-high {{ color: #ffd7df; background: rgba(255, 92, 122, .16); border-color: rgba(255, 92, 122, .45); }}
  .badge-medium {{ color: #ffe3bf; background: rgba(255, 171, 76, .15); border-color: rgba(255, 171, 76, .45); }}
  .badge-low {{ color: #fff3c4; background: rgba(246, 211, 101, .13); border-color: rgba(246, 211, 101, .4); }}
  .badge-info {{ color: #d3f3ff; background: rgba(76, 201, 240, .13); border-color: rgba(76, 201, 240, .4); }}
  .meta {{ display: flex; flex-wrap: wrap; gap: 8px 12px; align-items: center; margin: 12px 0 14px; }}
  .chip {{
    font-size: 11px; color: #c7d6f4; background: rgba(148, 163, 184, .12);
    border: 1px solid var(--line); border-radius: 8px; padding: 3px 8px;
  }}
  .meta .url {{
    font-family: ui-monospace, monospace; font-size: 11px; color: var(--muted);
    word-break: break-all;
  }}
  .block {{ margin-top: 10px; }}
  .label {{
    font-size: 10px; letter-spacing: .18em; text-transform: uppercase;
    color: var(--muted); margin-bottom: 6px;
  }}
  pre, .block p {{
    margin: 0; font-size: 13px; line-height: 1.65; white-space: pre-wrap; word-break: break-word;
    color: #dbe5fa;
  }}
  pre {{
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    background: rgba(3, 7, 18, .6); border: 1px solid var(--line);
    border-radius: 12px; padding: 12px 14px;
  }}
  .block.fix p {{ color: #c9f7df; }}
  .empty {{
    text-align: center; padding: 48px 20px; border: 1px solid var(--line);
    border-radius: 22px; background: var(--card);
  }}
  .empty-icon {{
    width: 58px; height: 58px; line-height: 58px; margin: 0 auto 14px;
    border-radius: 50%; font-size: 26px; color: #06281a;
    background: linear-gradient(135deg, #6ee7b7, #22d3ee);
  }}
  .empty h3 {{ margin: 0 0 8px; }}
  .empty p {{ color: var(--muted); margin: 0 auto; max-width: 540px; }}
  footer {{
    text-align: center; color: var(--muted); font-size: 12px;
    margin-top: 34px; padding-top: 18px; border-top: 1px solid var(--line);
  }}
  footer strong {{ color: #dbe5fa; }}
  @media (max-width: 720px) {{
    .stats {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    .hero {{ padding: 30px 16px 26px; }}
    .tagline {{ letter-spacing: .25em; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <header class="hero">
    <div class="brand">MUBIN BRO</div>
    <div class="tagline">Vulnerability Finder</div>
    <p class="sub">Premium security posture report · Dev by MUBIN BRO</p>
    <div class="target">{target_e}</div>
  </header>

  <section class="stats">
    {stat_cards}
  </section>

  <div class="meta-row">
    <span>Mode: <strong>{html_lib.escape(finder.mode.upper())}</strong></span>
    <span>Generated: <strong>{generated}</strong></span>
    <span>Duration: <strong>{duration:.1f}s</strong></span>
    <span>Scope: <strong>Authorized testing only</strong></span>
  </div>

  <main>
    {''.join(cards)}
  </main>

  <footer>
    <p><strong>MUBIN BRO — Vulnerability Finder v{VERSION}</strong> · Dev by MUBIN BRO</p>
    <p>Non-destructive automated review. Automated results are a starting point; validate every finding manually.</p>
  </footer>
</div>
</body>
</html>
"""


def save_reports(finder: Finder, outdir: Optional[str] = None) -> Dict[str, str]:
    outdir = outdir or REPORT_DIR
    os.makedirs(outdir, exist_ok=True)
    stamp = timestamp_slug()
    host = _safe_filename(finder.host or "target")
    base = os.path.join(outdir, f"mubin_report_{host}_{stamp}")
    html_path = base + ".html"
    json_path = base + ".json"

    with open(html_path, "w", encoding="utf-8") as fh:
        fh.write(build_html_report(finder))
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(build_json_report(finder), fh, indent=2, ensure_ascii=False)

    return {"html": html_path, "json": json_path}


# ---------------------------------------------------------------------------
# Interactive mode
# ---------------------------------------------------------------------------

def authorization_gate(interactive: bool = True) -> bool:
    print("  " + yellow("⚠") + " " + bold("Authorized use only"))
    print("  " + dim("  Use this tool only on systems you own or have explicit written permission to test."))
    print("  " + dim("  Checks are non-destructive: no data is deleted, changed or brute-forced."))
    print()
    try:
        answer = input("  " + cyan("Do you have written authorization for this target? [y/N] ")).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer in ("y", "yes")


def run_scan(target: str, mode: str, timeout: float, report: bool) -> Optional[Finder]:
    try:
        finder = Finder(target, mode=mode, timeout=timeout)
    except ValueError as exc:
        print("  " + red("✖") + f" Invalid target: {exc}")
        return None

    finder.run()
    finder.print_results()

    if report:
        try:
            paths = save_reports(finder)
            print_section("REPORTS SAVED")
            print("  " + green("✔") + " HTML  : " + paths["html"])
            print("  " + green("✔") + " JSON  : " + paths["json"])
            print("  " + dim("  Open the HTML file in any browser for the premium report view."))
        except Exception as exc:  # noqa: BLE001
            print("  " + red("✖") + f" Report could not be saved: {exc}")
    return finder


def interactive_menu(timeout: float) -> None:
    print_banner()
    while True:
        print("  " + bold("SELECT A SCAN MODE"))
        print()
        menu = [
            ("1", "Quick Scan", "Passive posture review: headers, cookies, TLS, forms, exposed files"),
            ("2", "Deep Scan", "Quick Scan + safe active probes: SQL errors, reflections, redirects, rate limit"),
            ("3", "Quick Scan + HTML Report", "Quick Scan and save the premium report to disk"),
            ("4", "Deep Scan + HTML Report", "Deep Scan and save the premium report to disk"),
            ("5", "Exit", "Close MUBIN BRO Vulnerability Finder"),
        ]
        for key, title, desc in menu:
            marker = red("●") if key == "5" else cyan("◆")
            print(f"  {marker} " + bold(f"[{key}]") + " " + bold(title))
            print("       " + dim(desc))
        print()
        try:
            choice = input("  " + cyan("Choose option") + " " + dim("[1-5]") + ": ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return

        if choice in ("5", "q", "quit", "exit"):
            print()
            print("  " + pink("Thanks for using MUBIN BRO Vulnerability Finder."))
            print("  " + dim("  Dev by MUBIN BRO · Stay safe and test responsibly."))
            print()
            return

        mapping = {
            "1": ("quick", False),
            "2": ("deep", False),
            "3": ("quick", True),
            "4": ("deep", True),
        }
        if choice not in mapping:
            print()
            print("  " + yellow("Please choose 1, 2, 3, 4 or 5."))
            print()
            continue
        mode, report = mapping[choice]

        print()
        try:
            target = input("  " + cyan("Target URL") + " " + dim("(e.g. https://example.com)") + ": ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not target:                                                                              print("  " + yellow("No URL entered."))
            print()                                                                                 continue

        print()
        if not authorization_gate():
            print()
            print("  " + yellow("Aborted. Authorization is required before scanning."))
            print()                                                                                 continue

        print()
        run_scan(target, mode=mode, timeout=timeout, report=report)

        print()
        try:                                                                                        input("  " + dim("Press Enter to return to the menu…"))
        except (EOFError, KeyboardInterrupt):
            print()
            return
        print()
        print_banner()
                                                                                        
# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:                                          parser = argparse.ArgumentParser(
        prog="mubin_vulnfinder",
        description="MUBIN BRO Vulnerability Finder — premium non-destructive web security posture scanner (Dev by MUBIN BRO).",
        epilog="Example: python3 mubin_vulnfinder.py -u https://example.com -m deep -r --yes",
    )
    parser.add_argument("-u", "--url", help="Target URL to scan")                           parser.add_argument("-m", "--mode", choices=["quick", "deep"], default="quick",
                        help="quick = passive posture review (default); deep = quick + safe active probes")
    parser.add_argument("-r", "--report", action="store_true",
                        help="Save a premium HTML report and a JSON report")
    parser.add_argument("--yes", action="store_true",
                        help="Confirm that you have written authorization for the target")
    parser.add_argument("--timeout", type=float, default=12.0, help="HTTP timeout in seconds (default: 12)")
    parser.add_argument("--menu", action="store_true", help="Always open the interactive menu")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")                                                                                           parser.add_argument("--color", action="store_true", help="Force colored output even when not a TTY")
    parser.add_argument("--outdir", default=None, help="Directory for saved reports (default: ./reports)")
    parser.add_argument("--version", action="version", version=f"{TOOL_NAME} v{VERSION} · Dev by MUBIN BRO")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    global USE_COLOR
    args = build_arg_parser().parse_args(argv)

    if args.no_color:
        USE_COLOR = False
    elif args.color:
        USE_COLOR = True
    else:
        USE_COLOR = sys.stdout.isatty()

    if args.menu or not args.url:
        interactive_menu(args.timeout)
        return 0

    print_banner()
    if not args.yes:
        if not sys.stdin.isatty():
            print("  " + red("✖") + " Authorization confirmation required. Re-run with --yes after confirming permission.")
            return 2
        if not authorization_gate():
            print("  " + yellow("Aborted. Authorization is required before scanning."))
            return 2

    try:
        finder = Finder(args.url, mode=args.mode, timeout=args.timeout)
    except ValueError as exc:
        print("  " + red("✖") + f" Invalid target: {exc}")
        return 2

    finder.run()
    finder.print_results()

    if args.report:
        try:
            paths = save_reports(finder, outdir=args.outdir)
            print_section("REPORTS SAVED")
            print("  " + green("✔") + " HTML  : " + paths["html"])
            print("  " + green("✔") + " JSON  : " + paths["json"])
            print("  " + dim("  Open the HTML file in any browser for the premium report view."))
        except Exception as exc:  # noqa: BLE001
            print("  " + red("✖") + f" Report could not be saved: {exc}")
            return 1

    print()
    print("  " + dim("Dev by MUBIN BRO · Test responsibly · Validate findings manually."))
    print()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\n  Interrupted.")
        raise SystemExit(130)
