#!/usr/bin/env python3
"""Web Security Checker: passive security-posture audit of a website.

Only performs requests a normal browser would make (a few GETs plus one TLS
handshake). No fuzzing, no payloads, no crawling, no exploitation.

Use ONLY on sites you own or are explicitly authorised to assess.
Standard library only.
"""
from __future__ import annotations

import argparse
import http.client
import json
import re
import socket
import ssl
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

UA = "WebSecurityChecker/1.0 (passive posture check; educational)"
DEDUCTION = {"HIGH": 15, "MEDIUM": 8, "LOW": 3}


@dataclass
class Finding:
    id: str
    title: str
    status: str    # PASS | WARN | FAIL | INFO
    severity: str  # HIGH | MEDIUM | LOW
    detail: str
    fix: str = ""


@dataclass
class Response:
    status: int
    headers: list[tuple[str, str]]

    def get(self, name: str) -> str | None:
        vals = [v for k, v in self.headers if k.lower() == name.lower()]
        return ", ".join(vals) if vals else None

    def get_all(self, name: str) -> list[str]:
        return [v for k, v in self.headers if k.lower() == name.lower()]


# --------------------------------------------------------------------------- #
# Network helpers
# --------------------------------------------------------------------------- #
def fetch(scheme: str, host: str, port: int, path: str = "/",
          timeout: float = 8.0, verify: bool = True) -> Response:
    """One GET request, redirects NOT followed."""
    if scheme == "https":
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": UA, "Accept": "*/*"})
        resp = conn.getresponse()
        resp.read(65536)
        return Response(resp.status, resp.getheaders())
    finally:
        conn.close()


def get_tls_info(host: str, port: int, timeout: float = 8.0) -> tuple[dict | None, str | None, str | None]:
    """Return (cert, tls_version, error). cert is None if verification failed."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                return ssock.getpeercert(), ssock.version(), None
    except ssl.SSLCertVerificationError as exc:
        return None, None, f"certificate verification failed: {exc.verify_message}"
    except (ssl.SSLError, OSError) as exc:
        return None, None, f"TLS handshake failed: {exc}"


# --------------------------------------------------------------------------- #
# Checks (pure functions, easy to unit-test)
# --------------------------------------------------------------------------- #
def check_security_headers(resp: Response, is_https: bool) -> list[Finding]:
    f: list[Finding] = []
    csp = resp.get("content-security-policy")

    if is_https:
        hsts = resp.get("strict-transport-security")
        if not hsts:
            f.append(Finding("hsts", "HSTS", "FAIL", "MEDIUM",
                             "Strict-Transport-Security header is missing.",
                             "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"))
        else:
            m = re.search(r"max-age=(\d+)", hsts, re.I)
            age = int(m.group(1)) if m else 0
            if age < 15552000:
                f.append(Finding("hsts", "HSTS", "WARN", "LOW",
                                 f"max-age is {age}s (< 180 days).",
                                 "Use max-age of at least 31536000."))
            else:
                f.append(Finding("hsts", "HSTS", "PASS", "MEDIUM", f"Present (max-age={age})."))

    if not csp:
        f.append(Finding("csp", "Content-Security-Policy", "FAIL", "MEDIUM",
                         "No CSP header: weaker protection against XSS and data injection.",
                         "Define a CSP, starting with: default-src 'self'"))
    elif "unsafe-inline" in csp or "unsafe-eval" in csp:
        f.append(Finding("csp", "Content-Security-Policy", "WARN", "LOW",
                         "CSP allows 'unsafe-inline' or 'unsafe-eval'.",
                         "Use nonces or hashes instead of unsafe-inline."))
    else:
        f.append(Finding("csp", "Content-Security-Policy", "PASS", "MEDIUM", "Present."))

    xfo = resp.get("x-frame-options")
    if xfo or (csp and "frame-ancestors" in csp):
        f.append(Finding("clickjacking", "Clickjacking protection", "PASS", "MEDIUM",
                         "X-Frame-Options or CSP frame-ancestors present."))
    else:
        f.append(Finding("clickjacking", "Clickjacking protection", "FAIL", "MEDIUM",
                         "Page can be embedded in a third-party frame.",
                         "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'."))

    if (resp.get("x-content-type-options") or "").lower() == "nosniff":
        f.append(Finding("nosniff", "X-Content-Type-Options", "PASS", "LOW", "nosniff set."))
    else:
        f.append(Finding("nosniff", "X-Content-Type-Options", "FAIL", "LOW",
                         "MIME sniffing is not disabled.",
                         "Add: X-Content-Type-Options: nosniff"))

    for hid, title, fix in (
        ("referrer", "Referrer-Policy", "Add: Referrer-Policy: strict-origin-when-cross-origin"),
        ("permissions", "Permissions-Policy", "Add a Permissions-Policy restricting camera, mic, geolocation."),
    ):
        header = "referrer-policy" if hid == "referrer" else "permissions-policy"
        if resp.get(header):
            f.append(Finding(hid, title, "PASS", "LOW", "Present."))
        else:
            f.append(Finding(hid, title, "WARN", "LOW", "Header is missing.", fix))
    return f


def check_cookies(resp: Response, is_https: bool) -> list[Finding]:
    findings: list[Finding] = []
    for raw in resp.get_all("set-cookie"):
        parts = [p.strip() for p in raw.split(";")]
        name = parts[0].split("=", 1)[0]
        flags = {p.split("=", 1)[0].lower() for p in parts[1:]}
        problems = []
        if is_https and "secure" not in flags:
            problems.append("missing Secure")
        if "httponly" not in flags:
            problems.append("missing HttpOnly")
        if "samesite" not in flags:
            problems.append("missing SameSite")
        if problems:
            sev = "MEDIUM" if ("missing Secure" in problems or "missing HttpOnly" in problems) else "LOW"
            findings.append(Finding(f"cookie:{name}", f"Cookie '{name}'", "FAIL" if sev == "MEDIUM" else "WARN",
                                    sev, ", ".join(problems) + ".",
                                    "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies."))
        else:
            findings.append(Finding(f"cookie:{name}", f"Cookie '{name}'", "PASS", "MEDIUM",
                                    "Secure, HttpOnly and SameSite set."))
    return findings


def check_disclosure(resp: Response) -> list[Finding]:
    findings = []
    server = resp.get("server")
    if server and re.search(r"\d+\.\d+", server):
        findings.append(Finding("server-banner", "Server version disclosure", "WARN", "LOW",
                                f"Server header reveals version: '{server}'.",
                                "Hide the version (e.g. server_tokens off / ServerTokens Prod)."))
    powered = resp.get("x-powered-by")
    if powered:
        findings.append(Finding("x-powered-by", "X-Powered-By disclosure", "WARN", "LOW",
                                f"Technology disclosed: '{powered}'.",
                                "Remove the X-Powered-By header."))
    if not findings:
        findings.append(Finding("disclosure", "Technology disclosure", "PASS", "LOW",
                                "No version information leaked in headers."))
    return findings


def check_https_redirect(resp: Response | None, error: str | None = None) -> Finding:
    if resp is None:
        return Finding("https-redirect", "HTTP to HTTPS redirect", "INFO", "MEDIUM",
                       f"Port 80 not reachable ({error}).")
    loc = resp.get("location") or ""
    if resp.status in (301, 302, 307, 308) and loc.lower().startswith("https://"):
        return Finding("https-redirect", "HTTP to HTTPS redirect", "PASS", "MEDIUM",
                       f"HTTP redirects to HTTPS ({resp.status}).")
    return Finding("https-redirect", "HTTP to HTTPS redirect", "FAIL", "MEDIUM",
                   "Plain HTTP does not redirect to HTTPS.",
                   "Redirect all HTTP traffic to HTTPS with a 301.")


def check_certificate(cert: dict | None, version: str | None, error: str | None,
                      now: datetime | None = None) -> list[Finding]:
    if error:
        return [Finding("tls", "TLS / certificate", "FAIL", "HIGH", error,
                        "Install a valid certificate (e.g. Let's Encrypt) matching the hostname.")]
    now = now or datetime.now(timezone.utc)
    findings = []
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), timezone.utc)
    days = (expires - now).days
    if days < 0:
        findings.append(Finding("cert-expiry", "Certificate expiry", "FAIL", "HIGH",
                                f"Certificate expired {-days} days ago.", "Renew the certificate now."))
    elif days < 14:
        findings.append(Finding("cert-expiry", "Certificate expiry", "WARN", "MEDIUM",
                                f"Certificate expires in {days} days.", "Renew soon; automate renewal."))
    else:
        findings.append(Finding("cert-expiry", "Certificate expiry", "PASS", "HIGH",
                                f"Valid, expires in {days} days ({expires:%Y-%m-%d})."))
    if version in ("TLSv1.2", "TLSv1.3"):
        findings.append(Finding("tls-version", "TLS protocol version", "PASS", "HIGH", f"Negotiated {version}."))
    else:
        findings.append(Finding("tls-version", "TLS protocol version", "FAIL", "HIGH",
                                f"Negotiated {version}.", "Disable TLS 1.0/1.1 and SSL."))
    return findings


def score(findings: list[Finding]) -> tuple[int, str]:
    total = 100
    for f in findings:
        if f.status == "FAIL":
            total -= DEDUCTION[f.severity]
        elif f.status == "WARN":
            total -= DEDUCTION[f.severity] // 2
    total = max(total, 0)
    grade = "A" if total >= 90 else "B" if total >= 80 else "C" if total >= 65 else "D" if total >= 50 else "F"
    return total, grade


# --------------------------------------------------------------------------- #
# Orchestration and reporting
# --------------------------------------------------------------------------- #
def normalize(target: str) -> tuple[str, str, int, str]:
    if "://" not in target:
        target = "https://" + target
    u = urlparse(target)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError(f"invalid target: {target}")
    port = u.port or (443 if u.scheme == "https" else 80)
    return u.scheme, u.hostname, port, u.path or "/"


def scan(target: str, timeout: float = 8.0) -> dict:
    scheme, host, port, path = normalize(target)
    is_https = scheme == "https"
    findings: list[Finding] = []
    verify = True

    if is_https:
        cert, version, err = get_tls_info(host, port, timeout)
        findings += check_certificate(cert, version, err)
        verify = err is None
    else:
        findings.append(Finding("https", "HTTPS", "FAIL", "HIGH",
                                "Target is served over plain HTTP.", "Serve the site over HTTPS."))

    resp = fetch(scheme, host, port, path, timeout, verify=verify)
    findings += check_security_headers(resp, is_https)
    findings += check_cookies(resp, is_https)
    findings += check_disclosure(resp)

    if is_https and port == 443:
        try:
            findings.append(check_https_redirect(fetch("http", host, 80, "/", timeout)))
        except OSError as exc:
            findings.append(check_https_redirect(None, str(exc)))

    try:
        st = fetch(scheme, host, port, "/.well-known/security.txt", timeout, verify=verify).status
    except OSError:
        st = 0
    findings.append(Finding("security-txt", "security.txt", "PASS" if st == 200 else "INFO", "LOW",
                            "Vulnerability disclosure contact published." if st == 200 else
                            "No /.well-known/security.txt found (RFC 9116).",
                            "" if st == 200 else "Publish a security.txt with a security contact."))
    pts, grade = score(findings)
    return {"target": f"{scheme}://{host}:{port}", "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "http_status": resp.status, "score": pts, "grade": grade,
            "findings": [asdict(x) for x in findings]}


def render_markdown(r: dict) -> str:
    icon = {"PASS": "PASS", "WARN": "WARN", "FAIL": "FAIL", "INFO": "INFO"}
    out = [f"# Web Security Report: {r['target']}", "",
           f"- **Grade:** {r['grade']} ({r['score']}/100)",
           f"- **Scanned at:** {r['scanned_at']}", f"- **HTTP status:** {r['http_status']}", "",
           "| Status | Check | Severity | Detail |", "|--------|-------|----------|--------|"]
    for x in r["findings"]:
        out.append(f"| {icon[x['status']]} | {x['title']} | {x['severity']} | {x['detail']} |")
    fixes = [x for x in r["findings"] if x["fix"] and x["status"] in ("FAIL", "WARN", "INFO")]
    if fixes:
        out += ["", "## Recommended fixes", ""]
        out += [f"- **{x['title']}**: {x['fix']}" for x in fixes]
    return "\n".join(out) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("target", help="URL or hostname, e.g. https://example.com")
    p.add_argument("--authorized", action="store_true",
                   help="confirm you own the target or have written permission to assess it")
    p.add_argument("--timeout", type=float, default=8.0)
    p.add_argument("--out-dir", default=None, help="write report.json and report.md here")
    args = p.parse_args()

    if not args.authorized:
        print("Refusing to run: pass --authorized to confirm you own this site or have "
              "explicit permission to assess it.", file=sys.stderr)
        return 2
    try:
        report = scan(args.target, args.timeout)
    except (ValueError, OSError) as exc:
        print(f"Scan failed: {exc}", file=sys.stderr)
        return 1

    print(f"{report['target']}  grade {report['grade']} ({report['score']}/100)")
    for x in report["findings"]:
        print(f"  [{x['status']:<4}] {x['title']:<28} {x['detail']}")
    if args.out_dir:
        d = Path(args.out_dir)
        d.mkdir(parents=True, exist_ok=True)
        (d / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        (d / "report.md").write_text(render_markdown(report), encoding="utf-8")
        print(f"Reports written to {d}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
