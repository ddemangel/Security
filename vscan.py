#!/usr/bin/env python3
"""Verified Scanner: active (but non-destructive) checks, only after the
site owner proves control of the target.

Workflow (same model as Google Search Console and commercial scanners):
    1. vscan.py token  example.com   -> issues a random one-time token
    2. owner publishes it on the site (file or <meta> tag)
    3. vscan.py verify example.com   -> we fetch it and confirm control
    4. vscan.py scan   example.com   -> only now are active checks allowed

Safety design: ownership proof with expiry, SSRF/scope guard, request budget,
rate limiting, circuit breaker, audit log, no exploit payloads, response
bodies are never stored. Standard library only.
"""
from __future__ import annotations

import argparse
import hmac
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

UA = "VerifiedScanner/1.0 (owner-authorised scan; non-destructive)"
VERIFY_PATH = "/.well-known/vscan-verification.txt"
META_NAME = "vscan-verification"
TOKEN_TTL = timedelta(hours=24)         # time allowed to publish the token
VERIFY_VALIDITY = timedelta(days=7)     # how long a verification stays valid
MAX_REQUESTS = 40
REQUEST_DELAY = 0.5                     # seconds between requests


class VscanError(Exception):
    pass


class VerificationError(VscanError):
    pass


class NotVerified(VscanError):
    pass


class ScopeError(VscanError):
    pass


class ScanAborted(VscanError):
    pass


def now() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- #
# State: tokens, verification status, audit log
# --------------------------------------------------------------------------- #
class State:
    def __init__(self, directory: str | Path):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.file = self.dir / "state.json"
        self.audit = self.dir / "audit.log"

    def _load(self) -> dict:
        return json.loads(self.file.read_text()) if self.file.exists() else {}

    def _save(self, data: dict) -> None:
        self.file.write_text(json.dumps(data, indent=2))

    def issue_token(self, site: str) -> str:
        token = "vscan-" + secrets.token_hex(16)
        data = self._load()
        data[site] = {"token": token, "issued": now().isoformat(), "verified_at": None}
        self._save(data)
        self.log("token_issued", site)
        return token

    def get(self, site: str) -> dict | None:
        return self._load().get(site)

    def mark_verified(self, site: str, method: str) -> None:
        data = self._load()
        data[site]["verified_at"] = now().isoformat()
        data[site]["method"] = method
        self._save(data)
        self.log("verified", site, method=method)

    def is_verified(self, site: str) -> bool:
        rec = self.get(site)
        if not rec or not rec.get("verified_at"):
            return False
        return now() - datetime.fromisoformat(rec["verified_at"]) <= VERIFY_VALIDITY

    def log(self, event: str, site: str, **extra) -> None:
        line = {"ts": now().isoformat(timespec="seconds"), "event": event, "site": site, **extra}
        with self.audit.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(line) + "\n")


# --------------------------------------------------------------------------- #
# Target parsing, scope guard, HTTP
# --------------------------------------------------------------------------- #
def parse_site(site: str) -> tuple[str, int | None, str]:
    """Return (host, explicit_port, netloc_identity). Accepts 'example.com' or a URL."""
    site = re.sub(r"^https?://", "", site.strip().lower()).split("/")[0]
    if not site:
        raise ScopeError("empty target")
    host, _, port = site.partition(":")
    if not re.fullmatch(r"[a-z0-9.-]+", host):
        raise ScopeError(f"invalid host: {host!r}")
    return host, (int(port) if port else None), site


def assert_public(host: str, allow_local: bool = False) -> None:
    """SSRF guard: refuse hosts resolving to private, loopback or reserved ranges."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ScopeError(f"cannot resolve {host}: {exc}") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not allow_local and not ip.is_global:
            raise ScopeError(f"{host} resolves to non-public address {ip}; refusing")


def fetch(scheme, host, port, path, method="GET", headers=None, timeout=6.0, max_bytes=4096):
    """Single request, redirects never followed, body capped."""
    port = port or (443 if scheme == "https" else 80)
    if scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout,
                                           context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    hdrs = {"User-Agent": UA, "Accept": "*/*"}
    hdrs.update(headers or {})
    try:
        conn.request(method, path, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.getheaders(), resp.read(max_bytes)
    finally:
        conn.close()


def hget(headers, name: str) -> str | None:
    vals = [v for k, v in headers if k.lower() == name.lower()]
    return ", ".join(vals) if vals else None


NETWORK_ERRORS = (OSError, http.client.HTTPException)


# --------------------------------------------------------------------------- #
# Ownership verification
# --------------------------------------------------------------------------- #
META_RES = (
    re.compile(rb'<meta[^>]+name=["\']' + META_NAME.encode() + rb'["\'][^>]+content=["\']([^"\']+)["\']', re.I),
    re.compile(rb'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']' + META_NAME.encode() + rb'["\']', re.I),
)


def verify_ownership(state: State, site: str, allow_local: bool = False, timeout: float = 6.0) -> str:
    host, port, netloc = parse_site(site)
    rec = state.get(netloc)
    if not rec:
        raise VerificationError("no token issued for this site: run 'token' first")
    if now() - datetime.fromisoformat(rec["issued"]) > TOKEN_TTL:
        raise VerificationError("token expired (24h): issue a new one")
    assert_public(host, allow_local)
    expected = rec["token"].encode()

    for scheme in ("https", "http"):
        try:
            status, _, body = fetch(scheme, host, port, VERIFY_PATH, timeout=timeout)
            if status == 200 and hmac.compare_digest(body.strip(), expected):
                state.mark_verified(netloc, "file")
                return "file"
            status, _, body = fetch(scheme, host, port, "/", timeout=timeout, max_bytes=65536)
            if status == 200:
                for rx in META_RES:
                    m = rx.search(body)
                    if m and hmac.compare_digest(m.group(1), expected):
                        state.mark_verified(netloc, "meta")
                        return "meta"
        except NETWORK_ERRORS:
            continue
    state.log("verify_failed", netloc)
    raise VerificationError("token not found on the site (redirects are not followed; "
                            "the file must answer HTTP 200 on the exact host)")


# --------------------------------------------------------------------------- #
# Scanner
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    id: str
    title: str
    severity: str  # HIGH | MEDIUM | LOW | INFO
    detail: str
    evidence: str
    fix: str


SENSITIVE_FILES = [
    ("/.git/HEAD", "Exposed Git repository", "HIGH", lambda b: b.startswith(b"ref:"),
     "Block access to /.git and remove it from the web root."),
    ("/.env", "Exposed .env file", "HIGH", lambda b: re.search(rb"^[A-Z][A-Z0-9_]{2,}=", b, re.M) is not None,
     "Move secrets out of the web root and rotate every exposed credential."),
    ("/backup.zip", "Backup archive exposed", "HIGH", lambda b: b.startswith(b"PK\x03\x04"),
     "Remove backups from the web root."),
    ("/wp-config.php.bak", "WordPress config backup exposed", "HIGH", lambda b: b"DB_PASSWORD" in b,
     "Delete the backup and rotate the database password."),
    ("/phpinfo.php", "phpinfo() page exposed", "MEDIUM", lambda b: b"phpinfo()" in b or b"PHP Version" in b,
     "Remove phpinfo files from production."),
    ("/server-status", "Apache server-status exposed", "MEDIUM", lambda b: b"Apache Server Status" in b,
     "Restrict /server-status to localhost."),
    ("/.DS_Store", "macOS .DS_Store exposed", "LOW", lambda b: b.startswith(b"\x00\x00\x00\x01Bud1"),
     "Delete .DS_Store files; they leak directory structure."),
]
LISTING_PATHS = ["/", "/uploads/", "/backup/", "/images/"]
LISTING_SIGS = (b"Index of /", b"Directory listing for")
ERROR_SIGS = (b"Traceback (most recent call last)", b"Stack trace:", b"Fatal error:", b"at java.",
              b"Whitelabel Error Page", b"Exception in thread", b"System.NullReferenceException")
RISKY_METHODS = {"TRACE", "PUT", "DELETE", "CONNECT"}


class Scanner:
    def __init__(self, scheme, host, port, delay=REQUEST_DELAY, max_requests=MAX_REQUESTS, timeout=6.0):
        self.scheme, self.host, self.port = scheme, host, port
        self.delay, self.max_requests, self.timeout = delay, max_requests, timeout
        self.requests = 0
        self.bad_streak = 0

    def req(self, path, method="GET", headers=None, max_bytes=4096):
        """Budgeted, rate-limited request with a circuit breaker."""
        if self.requests >= self.max_requests:
            raise ScanAborted("request budget exhausted")
        if self.requests and self.delay:
            time.sleep(self.delay)
        self.requests += 1
        try:
            status, hdrs, body = fetch(self.scheme, self.host, self.port, path, method,
                                       headers, self.timeout, max_bytes)
        except NETWORK_ERRORS:
            status, hdrs, body = 0, [], b""
        self.bad_streak = self.bad_streak + 1 if (status == 0 or status == 429 or status >= 500) else 0
        if self.bad_streak >= 3:
            raise ScanAborted("target looks unstable (3 consecutive errors/429/5xx): stopping")
        return status, hdrs, body

    # -- checks ------------------------------------------------------------ #
    def check_sensitive_files(self) -> list[Finding]:
        out = []
        for path, title, sev, signature, fix in SENSITIVE_FILES:
            status, _, body = self.req(path)
            if status == 200 and signature(body):
                out.append(Finding(f"exposed:{path}", title, sev,
                                   f"{path} is publicly readable.",
                                   "HTTP 200 and content matches the expected file signature "
                                   "(content not stored).", fix))
        return out

    def check_directory_listing(self) -> list[Finding]:
        out = []
        for path in LISTING_PATHS:
            status, _, body = self.req(path)
            if status == 200 and any(sig in body for sig in LISTING_SIGS):
                out.append(Finding(f"listing:{path}", "Directory listing enabled", "MEDIUM",
                                   f"{path} lists its files.", "Auto-index page detected.",
                                   "Disable autoindex / Options -Indexes."))
        return out

    def check_cors(self) -> list[Finding]:
        origin = "https://vscan-probe.invalid"
        status, hdrs, _ = self.req("/", headers={"Origin": origin})
        acao, acac = hget(hdrs, "access-control-allow-origin"), hget(hdrs, "access-control-allow-credentials")
        if acao == origin and (acac or "").lower() == "true":
            return [Finding("cors", "CORS reflects any origin with credentials", "HIGH",
                            "Any website can read authenticated responses.",
                            f"ACAO echoed a random origin and ACAC=true.",
                            "Use an explicit allow-list of origins; never reflect Origin with credentials.")]
        if acao == origin:
            return [Finding("cors", "CORS reflects arbitrary origin", "LOW",
                            "Origin is reflected without credentials.", "ACAO echoed a random origin.",
                            "Use an explicit allow-list of origins.")]
        if acao == "*":
            return [Finding("cors", "CORS wildcard", "INFO", "Access-Control-Allow-Origin is '*'.",
                            "ACAO: *", "Fine for public data only; avoid on authenticated endpoints.")]
        return []

    def check_methods(self) -> list[Finding]:
        status, hdrs, _ = self.req("/", method="OPTIONS")
        allow = {m.strip().upper() for m in (hget(hdrs, "allow") or "").split(",") if m.strip()}
        risky = sorted(allow & RISKY_METHODS)
        if risky:
            return [Finding("methods", "Risky HTTP methods advertised", "MEDIUM",
                            f"Server advertises: {', '.join(risky)}.", f"Allow: {', '.join(sorted(allow))}",
                            "Disable TRACE/PUT/DELETE unless required.")]
        return []

    def check_error_leak(self) -> list[Finding]:
        status, _, body = self.req("/vscan-" + secrets.token_hex(6), max_bytes=8192)
        if any(sig in body for sig in ERROR_SIGS):
            return [Finding("error-leak", "Verbose error page leaks internals", "MEDIUM",
                            "A 404 request returns a stack trace or framework debug page.",
                            f"HTTP {status}; debug signature matched (content not stored).",
                            "Disable debug mode and serve generic error pages.")]
        return []


def pick_scheme(host, port, timeout):
    for scheme in ("https", "http"):
        try:
            fetch(scheme, host, port, "/", timeout=timeout)
            return scheme
        except NETWORK_ERRORS:
            continue
    raise VscanError("target unreachable")


def scan(state: State, site: str, allow_local=False, delay=REQUEST_DELAY,
         max_requests=MAX_REQUESTS, timeout=6.0) -> dict:
    host, port, netloc = parse_site(site)
    if not state.is_verified(netloc):
        raise NotVerified(f"{netloc} is not verified (or verification expired): "
                          "run 'token' then 'verify' first")
    assert_public(host, allow_local)
    scheme = pick_scheme(host, port, timeout)
    sc = Scanner(scheme, host, port, delay, max_requests, timeout)
    state.log("scan_start", netloc, scheme=scheme)

    findings: list[Finding] = []
    aborted = None
    for check in (sc.check_sensitive_files, sc.check_directory_listing, sc.check_cors,
                  sc.check_methods, sc.check_error_leak):
        try:
            findings += check()
        except ScanAborted as exc:
            aborted = str(exc)
            break
    state.log("scan_end", netloc, requests=sc.requests, findings=len(findings), aborted=aborted)
    return {"target": f"{scheme}://{netloc}", "scanned_at": now().isoformat(timespec="seconds"),
            "requests_made": sc.requests, "complete": aborted is None, "aborted_reason": aborted,
            "findings": [asdict(f) for f in findings]}


def render_markdown(r: dict) -> str:
    out = [f"# Verified Scan Report: {r['target']}", "",
           f"- **Scanned at:** {r['scanned_at']}",
           f"- **Requests made:** {r['requests_made']}",
           f"- **Complete:** {'yes' if r['complete'] else 'NO: ' + str(r['aborted_reason'])}",
           f"- **Findings:** {len(r['findings'])}", ""]
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    for f in sorted(r["findings"], key=lambda x: order[x["severity"]]):
        out += [f"## [{f['severity']}] {f['title']}", "", f"- {f['detail']}",
                f"- **Evidence:** {f['evidence']}", f"- **Fix:** {f['fix']}", ""]
    if not r["findings"]:
        out.append("No issues found by the checks performed.")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("command", choices=["token", "verify", "scan"])
    p.add_argument("site", help="example.com (exact host; subdomains must be verified separately)")
    p.add_argument("--state-dir", default=str(Path.home() / ".vscan"))
    p.add_argument("--out-dir", default=None)
    p.add_argument("--delay", type=float, default=REQUEST_DELAY)
    p.add_argument("--max-requests", type=int, default=MAX_REQUESTS)
    p.add_argument("--allow-local", action="store_true", help="lab/testing only: allow private addresses")
    a = p.parse_args()

    state = State(a.state_dir)
    try:
        _, _, netloc = parse_site(a.site)
        if a.command == "token":
            token = state.issue_token(netloc)
            print(f"Token (valid 24h): {token}\n\nPublish it using ONE of:\n"
                  f"  1. File  : https://{netloc}{VERIFY_PATH}  (content = the token only)\n"
                  f'  2. Meta  : <meta name="{META_NAME}" content="{token}"> in the homepage <head>\n\n'
                  f"Then run: vscan.py verify {netloc}")
        elif a.command == "verify":
            method = verify_ownership(state, a.site, a.allow_local)
            print(f"Ownership of {netloc} verified via {method}. Valid for {VERIFY_VALIDITY.days} days.")
        else:
            report = scan(state, a.site, a.allow_local, a.delay, a.max_requests)
            print(f"{report['target']}: {len(report['findings'])} finding(s), "
                  f"{report['requests_made']} requests, complete={report['complete']}")
            for f in report["findings"]:
                print(f"  [{f['severity']:<6}] {f['title']}")
            if a.out_dir:
                d = Path(a.out_dir)
                d.mkdir(parents=True, exist_ok=True)
                (d / "report.json").write_text(json.dumps(report, indent=2))
                (d / "report.md").write_text(render_markdown(report))
                print(f"Reports written to {d}/")
    except VscanError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
