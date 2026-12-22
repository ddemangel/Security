import json
import sys
import tempfile
import threading
import unittest
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import vscan  # noqa: E402


def make_server(routes, cors=False, error_body=b"Not Found", allow="GET, HEAD, OPTIONS"):
    """routes: path -> bytes | (status, headers_list, bytes)"""
    class H(BaseHTTPRequestHandler):
        def _send(self, status, body, headers=()):
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            hdrs = []
            origin = self.headers.get("Origin")
            if cors and origin:
                hdrs += [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
            route = routes.get(self.path.split("?")[0])
            if route is None:
                return self._send(404, error_body, hdrs)
            if isinstance(route, tuple):
                return self._send(route[0], route[2], hdrs + route[1])
            self._send(200, route, hdrs)

        def do_OPTIONS(self):
            self._send(200, b"", [("Allow", allow)])

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state = vscan.State(self.tmp.name)
        self.servers = []

    def tearDown(self):
        for s in self.servers:
            s.shutdown()
            s.server_close()
        self.tmp.cleanup()

    def server(self, *a, **kw):
        s = make_server(*a, **kw)
        self.servers.append(s)
        return s, f"127.0.0.1:{s.server_port}"

    def verified_site(self, routes, **kw):
        srv, site = self.server(routes, **kw)
        token = self.state.issue_token(site)
        routes[vscan.VERIFY_PATH] = token.encode()
        vscan.verify_ownership(self.state, site, allow_local=True)
        return site


class OwnershipTests(Base):
    def test_file_verification(self):
        site = self.verified_site({})
        self.assertTrue(self.state.is_verified(site))
        self.assertEqual(json.loads(self.state.file.read_text())[site]["method"], "file")

    def test_other_site_stays_unverified(self):
        site = self.verified_site({})
        _, other = self.server({})
        self.state.issue_token(other)
        self.assertTrue(self.state.is_verified(site))
        self.assertFalse(self.state.is_verified(other))

    def test_meta_verification(self):
        routes = {}
        srv, site = self.server(routes)
        token = self.state.issue_token(site)
        routes["/"] = f'<html><head><meta name="vscan-verification" content="{token}"></head></html>'.encode()
        self.assertEqual(vscan.verify_ownership(self.state, site, allow_local=True), "meta")

    def test_wrong_token_fails(self):
        srv, site = self.server({vscan.VERIFY_PATH: b"vscan-not-the-token"})
        self.state.issue_token(site)
        with self.assertRaises(vscan.VerificationError):
            vscan.verify_ownership(self.state, site, allow_local=True)
        self.assertFalse(self.state.is_verified(site))

    def test_redirect_is_not_followed(self):
        routes = {}
        srv, site = self.server(routes)
        token = self.state.issue_token(site)
        routes[vscan.VERIFY_PATH] = (302, [("Location", "http://elsewhere.invalid/x")], token.encode())
        with self.assertRaises(vscan.VerificationError):
            vscan.verify_ownership(self.state, site, allow_local=True)

    def test_expired_token_rejected(self):
        srv, site = self.server({})
        self.state.issue_token(site)
        data = json.loads(self.state.file.read_text())
        data[site]["issued"] = (vscan.now() - timedelta(hours=25)).isoformat()
        self.state.file.write_text(json.dumps(data))
        with self.assertRaises(vscan.VerificationError):
            vscan.verify_ownership(self.state, site, allow_local=True)

    def test_verification_expires(self):
        site = self.verified_site({})
        data = json.loads(self.state.file.read_text())
        data[site]["verified_at"] = (vscan.now() - timedelta(days=8)).isoformat()
        self.state.file.write_text(json.dumps(data))
        self.assertFalse(self.state.is_verified(site))


class GuardTests(Base):
    def test_loopback_blocked_by_default(self):
        with self.assertRaises(vscan.ScopeError):
            vscan.assert_public("127.0.0.1")
        vscan.assert_public("127.0.0.1", allow_local=True)

    def test_scan_refused_when_unverified(self):
        srv, site = self.server({})
        with self.assertRaises(vscan.NotVerified):
            vscan.scan(self.state, site, allow_local=True, delay=0)

    def test_invalid_host_rejected(self):
        with self.assertRaises(vscan.ScopeError):
            vscan.parse_site("exa mple.com/;rm -rf")


class ScanTests(Base):
    def test_vulnerable_site_findings(self):
        routes = {
            "/.git/HEAD": b"ref: refs/heads/main\n",
            "/.env": b"DB_PASSWORD=hunter2\nSECRET_KEY=abc123\n",
            "/": b"<title>Index of /</title>",
        }
        site = self.verified_site(routes, cors=True, allow="GET, TRACE, PUT",
                                  error_body=b"Traceback (most recent call last):\n  File app.py")
        report = vscan.scan(self.state, site, allow_local=True, delay=0)
        ids = {f["id"] for f in report["findings"]}
        self.assertTrue({"exposed:/.git/HEAD", "exposed:/.env", "listing:/", "cors",
                         "methods", "error-leak"} <= ids, ids)
        self.assertTrue(report["complete"])
        blob = json.dumps(report) + vscan.render_markdown(report)
        self.assertNotIn("hunter2", blob)   # secrets are never stored
        self.assertNotIn("abc123", blob)

    def test_hardened_site_is_clean(self):
        site = self.verified_site({"/": b"hello"})
        report = vscan.scan(self.state, site, allow_local=True, delay=0)
        self.assertEqual(report["findings"], [])

    def test_request_budget_aborts_cleanly(self):
        site = self.verified_site({"/": b"hello"})
        report = vscan.scan(self.state, site, allow_local=True, delay=0, max_requests=3)
        self.assertFalse(report["complete"])
        self.assertLessEqual(report["requests_made"], 3)

    def test_circuit_breaker_on_server_errors(self):
        routes = {}
        site = self.verified_site(routes, error_body=b"boom")
        # make every non-verification path answer 503
        for p in [x[0] for x in vscan.SENSITIVE_FILES]:
            routes[p] = (503, [], b"down")
        report = vscan.scan(self.state, site, allow_local=True, delay=0)
        self.assertFalse(report["complete"])
        self.assertIn("unstable", report["aborted_reason"])

    def test_audit_log_written(self):
        site = self.verified_site({"/": b"hello"})
        vscan.scan(self.state, site, allow_local=True, delay=0)
        events = [json.loads(l)["event"] for l in self.state.audit.read_text().splitlines()]
        self.assertEqual(events, ["token_issued", "verified", "scan_start", "scan_end"])


if __name__ == "__main__":
    unittest.main()
