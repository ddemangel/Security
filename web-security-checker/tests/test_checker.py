import sys
import threading
import unittest
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import checker  # noqa: E402


def resp(headers, status=200):
    return checker.Response(status, list(headers.items()) if isinstance(headers, dict) else headers)


def by_id(findings):
    return {f.id: f for f in findings}


STRONG = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=()",
}


class HeaderTests(unittest.TestCase):
    def test_missing_headers_fail(self):
        f = by_id(checker.check_security_headers(resp({}), True))
        for key in ("hsts", "csp", "clickjacking", "nosniff"):
            self.assertEqual(f[key].status, "FAIL", key)

    def test_strong_headers_pass(self):
        f = checker.check_security_headers(resp(STRONG), True)
        self.assertTrue(all(x.status == "PASS" for x in f), [x for x in f if x.status != "PASS"])

    def test_weak_hsts_and_unsafe_inline_warn(self):
        h = dict(STRONG, **{"Strict-Transport-Security": "max-age=60",
                            "Content-Security-Policy": "script-src 'unsafe-inline'; frame-ancestors 'none'"})
        f = by_id(checker.check_security_headers(resp(h), True))
        self.assertEqual(f["hsts"].status, "WARN")
        self.assertEqual(f["csp"].status, "WARN")


class CookieTests(unittest.TestCase):
    def test_insecure_cookie(self):
        r = resp([("Set-Cookie", "sid=abc; Path=/")])
        f = checker.check_cookies(r, True)[0]
        self.assertEqual(f.status, "FAIL")
        self.assertIn("missing Secure", f.detail)

    def test_secure_cookie_passes(self):
        r = resp([("Set-Cookie", "sid=abc; Secure; HttpOnly; SameSite=Lax")])
        self.assertEqual(checker.check_cookies(r, True)[0].status, "PASS")


class MiscTests(unittest.TestCase):
    def test_server_banner_disclosure(self):
        f = checker.check_disclosure(resp({"Server": "Apache/2.4.41", "X-Powered-By": "PHP/7.4"}))
        self.assertEqual({x.id for x in f}, {"server-banner", "x-powered-by"})

    def test_https_redirect(self):
        ok = checker.check_https_redirect(resp({"Location": "https://x.test/"}, 301))
        bad = checker.check_https_redirect(resp({}, 200))
        self.assertEqual((ok.status, bad.status), ("PASS", "FAIL"))

    def test_certificate_expiry(self):
        now = datetime(2026, 12, 21, tzinfo=timezone.utc)
        expired = {"notAfter": "Jan  1 00:00:00 2026 GMT"}
        soon = {"notAfter": "Dec 25 00:00:00 2026 GMT"}
        fine = {"notAfter": "Dec 25 00:00:00 2027 GMT"}
        self.assertEqual(checker.check_certificate(expired, "TLSv1.3", None, now)[0].status, "FAIL")
        self.assertEqual(checker.check_certificate(soon, "TLSv1.3", None, now)[0].status, "WARN")
        self.assertEqual(checker.check_certificate(fine, "TLSv1.3", None, now)[0].status, "PASS")
        self.assertEqual(checker.check_certificate(None, None, "boom", now)[0].severity, "HIGH")

    def test_score_and_grade(self):
        good = [checker.Finding("a", "a", "PASS", "HIGH", "")]
        bad = [checker.Finding("b", "b", "FAIL", "HIGH", "")] * 4
        self.assertEqual(checker.score(good), (100, "A"))
        self.assertEqual(checker.score(bad), (40, "F"))

    def test_normalize(self):
        self.assertEqual(checker.normalize("example.com")[:3], ("https", "example.com", 443))
        with self.assertRaises(ValueError):
            checker.normalize("ftp://example.com")


def serve(headers):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class IntegrationTests(unittest.TestCase):
    def test_weak_vs_strong_local_server(self):
        weak = serve([("Server", "nginx/1.18.0"), ("Set-Cookie", "sid=1")])
        strong = serve(list(STRONG.items()))
        try:
            rw = checker.scan(f"http://127.0.0.1:{weak.server_port}")
            rs = checker.scan(f"http://127.0.0.1:{strong.server_port}")
        finally:
            for s in (weak, strong):
                s.shutdown()
                s.server_close()
        self.assertLess(rw["score"], rs["score"])
        ids = {f["id"] for f in rw["findings"] if f["status"] in ("FAIL", "WARN")}
        self.assertTrue({"csp", "server-banner", "https"} <= ids)
        self.assertIn("# Web Security Report", checker.render_markdown(rw))


if __name__ == "__main__":
    unittest.main()
