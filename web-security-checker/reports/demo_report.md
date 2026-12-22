# Web Security Report: http://127.0.0.1:40983

- **Grade:** D (54/100)
- **Scanned at:** 2026-12-21T17:15:53+00:00
- **HTTP status:** 200

| Status | Check | Severity | Detail |
|--------|-------|----------|--------|
| FAIL | HTTPS | HIGH | Target is served over plain HTTP. |
| FAIL | Content-Security-Policy | MEDIUM | No CSP header: weaker protection against XSS and data injection. |
| FAIL | Clickjacking protection | MEDIUM | Page can be embedded in a third-party frame. |
| FAIL | X-Content-Type-Options | LOW | MIME sniffing is not disabled. |
| WARN | Referrer-Policy | LOW | Header is missing. |
| WARN | Permissions-Policy | LOW | Header is missing. |
| FAIL | Cookie 'PHPSESSID' | MEDIUM | missing HttpOnly, missing SameSite. |
| WARN | Server version disclosure | LOW | Server header reveals version: 'BaseHTTP/0.6 Python/3.12.3, Apache/2.4.41'. |
| WARN | X-Powered-By disclosure | LOW | Technology disclosed: 'PHP/7.4.3'. |
| PASS | security.txt | LOW | Vulnerability disclosure contact published. |

## Recommended fixes

- **HTTPS**: Serve the site over HTTPS.
- **Content-Security-Policy**: Define a CSP, starting with: default-src 'self'
- **Clickjacking protection**: Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.
- **X-Content-Type-Options**: Add: X-Content-Type-Options: nosniff
- **Referrer-Policy**: Add: Referrer-Policy: strict-origin-when-cross-origin
- **Permissions-Policy**: Add a Permissions-Policy restricting camera, mic, geolocation.
- **Cookie 'PHPSESSID'**: Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies.
- **Server version disclosure**: Hide the version (e.g. server_tokens off / ServerTokens Prod).
- **X-Powered-By disclosure**: Remove the X-Powered-By header.
