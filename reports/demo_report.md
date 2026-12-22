# Verified Scan Report: http://lab-server.local (serveur de test local, volontairement vulnérable)

- **Scanned at:** 2026-12-22T16:08:28+00:00
- **Requests made:** 14
- **Complete:** yes
- **Findings:** 6

## [HIGH] Exposed Git repository

- /.git/HEAD is publicly readable.
- **Evidence:** HTTP 200 and content matches the expected file signature (content not stored).
- **Fix:** Block access to /.git and remove it from the web root.

## [HIGH] Exposed .env file

- /.env is publicly readable.
- **Evidence:** HTTP 200 and content matches the expected file signature (content not stored).
- **Fix:** Move secrets out of the web root and rotate every exposed credential.

## [HIGH] CORS reflects any origin with credentials

- Any website can read authenticated responses.
- **Evidence:** ACAO echoed a random origin and ACAC=true.
- **Fix:** Use an explicit allow-list of origins; never reflect Origin with credentials.

## [MEDIUM] Directory listing enabled

- / lists its files.
- **Evidence:** Auto-index page detected.
- **Fix:** Disable autoindex / Options -Indexes.

## [MEDIUM] Risky HTTP methods advertised

- Server advertises: PUT, TRACE.
- **Evidence:** Allow: GET, PUT, TRACE
- **Fix:** Disable TRACE/PUT/DELETE unless required.

## [MEDIUM] Verbose error page leaks internals

- A 404 request returns a stack trace or framework debug page.
- **Evidence:** HTTP 404; debug signature matched (content not stored).
- **Fix:** Disable debug mode and serve generic error pages.

