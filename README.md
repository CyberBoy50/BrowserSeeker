# BrowserSeeker

A browser / web-page inspection + audit CLI — **without needing a live Chrome**.

BrowserSeeker fetches a URL (Python stdlib only, no API keys), inspects the
response headers, cookies, HTML structure, forms, scripts, external
resources and performance basics, and reports numbered findings
(**BS-001 – BS-035**) with severity, explanation and fix guidance, plus a
**0–100 score** (grade A–F). It also works fully offline on a saved HTML file
or a saved HAR file.

## What it checks

| Area | Examples |
|---|---|
| Transport & headers | Plain HTTP (BS-001), HSTS (BS-002/BS-012), CSP (BS-003/BS-004), X-Frame-Options (BS-005), nosniff (BS-006), Referrer/Permissions-Policy (BS-007/BS-008), version leaks (BS-009/BS-010), HTTPS→HTTP downgrade (BS-011) |
| Cookies | Missing Secure (BS-013), HttpOnly (BS-014), SameSite (BS-015), session-cookie prefixes (BS-016) |
| HTML | Missing title / description / lang / viewport / charset (BS-017–BS-020, BS-033), deprecated tags (BS-034) |
| Forms | Password over GET (BS-021), password autocomplete (BS-022) |
| Scripts & resources | Inline handlers (BS-023), inline scripts (BS-024), external scripts without SRI (BS-025), mixed content (BS-026), third-party origins (BS-027), `target="_blank"` without `rel="noopener"` (BS-028), images without alt text (BS-029) |
| Performance | Page size (BS-030), resource count (BS-031), render-blocking resources (BS-032) |
| Network (HAR) | Plain-HTTP / failed / slow requests (BS-035) |

Severity weights: critical −12, high −8, medium −5, low −2, info −0.
Exit code is `0` when the score is ≥ 60, `1` when it is below.

## Install

Requires Python 3.9+. No dependencies — standard library only.

```bash
git clone https://github.com/CyberBoy50/BrowserSeeker.git
cd BrowserSeeker
python3 browserseeker.py --help
```

## Usage

```bash
# Audit a live URL (only sites you own or have permission to test)
python3 browserseeker.py https://example.com

# Audit a saved HTML file (fully offline)
python3 browserseeker.py --file page.html

# Audit a saved HAR file (offline network inventory)
python3 browserseeker.py --har capture.har

# JSON output, and write the report to a file
python3 browserseeker.py https://example.com --json --output report.json
```

Example output (bad page):

```
Score       : 59/100  (grade D)
Findings    : 1 high, 3 medium, 9 low

--- HIGH ---
[BS-021] Password submitted with GET
    A form containing a password field uses method="get", so the
    password ends up in the URL, logs and browser history.
    Fix: Use method="post" (over HTTPS) for any form with a password field.
```

## What BrowserSeeker is NOT

Be honest about the limits: this is a **static HTTP/HTML audit, NOT a live-browser
DevTools replacement**. It does **not** execute JavaScript, drive a browser,
record performance traces, read the console, or take screenshots. For live
browser control, use the project that inspired this one (below). BrowserSeeker
is useful exactly where a live browser is unavailable, too heavy, or
unnecessary: CI checks, quick header audits, and offline analysis of saved
pages and HAR captures.

## Original project credited

Inspired by the concept of **[chrome-devtools-mcp](https://github.com/ChromeDevTools/chrome-devtools-mcp)**
by the **Chrome DevTools team** (Google) — *"Chrome DevTools for agents"*:
an MCP server + CLI that lets a coding agent control and inspect a **live**
Chrome browser (performance traces, network requests, console, screenshots).
Licensed **Apache-2.0**. As read live on 2026-11-28 it had 59,671 stars.

BrowserSeeker is 100% original code written from that concept — no code was
copied from the original project. It deliberately takes the opposite trade-off:
no live browser at all, in exchange for zero setup, zero dependencies, and
fully offline operation.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

58 tests, all offline (fixtures in `tests/fixtures/`, HTTP mocked or served
from a local test server). All passing.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

## Authorized use only

Audit only sites you own or have permission to test. Do not use this tool to
probe other people's websites without authorization.
