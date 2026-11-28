#!/usr/bin/env python3
"""Tests for BrowserSeeker. All offline; HTTP is mocked or served locally."""

import io
import json
import os
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import browserseeker as bs

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def read_fixture(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return fh.read()


GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; object-src 'none'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "server": "nginx",
    "content-type": "text/html; charset=utf-8",
}


def rule_ids(findings):
    return {f.rule_id for f in findings}


# ---------------------------------------------------------------------------
# Headers
# ---------------------------------------------------------------------------

class TestHeaders(unittest.TestCase):
    def test_all_good_headers_no_findings(self):
        self.assertEqual(bs.analyze_headers(GOOD_HEADERS, "https://example.com"), [])

    def test_http_scheme_is_critical(self):
        f = bs.analyze_headers({}, "http://example.com")
        self.assertIn("BS-001", rule_ids(f))
        self.assertEqual([x for x in f if x.rule_id == "BS-001"][0].severity, "critical")

    def test_missing_hsts(self):
        h = dict(GOOD_HEADERS)
        del h["strict-transport-security"]
        self.assertIn("BS-002", rule_ids(bs.analyze_headers(h, "https://example.com")))

    def test_missing_csp(self):
        h = dict(GOOD_HEADERS)
        del h["content-security-policy"]
        f = bs.analyze_headers(h, "https://example.com")
        self.assertIn("BS-003", rule_ids(f))
        self.assertEqual([x for x in f if x.rule_id == "BS-003"][0].severity, "high")

    def test_weak_csp_unsafe_inline(self):
        h = dict(GOOD_HEADERS)
        h["content-security-policy"] = "script-src 'self' 'unsafe-inline' 'unsafe-eval'"
        self.assertIn("BS-004", rule_ids(bs.analyze_headers(h, "https://example.com")))

    def test_weak_csp_wildcard(self):
        h = dict(GOOD_HEADERS)
        h["content-security-policy"] = "default-src *"
        self.assertIn("BS-004", rule_ids(bs.analyze_headers(h, "https://example.com")))

    def test_missing_frame_options(self):
        h = dict(GOOD_HEADERS)
        del h["x-frame-options"]
        self.assertIn("BS-005", rule_ids(bs.analyze_headers(h, "https://example.com")))

    def test_csp_frame_ancestors_satisfies_bs005(self):
        h = dict(GOOD_HEADERS)
        del h["x-frame-options"]
        h["content-security-policy"] = "default-src 'self'; frame-ancestors 'none'"
        self.assertNotIn("BS-005", rule_ids(bs.analyze_headers(h, "https://example.com")))

    def test_missing_nosniff(self):
        h = dict(GOOD_HEADERS)
        del h["x-content-type-options"]
        self.assertIn("BS-006", rule_ids(bs.analyze_headers(h, "https://example.com")))

    def test_missing_referrer_policy(self):
        h = dict(GOOD_HEADERS)
        del h["referrer-policy"]
        self.assertIn("BS-007", rule_ids(bs.analyze_headers(h, "https://example.com")))

    def test_missing_permissions_policy(self):
        h = dict(GOOD_HEADERS)
        del h["permissions-policy"]
        self.assertIn("BS-008", rule_ids(bs.analyze_headers(h, "https://example.com")))

    def test_server_version_leak(self):
        h = dict(GOOD_HEADERS)
        h["server"] = "Apache/2.4.52 (Ubuntu)"
        self.assertIn("BS-009", rule_ids(bs.analyze_headers(h, "https://example.com")))

    def test_server_without_version_ok(self):
        self.assertNotIn("BS-009", rule_ids(bs.analyze_headers(GOOD_HEADERS, "https://example.com")))

    def test_x_powered_by_leak(self):
        h = dict(GOOD_HEADERS)
        h["x-powered-by"] = "PHP/8.1.2"
        self.assertIn("BS-010", rule_ids(bs.analyze_headers(h, "https://example.com")))

    def test_hsts_short_max_age(self):
        h = dict(GOOD_HEADERS)
        h["strict-transport-security"] = "max-age=86400"
        self.assertIn("BS-012", rule_ids(bs.analyze_headers(h, "https://example.com")))

    def test_hsts_no_subdomains(self):
        h = dict(GOOD_HEADERS)
        h["strict-transport-security"] = "max-age=31536000"
        self.assertIn("BS-012", rule_ids(bs.analyze_headers(h, "https://example.com")))

    def test_empty_headers_all_missing(self):
        ids = rule_ids(bs.analyze_headers({}, "https://example.com"))
        for expected in ("BS-002", "BS-003", "BS-005", "BS-006", "BS-007", "BS-008"):
            self.assertIn(expected, ids)

    def test_header_names_case_insensitive(self):
        h = {"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
             "Content-Security-Policy": "default-src 'self'",
             "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
             "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()"}
        self.assertEqual(bs.analyze_headers(h, "https://example.com"), [])


# ---------------------------------------------------------------------------
# Cookies
# ---------------------------------------------------------------------------

class TestCookies(unittest.TestCase):
    def test_good_cookie_no_findings(self):
        f, s = bs.analyze_cookies(
            ["prefs=dark; Path=/; Secure; HttpOnly; SameSite=Lax"], True)
        self.assertEqual(f, [])
        self.assertEqual(s[0]["name"], "prefs")
        self.assertTrue(s[0]["secure"])

    def test_cookie_missing_secure(self):
        f, _ = bs.analyze_cookies(["id=1; Path=/; HttpOnly"], True)
        self.assertIn("BS-013", rule_ids(f))

    def test_cookie_missing_secure_ok_on_http(self):
        # On plain HTTP there is no Secure expectation; BS-001 covers that.
        f, _ = bs.analyze_cookies(["id=1; Path=/; HttpOnly; SameSite=Lax"], False)
        self.assertNotIn("BS-013", rule_ids(f))

    def test_cookie_missing_httponly(self):
        f, _ = bs.analyze_cookies(["id=1; Path=/; Secure; SameSite=Lax"], True)
        self.assertIn("BS-014", rule_ids(f))

    def test_cookie_missing_samesite(self):
        f, _ = bs.analyze_cookies(["id=1; Path=/; Secure; HttpOnly"], True)
        self.assertIn("BS-015", rule_ids(f))

    def test_cookie_samesite_none_without_secure(self):
        f, _ = bs.analyze_cookies(["id=1; Path=/; SameSite=None"], True)
        self.assertIn("BS-015", rule_ids(f))
        self.assertEqual([x for x in f if x.rule_id == "BS-015"][0].severity, "high")

    def test_session_cookie_prefix_hint(self):
        f, _ = bs.analyze_cookies(
            ["sessionid=x; Path=/; Secure; HttpOnly; SameSite=Lax"], True)
        self.assertIn("BS-016", rule_ids(f))

    def test_no_cookies_no_findings(self):
        f, s = bs.analyze_cookies([], True)
        self.assertEqual(f, [])
        self.assertEqual(s, [])


# ---------------------------------------------------------------------------
# HTML parsing + analysis
# ---------------------------------------------------------------------------

class TestHtml(unittest.TestCase):
    def test_good_page_clean(self):
        result = bs.audit_html(read_fixture("good.html"), "https://example.com")
        self.assertEqual(result.findings, [])
        self.assertEqual(result.score, 100)
        self.assertEqual(result.grade, "A")

    def test_bad_page_many_findings(self):
        result = bs.audit_html(read_fixture("bad.html"), "https://example.com")
        ids = rule_ids(result.findings)
        for expected in ("BS-017", "BS-018", "BS-019", "BS-020", "BS-021",
                         "BS-022", "BS-023", "BS-024", "BS-025", "BS-026",
                         "BS-028", "BS-029", "BS-033", "BS-034"):
            self.assertIn(expected, ids, f"missing {expected}")
        self.assertLess(result.score, 60)

    def test_password_get_form_is_high(self):
        info = bs.parse_html(read_fixture("bad.html"), "https://example.com")
        f = bs.analyze_html(info, "https://example.com", 100)
        hit = [x for x in f if x.rule_id == "BS-021"]
        self.assertEqual(hit[0].severity, "high")

    def test_mixed_content_only_on_https(self):
        info = bs.parse_html(read_fixture("bad.html"), "http://example.com")
        f = bs.analyze_html(info, "http://example.com", 100)
        self.assertNotIn("BS-026", rule_ids(f))

    def test_external_script_with_sri_ok(self):
        html = ('<html lang="en"><head><meta charset="utf-8"><title>t</title>'
                '<meta name="description" content="d">'
                '<meta name="viewport" content="width=device-width">'
                '<script src="https://cdn.example.com/a.js" '
                'integrity="sha384-abc" crossorigin="anonymous"></script>'
                '</head><body></body></html>')
        info = bs.parse_html(html, "https://example.com")
        self.assertNotIn("BS-025", rule_ids(bs.analyze_html(info, "https://example.com", 100)))

    def test_many_third_party_origins_is_info(self):
        origins = "".join(
            f'<script src="https://cdn{i}.example.com/a.js"></script>'
            for i in range(6))
        html = (f'<html lang="en"><head><meta charset="utf-8"><title>t</title>'
                f'<meta name="description" content="d">'
                f'<meta name="viewport" content="width=device-width">{origins}'
                f'</head><body></body></html>')
        info = bs.parse_html(html, "https://example.com")
        f = bs.analyze_html(info, "https://example.com", 100)
        hit = [x for x in f if x.rule_id == "BS-027"]
        self.assertEqual(len(hit), 1)
        self.assertEqual(hit[0].severity, "info")

    def test_large_page_flagged(self):
        info = bs.parse_html("<html></html>", "https://example.com")
        f = bs.analyze_html(info, "https://example.com", 2 * 1024 * 1024)
        self.assertIn("BS-030", rule_ids(f))

    def test_many_resources_flagged(self):
        imgs = "".join(f'<img src="/i{i}.png" alt="x">' for i in range(60))
        html = f"<html><body>{imgs}</body></html>"
        info = bs.parse_html(html, "https://example.com")
        self.assertIn("BS-031", rule_ids(bs.analyze_html(info, "https://example.com", 100)))

    def test_render_blocking_flagged(self):
        head = "".join(f'<link rel="stylesheet" href="/s{i}.css">' for i in range(5))
        html = f"<html><head>{head}</head><body></body></html>"
        info = bs.parse_html(html, "https://example.com")
        self.assertIn("BS-032", rule_ids(bs.analyze_html(info, "https://example.com", 100)))

    def test_parse_empty_html(self):
        info = bs.parse_html("", "https://example.com")
        self.assertEqual(info.title, "")
        self.assertEqual(info.scripts, [])

    def test_title_and_lang_parsed(self):
        info = bs.parse_html(read_fixture("good.html"), "https://example.com")
        self.assertEqual(info.title, "Good Example Page")
        self.assertEqual(info.lang, "en")
        self.assertEqual(info.charset, "utf-8")
        self.assertTrue(info.has_viewport)
        self.assertTrue(info.has_description)
        self.assertEqual(len(info.forms), 1)
        self.assertEqual(info.forms[0]["method"], "post")


# ---------------------------------------------------------------------------
# Scoring / report
# ---------------------------------------------------------------------------

class TestScoring(unittest.TestCase):
    def test_score_weights(self):
        r = bs.AuditResult(target="t", source="html")
        r.findings = [bs.Finding("BS-001", "critical", "headers", "t", "d", "f"),
                      bs.Finding("BS-003", "high", "headers", "t", "d", "f"),
                      bs.Finding("BS-007", "low", "headers", "t", "d", "f")]
        self.assertEqual(r.score, 100 - 12 - 8 - 2)

    def test_score_floor_zero(self):
        r = bs.AuditResult(target="t", source="html")
        r.findings = [bs.Finding(f"BS-{i:03d}", "critical", "headers", "t", "d", "f")
                      for i in range(20)]
        self.assertEqual(r.score, 0)
        self.assertEqual(r.grade, "F")

    def test_grades(self):
        for score, grade in ((95, "A"), (80, "B"), (65, "C"), (45, "D"), (10, "F")):
            r = bs.AuditResult(target="t", source="html")
            r.findings = [bs.Finding("BS-007", "low", "headers", "t", "d", "f")
                          for _ in range((100 - score) // 2)]
            self.assertEqual(r.grade, grade, f"score {r.score} != {score}")

    def test_to_dict_serializable(self):
        result = bs.audit_html(read_fixture("bad.html"), "https://example.com")
        d = result.to_dict()
        json.dumps(d)  # must not raise
        self.assertEqual(d["tool"], "BrowserSeeker")
        self.assertIn("findings", d)
        self.assertIn("score", d)

    def test_render_text_contains_score_and_rules(self):
        result = bs.audit_html(read_fixture("bad.html"), "https://example.com")
        text = bs.render_text(result)
        self.assertIn("BrowserSeeker", text)
        self.assertIn("Score", text)
        self.assertIn("BS-021", text)
        self.assertIn("Authorized use only", text)

    def test_render_text_clean_page(self):
        result = bs.audit_html(read_fixture("good.html"), "https://example.com")
        self.assertIn("No findings", bs.render_text(result))


# ---------------------------------------------------------------------------
# HAR
# ---------------------------------------------------------------------------

class TestHar(unittest.TestCase):
    def test_sample_har(self):
        with open(os.path.join(FIX, "sample.har"), encoding="utf-8") as fh:
            har = json.load(fh)
        result = bs.audit_har_file(har, target="sample.har")
        self.assertEqual(len(result.requests), 3)
        ids = rule_ids(result.findings)
        self.assertIn("BS-035", ids)
        # first entry's HTML sub-audit is clean, so no BS-017 etc.
        self.assertNotIn("BS-017", ids)
        self.assertEqual(result.source, "har")

    def test_har_empty(self):
        requests, findings = bs.analyze_har({"log": {"entries": []}})
        self.assertEqual(requests, [])
        self.assertEqual(findings, [])

    def test_har_no_log(self):
        requests, findings = bs.analyze_har({})
        self.assertEqual(requests, [])

    def test_har_failed_and_slow(self):
        har = {"log": {"entries": [
            {"request": {"method": "GET", "url": "https://a.example.com/x"},
             "response": {"status": 500, "content": {"mimeType": "text/html", "size": 10}},
             "time": 3000}]}}
        _, findings = bs.analyze_har(har)
        self.assertEqual(len([f for f in findings if f.rule_id == "BS-035"]), 2)


# ---------------------------------------------------------------------------
# URL fetching (mocked + one real local server)
# ---------------------------------------------------------------------------

class TestFetch(unittest.TestCase):
    def test_audit_url_mocked(self):
        html = read_fixture("good.html")
        with mock.patch.object(
                bs, "fetch_url",
                return_value=(200, "https://example.com/", GOOD_HEADERS,
                              ["s=1; Path=/; Secure; HttpOnly; SameSite=Lax"],
                              html.encode(), 0.12)):
            result = bs.audit_url("https://example.com")
        self.assertEqual(result.status_code, 200)
        self.assertEqual(result.final_url, "https://example.com/")
        self.assertEqual(result.score, 100)
        self.assertEqual(result.source, "url")

    def test_audit_url_https_downgrade_flagged(self):
        html = read_fixture("good.html")
        with mock.patch.object(
                bs, "fetch_url",
                return_value=(200, "http://example.com/", GOOD_HEADERS, [],
                              html.encode(), 0.1)):
            result = bs.audit_url("https://example.com")
        self.assertIn("BS-011", rule_ids(result.findings))

    def test_fetch_url_real_local_server(self):
        html = read_fixture("good.html").encode()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("Set-Cookie", "s=1; Path=/; Secure; HttpOnly; SameSite=Lax")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)

            def log_message(self, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            result = bs.audit_url(f"http://127.0.0.1:{port}/")
            self.assertEqual(result.status_code, 200)
            # plain HTTP => BS-001; missing HSTS/CSP-partials => some findings
            self.assertIn("BS-001", rule_ids(result.findings))
            self.assertNotIn("BS-013", rule_ids(result.findings))
        finally:
            server.shutdown()
            server.server_close()


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

class TestCli(unittest.TestCase):
    def _run_cli(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = bs.run(argv)
        return code, buf.getvalue()

    def test_cli_good_file_passes(self):
        code, out = self._run_cli(["--file", os.path.join(FIX, "good.html")])
        self.assertEqual(code, 0)
        self.assertIn("100/100", out)

    def test_cli_bad_file_fails(self):
        code, out = self._run_cli(["--file", os.path.join(FIX, "bad.html")])
        self.assertEqual(code, 1)
        self.assertIn("BS-021", out)

    def test_cli_json_output(self):
        code, out = self._run_cli(["--file", os.path.join(FIX, "good.html"), "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["score"], 100)
        self.assertEqual(data["tool"], "BrowserSeeker")

    def test_cli_har(self):
        code, out = self._run_cli(["--har", os.path.join(FIX, "sample.har")])
        self.assertEqual(code, 0)
        self.assertIn("HAR requests: 3", out)

    def test_cli_missing_file(self):
        code, _ = self._run_cli(["--file", "/nonexistent/page.html"])
        self.assertEqual(code, 2)

    def test_cli_no_args(self):
        code, _ = self._run_cli([])
        self.assertEqual(code, 2)

    def test_cli_output_file(self):
        with tempfile.TemporaryDirectory() as td:
            out_path = os.path.join(td, "report.txt")
            code, _ = self._run_cli(["--file", os.path.join(FIX, "good.html"),
                                     "--output", out_path])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(out_path))
            with open(out_path, encoding="utf-8") as fh:
                self.assertIn("BrowserSeeker", fh.read())

    def test_cli_positional_html_file(self):
        code, out = self._run_cli([os.path.join(FIX, "good.html")])
        self.assertEqual(code, 0)
        self.assertIn("100/100", out)


if __name__ == "__main__":
    unittest.main()
