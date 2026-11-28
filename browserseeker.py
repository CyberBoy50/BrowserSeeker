#!/usr/bin/env python3
"""BrowserSeeker — browser / web-page inspection + audit CLI.

A static HTTP/HTML auditor: fetches a URL (or reads a saved HTML / HAR
file), inspects response headers, cookies, HTML structure, forms, scripts,
external resources and performance basics, and reports numbered findings
(BS-001..BS-035) with severity, fix guidance and a 0-100 score.

No live Chrome, no JavaScript execution, no API keys, Python stdlib only.

Author: Jahanzaib Yousaf (CyberBoy50)
License: Apache-2.0
Inspired by the concept of Chrome DevTools for coding agents
(https://github.com/ChromeDevTools/chrome-devtools-mcp, Apache-2.0,
by the Chrome DevTools team). This is 100% original code written from
the concept — no code was copied from that project. Unlike the original,
BrowserSeeker does NOT drive a live browser: it is a static audit only.

AUTHORIZED USE ONLY — audit only sites you own or have permission to test.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from html.parser import HTMLParser
from http.cookies import SimpleCookie

__version__ = "1.0.0"

SEVERITY_WEIGHTS = {"critical": 12, "high": 8, "medium": 5, "low": 2, "info": 0}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Finding:
    rule_id: str
    severity: str  # critical | high | medium | low | info
    category: str  # headers | cookies | html | forms | resources | performance | network
    title: str
    detail: str
    fix: str

    def to_dict(self) -> dict:
        return {
            "rule": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "detail": self.detail,
            "fix": self.fix,
        }


@dataclass
class Resource:
    url: str
    kind: str  # script | stylesheet | image | font | media | other
    external: bool
    integrity: bool = False
    render_blocking: bool = False


@dataclass
class PageInfo:
    title: str = ""
    lang: str = ""
    charset: str = ""
    has_viewport: bool = False
    has_description: bool = False
    scripts: list = field(default_factory=list)       # Resource
    stylesheets: list = field(default_factory=list)   # Resource
    images: list = field(default_factory=list)        # dicts {src, alt, external}
    forms: list = field(default_factory=list)         # dicts
    inputs: list = field(default_factory=list)        # dicts
    anchors: list = field(default_factory=list)       # dicts {href, target, rel}
    inline_scripts: int = 0
    inline_handlers: int = 0
    inline_styles: int = 0
    deprecated_tags: list = field(default_factory=list)
    iframes: list = field(default_factory=list)


@dataclass
class AuditResult:
    target: str
    source: str  # url | html | har
    status_code: int | None = None
    final_url: str | None = None
    fetch_seconds: float | None = None
    page_bytes: int = 0
    findings: list = field(default_factory=list)
    resources: list = field(default_factory=list)
    requests: list = field(default_factory=list)  # HAR / network inventory
    headers: dict = field(default_factory=dict)
    cookies: list = field(default_factory=list)

    @property
    def score(self) -> int:
        deduction = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
        return max(0, 100 - deduction)

    @property
    def grade(self) -> str:
        s = self.score
        if s >= 90:
            return "A"
        if s >= 75:
            return "B"
        if s >= 60:
            return "C"
        if s >= 40:
            return "D"
        return "F"

    def counts_by_severity(self) -> dict:
        counts = {sev: 0 for sev in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "tool": "BrowserSeeker",
            "version": __version__,
            "target": self.target,
            "source": self.source,
            "status_code": self.status_code,
            "final_url": self.final_url,
            "fetch_seconds": self.fetch_seconds,
            "page_bytes": self.page_bytes,
            "score": self.score,
            "grade": self.grade,
            "counts_by_severity": self.counts_by_severity(),
            "headers": self.headers,
            "cookies": self.cookies,
            "resources": [
                {"url": r.url, "kind": r.kind, "external": r.external,
                 "integrity": r.integrity, "render_blocking": r.render_blocking}
                for r in self.resources
            ],
            "requests": self.requests,
            "findings": [f.to_dict() for f in self.findings],
        }


def _finding(rule, severity, category, title, detail, fix) -> Finding:
    return Finding(rule, severity, category, title, detail, fix)


# ---------------------------------------------------------------------------
# Header + cookie analysis  (BS-001 .. BS-016)
# ---------------------------------------------------------------------------

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}


def _norm_headers(headers) -> dict:
    """Normalise any header mapping / list of pairs to {lower-name: value}."""
    out = {}
    if headers is None:
        return out
    if hasattr(headers, "items"):
        items = headers.items()
    else:
        items = headers
    for k, v in items:
        key = str(k).lower()
        if key in out:
            out[key] = out[key] + ", " + str(v)
        else:
            out[key] = str(v)
    return out


def analyze_headers(headers, url: str) -> list:
    """Analyse response headers. Returns a list of Findings."""
    h = _norm_headers(headers)
    findings = []
    scheme = urllib.parse.urlparse(url).scheme.lower() if url else ""

    # BS-001 — plain HTTP
    if scheme == "http":
        findings.append(_finding(
            "BS-001", "critical", "headers",
            "Page served over plain HTTP",
            f"The URL uses http://, so traffic (including any form data and "
            f"cookies) can be read or modified in transit.",
            "Serve the site over HTTPS everywhere and redirect http:// to https://."))
    elif scheme not in ("https", ""):
        findings.append(_finding(
            "BS-001", "medium", "headers",
            "Unusual URL scheme",
            f"The URL scheme is '{scheme}', not https.",
            "Serve the site over HTTPS."))

    is_https = scheme == "https"

    # BS-002 — HSTS
    hsts = h.get("strict-transport-security", "")
    if is_https:
        if not hsts:
            findings.append(_finding(
                "BS-002", "high", "headers",
                "Missing Strict-Transport-Security (HSTS) header",
                "No HSTS header, so browsers can be tricked into a first-visit "
                "HTTP downgrade (SSL stripping).",
                "Send: Strict-Transport-Security: max-age=31536000; "
                "includeSubDomains; preload"))
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts)
            max_age = int(m.group(1)) if m else 0
            # BS-012 — HSTS max-age too short
            if max_age < 31536000:
                findings.append(_finding(
                    "BS-012", "medium", "headers",
                    "HSTS max-age is too short",
                    f"HSTS max-age is {max_age} seconds (under one year).",
                    "Use max-age=31536000 (1 year) or more, with "
                    "includeSubDomains."))
            if "includesubdomains" not in hsts.replace(" ", "").lower():
                findings.append(_finding(
                    "BS-012", "low", "headers",
                    "HSTS does not cover subdomains",
                    "HSTS is set but lacks includeSubDomains, so subdomains "
                    "stay downgradeable.",
                    "Add includeSubDomains to the HSTS header."))

    # BS-003 — CSP missing
    csp = h.get("content-security-policy", "")
    if not csp:
        findings.append(_finding(
            "BS-003", "high", "headers",
            "Missing Content-Security-Policy (CSP) header",
            "No CSP header, so the page has no defence against cross-site "
            "scripting (XSS) or injected resources.",
            "Send a CSP, e.g. default-src 'self'; script-src 'self'; "
            "object-src 'none'; base-uri 'self'."))
    else:
        # BS-004 — weak CSP
        weak = []
        if "'unsafe-inline'" in csp:
            weak.append("unsafe-inline")
        if "'unsafe-eval'" in csp:
            weak.append("unsafe-eval")
        if "*" in csp:
            weak.append("wildcard (*) source")
        if weak:
            findings.append(_finding(
                "BS-004", "medium", "headers",
                "Content-Security-Policy is weak",
                "CSP contains: " + ", ".join(weak) + ". These largely undo "
                "the protection CSP is meant to give.",
                "Remove 'unsafe-inline' / 'unsafe-eval' and wildcards; use "
                "nonces or hashes for inline scripts."))

    # BS-005 — X-Frame-Options
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        findings.append(_finding(
            "BS-005", "medium", "headers",
            "Missing X-Frame-Options / frame-ancestors",
            "The page can be embedded in an <iframe> on another site, "
            "enabling clickjacking.",
            "Send X-Frame-Options: DENY (or SAMEORIGIN) or set "
            "frame-ancestors 'none' in CSP."))
    elif "x-frame-options" in h and h.get(
            "x-frame-options", "").strip().upper() not in ("DENY", "SAMEORIGIN"):
        findings.append(_finding(
            "BS-005", "low", "headers",
            "X-Frame-Options has an unexpected value",
            f"X-Frame-Options is '{h.get('x-frame-options')}'.",
            "Use DENY, or SAMEORIGIN if the site frames itself."))

    # BS-006 — X-Content-Type-Options
    if h.get("x-content-type-options", "").strip().lower() != "nosniff":
        findings.append(_finding(
            "BS-006", "medium", "headers",
            "Missing X-Content-Type-Options: nosniff",
            "Without nosniff, browsers may MIME-sniff responses and execute "
            "them as scripts.",
            "Send: X-Content-Type-Options: nosniff"))

    # BS-007 — Referrer-Policy
    if "referrer-policy" not in h:
        findings.append(_finding(
            "BS-007", "low", "headers",
            "Missing Referrer-Policy header",
            "No Referrer-Policy, so full URLs (which may contain sensitive "
            "paths or tokens) can leak to third parties in the Referer header.",
            "Send: Referrer-Policy: strict-origin-when-cross-origin "
            "(or no-referrer)."))

    # BS-008 — Permissions-Policy
    if "permissions-policy" not in h and "feature-policy" not in h:
        findings.append(_finding(
            "BS-008", "low", "headers",
            "Missing Permissions-Policy header",
            "No Permissions-Policy, so powerful features (camera, microphone, "
            "geolocation) are available to the page and any framed content "
            "by default.",
            "Send a Permissions-Policy disabling features you do not use, "
            "e.g. camera=(), microphone=(), geolocation=()."))

    # BS-009 — Server header leaks version
    server = h.get("server", "")
    if server and re.search(r"/\d", server):
        findings.append(_finding(
            "BS-009", "low", "headers",
            "Server header discloses software version",
            f"Server header is '{server}'. Version disclosure helps "
            f"attackers pick known vulnerabilities.",
            "Strip version numbers from the Server header (or remove it)."))

    # BS-010 — X-Powered-By leaks stack
    if "x-powered-by" in h:
        findings.append(_finding(
            "BS-010", "low", "headers",
            "X-Powered-By header discloses the stack",
            f"X-Powered-By is '{h['x-powered-by']}'.",
            "Remove the X-Powered-By header."))

    return findings


def analyze_cookies(set_cookie_values, is_https: bool) -> tuple:
    """Analyse Set-Cookie values. Returns (findings, cookie_summaries)."""
    findings = []
    summaries = []
    if not set_cookie_values:
        return findings, summaries
    if isinstance(set_cookie_values, str):
        set_cookie_values = [set_cookie_values]

    for raw in set_cookie_values:
        jar = SimpleCookie()
        try:
            jar.load(raw)
        except Exception:
            continue
        for name, morsel in jar.items():
            attrs = raw.lower()
            summary = {
                "name": name,
                "secure": bool(morsel.get("secure")),
                "httponly": bool(morsel.get("httponly")),
                "samesite": morsel.get("samesite") or "",
                "path": morsel.get("path") or "",
                "domain": morsel.get("domain") or "",
            }
            summaries.append(summary)

            # BS-013 — Secure flag
            if is_https and not summary["secure"]:
                findings.append(_finding(
                    "BS-013", "high", "cookies",
                    f"Cookie '{name}' lacks the Secure flag",
                    "The cookie can be sent over plain HTTP, so it can be "
                    "stolen on an insecure network.",
                    "Set the Secure flag on every cookie served over HTTPS."))
            # BS-014 — HttpOnly flag
            if not summary["httponly"]:
                findings.append(_finding(
                    "BS-014", "medium", "cookies",
                    f"Cookie '{name}' lacks the HttpOnly flag",
                    "JavaScript can read this cookie, so an XSS flaw can "
                    "steal it.",
                    "Set the HttpOnly flag unless JavaScript genuinely needs "
                    "to read the cookie."))
            # BS-015 — SameSite
            samesite = (summary["samesite"] or "").lower()
            if not samesite:
                findings.append(_finding(
                    "BS-015", "medium", "cookies",
                    f"Cookie '{name}' has no SameSite attribute",
                    "Without SameSite, the cookie is sent on cross-site "
                    "requests, enabling CSRF.",
                    "Set SameSite=Lax (or Strict for session cookies)."))
            elif samesite == "none" and not summary["secure"]:
                findings.append(_finding(
                    "BS-015", "high", "cookies",
                    f"Cookie '{name}' uses SameSite=None without Secure",
                    "SameSite=None requires Secure; browsers will reject "
                    "this cookie.",
                    "Add the Secure flag, or use SameSite=Lax."))
            # BS-016 — sensitive cookie name without __Host-/__Secure- prefix
            if name.lower() in ("session", "sessionid", "auth", "token",
                                "sessid", "sid", "csrftoken"):
                if not (name.startswith("__Host-") or name.startswith("__Secure-")):
                    findings.append(_finding(
                        "BS-016", "low", "cookies",
                        f"Session cookie '{name}' lacks a __Host- / __Secure- prefix",
                        "Prefixed cookie names let the browser enforce that "
                        "the cookie was set securely.",
                        "Rename session cookies to __Host-<name> (Secure, "
                        "Path=/, no Domain) where possible."))
    return findings, summaries

# ---------------------------------------------------------------------------
# HTML parsing + analysis  (BS-017 .. BS-032)
# ---------------------------------------------------------------------------

DEPRECATED_TAGS = {"font", "center", "marquee", "blink", "bgsound",
                   "frame", "frameset", "applet", "basefont", "big", "tt"}

INLINE_HANDLER_ATTRS = {
    "onclick", "onload", "onerror", "onmouseover", "onsubmit", "onfocus",
    "onchange", "oninput", "onkeydown", "onkeyup", "onmouseenter",
}


class _PageParser(HTMLParser):
    """Collects the structural facts BrowserSeeker audits."""

    def __init__(self, base_url: str = ""):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.info = PageInfo()
        self._in_title = False
        self._title_parts = []
        self._in_script = False
        self._script_is_inline = False
        self._head_depth = 0
        self._in_head = False
        self._current_form = None

    def _abs(self, url: str) -> str:
        return urllib.parse.urljoin(self.base_url, url) if url else ""

    def _is_external(self, url: str) -> bool:
        if not url:
            return False
        abs_url = self._abs(url)
        base = urllib.parse.urlparse(self.base_url)
        other = urllib.parse.urlparse(abs_url)
        if other.scheme in ("http", "https"):
            return other.netloc.lower() != base.netloc.lower()
        return False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        tag = tag.lower()
        if tag == "head":
            self._in_head = True
        if tag == "title":
            self._in_title = True
        if tag in DEPRECATED_TAGS:
            self.info.deprecated_tags.append(tag)
        if tag == "html":
            self.info.lang = attrs.get("lang", "")
        if tag == "meta":
            name = attrs.get("name", "").lower()
            charset = attrs.get("charset", "")
            equiv = attrs.get("http-equiv", "").lower()
            if charset:
                self.info.charset = charset
            elif equiv == "content-type":
                m = re.search(r"charset=([\w-]+)", attrs.get("content", ""), re.I)
                if m:
                    self.info.charset = m.group(1)
            if name == "viewport":
                self.info.has_viewport = True
            if name == "description":
                self.info.has_description = True
        # inline event handlers on any tag
        if any(a.lower() in INLINE_HANDLER_ATTRS for a in attrs):
            self.info.inline_handlers += 1
        if "style" in attrs:
            self.info.inline_styles += 1

        if tag == "script":
            src = attrs.get("src", "")
            if src:
                abs_url = self._abs(src)
                self.info.scripts.append(Resource(
                    url=abs_url, kind="script",
                    external=self._is_external(src),
                    integrity=bool(attrs.get("integrity")),
                    render_blocking=self._in_head and not (
                        "async" in attrs or "defer" in attrs),
                ))
            else:
                self._in_script = True
                self._script_is_inline = True
        elif tag == "link":
            rel = attrs.get("rel", "").lower()
            href = attrs.get("href", "")
            if "stylesheet" in rel and href:
                self.info.stylesheets.append(Resource(
                    url=self._abs(href), kind="stylesheet",
                    external=self._is_external(href),
                    integrity=bool(attrs.get("integrity")),
                    render_blocking=self._in_head,
                ))
            elif "preload" in rel and href:
                as_kind = attrs.get("as", "").lower()
                kind = {"script": "script", "style": "stylesheet",
                        "image": "image", "font": "font"}.get(as_kind, "other")
                self.info.scripts.append(Resource(
                    url=self._abs(href), kind=kind,
                    external=self._is_external(href),
                    integrity=bool(attrs.get("integrity")))) if kind == "script" else None
        elif tag == "img":
            src = attrs.get("src", "")
            self.info.images.append({
                "src": self._abs(src), "alt": attrs.get("alt"),
                "external": self._is_external(src)})
        elif tag == "iframe":
            self.info.iframes.append({"src": self._abs(attrs.get("src", ""))})
        elif tag == "form":
            form = {"action": self._abs(attrs.get("action", "")),
                    "method": (attrs.get("method") or "get").lower(),
                    "inputs": []}
            self.info.forms.append(form)
            self._current_form = form
        elif tag == "input":
            inp = {"type": (attrs.get("type") or "text").lower(),
                   "name": attrs.get("name", ""),
                   "autocomplete": attrs.get("autocomplete", ""),
                   "required": "required" in attrs}
            self.info.inputs.append(inp)
            if self._current_form is not None:
                self._current_form["inputs"].append(inp)
        elif tag == "a":
            self.info.anchors.append({
                "href": self._abs(attrs.get("href", "")),
                "target": attrs.get("target", ""),
                "rel": attrs.get("rel", "")})

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "head":
            self._in_head = False
        if tag == "title":
            self._in_title = False
            self.info.title = "".join(self._title_parts).strip()
        if tag == "script" and self._in_script:
            if self._script_is_inline:
                self.info.inline_scripts += 1
            self._in_script = False
            self._script_is_inline = False
        if tag == "form":
            self._current_form = None

    def handle_data(self, data):
        if self._in_title:
            self._title_parts.append(data)
        if self._in_script and data.strip():
            pass  # content counted by the inline-script counter on close


def parse_html(html: str, base_url: str = "") -> PageInfo:
    parser = _PageParser(base_url)
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        pass
    return parser.info


def analyze_html(info: PageInfo, base_url: str, page_bytes: int) -> list:
    """Analyse parsed HTML. Returns a list of Findings."""
    findings = []
    is_https = urllib.parse.urlparse(base_url).scheme.lower() == "https"

    # BS-017 — missing <title>
    if not info.title:
        findings.append(_finding(
            "BS-017", "low", "html",
            "Missing <title> element",
            "The page has no <title>, hurting SEO, bookmarks and "
            "accessibility.",
            "Add a short descriptive <title> in <head>."))
    # BS-018 — missing meta description
    if not info.has_description:
        findings.append(_finding(
            "BS-018", "low", "html",
            "Missing meta description",
            "No <meta name=\"description\">, so search results show "
            "auto-generated snippets.",
            "Add <meta name=\"description\" content=\"...\"> (50-160 chars)."))
    # BS-019 — missing lang
    if not info.lang:
        findings.append(_finding(
            "BS-019", "low", "html",
            "Missing lang attribute on <html>",
            "No lang attribute, so screen readers and search engines cannot "
            "tell the page language.",
            "Add lang=\"en\" (or the page language) to <html>."))
    # BS-020 — missing viewport
    if not info.has_viewport:
        findings.append(_finding(
            "BS-020", "low", "html",
            "Missing viewport meta tag",
            "No viewport meta tag, so the page will not scale correctly on "
            "mobile devices.",
            "Add <meta name=\"viewport\" content=\"width=device-width, "
            "initial-scale=1\">."))
    # BS-033 — charset
    if not info.charset:
        findings.append(_finding(
            "BS-033", "low", "html",
            "No character encoding declared",
            "No charset is declared in the HTML or (checked separately) in "
            "the Content-Type header.",
            "Add <meta charset=\"utf-8\"> as the first element in <head>."))
    # BS-034 — deprecated tags
    if info.deprecated_tags:
        uniq = sorted(set(info.deprecated_tags))
        findings.append(_finding(
            "BS-034", "low", "html",
            "Deprecated HTML tags in use",
            "Deprecated tags found: " + ", ".join(f"<{t}>" for t in uniq) + ".",
            "Replace them with modern HTML + CSS equivalents."))

    # BS-021 — forms: password over GET, missing action/method
    for form in info.forms:
        has_password = any(i["type"] == "password" for i in form["inputs"])
        if has_password and form["method"] == "get":
            findings.append(_finding(
                "BS-021", "high", "forms",
                "Password submitted with GET",
                "A form containing a password field uses method=\"get\", so "
                "the password ends up in the URL, logs and browser history.",
                "Use method=\"post\" (over HTTPS) for any form with a "
                "password field."))
            break
    if not info.forms and any(i["type"] == "password" for i in info.inputs):
        findings.append(_finding(
            "BS-021", "medium", "forms",
            "Password field outside any <form>",
            "A password input is not inside a <form>, so its submission "
            "behaviour is unclear.",
            "Wrap login inputs in a <form method=\"post\">."))

    # BS-022 — password autocomplete
    for inp in info.inputs:
        if inp["type"] == "password" and inp["autocomplete"].lower() not in (
                "off", "current-password", "new-password"):
            findings.append(_finding(
                "BS-022", "low", "forms",
                "Password field without an autocomplete value",
                "The password field has no autocomplete attribute, so "
                "browsers may store it in unexpected ways.",
                "Set autocomplete=\"current-password\" (login) or "
                "autocomplete=\"new-password\" (sign-up)."))
            break

    # BS-023 — inline event handlers
    if info.inline_handlers:
        findings.append(_finding(
            "BS-023", "medium", "html",
            "Inline JavaScript event handlers present",
            f"{info.inline_handlers} inline handler(s) (e.g. onclick) found. "
            f"They block a strict CSP and mix code with markup.",
            "Move handlers into external scripts and use addEventListener."))

    # BS-024 — inline scripts
    if info.inline_scripts:
        findings.append(_finding(
            "BS-024", "low", "html",
            "Inline <script> blocks present",
            f"{info.inline_scripts} inline <script> block(s) found. Inline "
            f"scripts need 'unsafe-inline' in CSP or a nonce/hash.",
            "Move code to external .js files, or use a CSP nonce/hash."))

    # BS-025 — external scripts without SRI
    no_sri = [r for r in info.scripts if r.external and not r.integrity]
    if no_sri:
        findings.append(_finding(
            "BS-025", "medium", "resources",
            "External scripts without Subresource Integrity (SRI)",
            f"{len(no_sri)} external script(s) load without an integrity "
            f"hash, e.g. {no_sri[0].url}. A compromised CDN could inject "
            f"code into your page.",
            "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" to "
            "external <script> tags."))

    # BS-026 — mixed content
    if is_https:
        mixed = [r.url for r in info.scripts + info.stylesheets
                 if r.url.startswith("http://")]
        mixed += [img["src"] for img in info.images
                  if img["src"].startswith("http://")]
        if mixed:
            findings.append(_finding(
                "BS-026", "high", "resources",
                "Mixed content: HTTP resources on an HTTPS page",
                f"{len(mixed)} resource(s) load over http://, e.g. "
                f"{mixed[0]}. Browsers block or warn about these.",
                "Load every resource over https:// (or use protocol-relative "
                "URLs)."))

    # BS-027 — many third-party origins
    origins = set()
    for r in info.scripts + info.stylesheets:
        if r.external:
            origins.add(urllib.parse.urlparse(r.url).netloc.lower())
    for img in info.images:
        if img["external"]:
            origins.add(urllib.parse.urlparse(img["src"]).netloc.lower())
    if len(origins) >= 5:
        findings.append(_finding(
            "BS-027", "info", "resources",
            "Many third-party origins",
            f"Resources load from {len(origins)} third-party origins: "
            f"{', '.join(sorted(origins)[:5])}... Each one is a privacy and "
            f"supply-chain dependency.",
            "Self-host what you can and review each third party."))

    # BS-028 — target=_blank without rel=noopener
    bad_links = [a for a in info.anchors
                 if a["target"] == "_blank"
                 and "noopener" not in a["rel"].lower()]
    if bad_links:
        findings.append(_finding(
            "BS-028", "medium", "html",
            "Links open in a new tab without rel=\"noopener\"",
            f"{len(bad_links)} link(s) use target=\"_blank\" without "
            f"rel=\"noopener\", letting the new page control this one "
            f"(reverse tabnabbing).",
            "Add rel=\"noopener noreferrer\" to target=\"_blank\" links."))

    # BS-029 — images without alt
    no_alt = [img for img in info.images if not img["alt"]]
    if no_alt:
        findings.append(_finding(
            "BS-029", "low", "html",
            "Images without alt text",
            f"{len(no_alt)} <img> tag(s) have no alt attribute, hurting "
            f"accessibility and SEO.",
            "Add a meaningful alt=\"...\" (or alt=\"\" for decorative images)."))

    # BS-030 — page size
    if page_bytes > 1024 * 1024:
        findings.append(_finding(
            "BS-030", "low", "performance",
            "Page HTML is very large",
            f"HTML is {page_bytes / 1024:.0f} KB (over 1 MB). Large pages "
            f"are slow to download and parse.",
            "Minify HTML, split long pages, and compress with gzip/brotli."))
    elif page_bytes > 512 * 1024:
        findings.append(_finding(
            "BS-030", "info", "performance",
            "Page HTML is large",
            f"HTML is {page_bytes / 1024:.0f} KB.",
            "Consider minifying HTML and enabling compression."))

    # BS-031 — resource count
    total_resources = (len(info.scripts) + len(info.stylesheets)
                       + len(info.images))
    if total_resources > 100:
        findings.append(_finding(
            "BS-031", "medium", "performance",
            "Very many resources",
            f"The page references {total_resources} resources. Each one is "
            f"a request (or a cache lookup) before the page is complete.",
            "Bundle, sprite or lazy-load resources; remove unused ones."))
    elif total_resources > 50:
        findings.append(_finding(
            "BS-031", "low", "performance",
            "Many resources",
            f"The page references {total_resources} resources.",
            "Consider bundling or lazy-loading non-critical resources."))

    # BS-032 — render-blocking resources
    blocking = [r for r in info.scripts + info.stylesheets if r.render_blocking]
    if len(blocking) >= 4:
        findings.append(_finding(
            "BS-032", "medium", "performance",
            "Render-blocking resources in <head>",
            f"{len(blocking)} script(s)/stylesheet(s) in <head> block first "
            f"paint. Add async/defer to scripts and load non-critical CSS "
            f"asynchronously.",
            "Add async/defer to <script> tags; inline critical CSS and "
            "defer the rest."))
    return findings


# ---------------------------------------------------------------------------
# HAR analysis  (BS-035 + network inventory)
# ---------------------------------------------------------------------------

def analyze_har(har: dict) -> tuple:
    """Parse a HAR file. Returns (requests, findings)."""
    entries = har.get("log", {}).get("entries", []) if isinstance(har, dict) else []
    requests = []
    findings = []
    slow = []
    failed = []
    insecure = []
    total_bytes = 0
    for e in entries:
        req = e.get("request", {})
        resp = e.get("response", {})
        url = req.get("url", "")
        status = resp.get("status", 0)
        content = resp.get("content", {})
        size = content.get("size", 0) or 0
        if size < 0:
            size = 0
        total_bytes += size
        timing = e.get("time", 0) or 0
        requests.append({
            "url": url,
            "method": req.get("method", ""),
            "status": status,
            "mime": content.get("mimeType", ""),
            "size": size,
            "time_ms": timing,
        })
        if timing and timing > 2000:
            slow.append((url, timing))
        if isinstance(status, int) and status >= 400:
            failed.append((url, status))
        if url.startswith("http://"):
            insecure.append(url)

    if insecure:
        findings.append(_finding(
            "BS-035", "high", "network",
            "HAR contains plain-HTTP requests",
            f"{len(insecure)} request(s) use http://, e.g. {insecure[0]}.",
            "Serve every request over HTTPS."))
    if failed:
        findings.append(_finding(
            "BS-035", "medium", "network",
            "HAR contains failed requests",
            f"{len(failed)} request(s) returned 4xx/5xx, e.g. "
            f"{failed[0][0]} ({failed[0][1]}).",
            "Fix or remove the broken resources."))
    if slow:
        findings.append(_finding(
            "BS-035", "low", "network",
            "HAR contains slow requests",
            f"{len(slow)} request(s) took over 2 s, e.g. {slow[0][0]} "
            f"({slow[0][1]:.0f} ms).",
            "Investigate the slow endpoints; cache or optimise them."))
    if len(requests) > 100:
        findings.append(_finding(
            "BS-031", "medium", "performance",
            "Very many requests in HAR",
            f"The HAR records {len(requests)} requests.",
            "Reduce request count: bundle, lazy-load, cache."))
    return requests, findings

# ---------------------------------------------------------------------------
# Fetching + audit entry points
# ---------------------------------------------------------------------------

USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) BrowserSeeker/1.0 Chrome/120 Safari/537.36")


def fetch_url(url: str, timeout: int = 15) -> tuple:
    """Fetch a URL with stdlib urllib.

    Returns (status, final_url, headers_dict, set_cookie_values, body_bytes,
    seconds). Raises ValueError / urllib.error.URLError on failure.
    """
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT,
                                              "Accept": "text/html,*/*"})
    ctx = None
    try:
        import ssl
        ctx = ssl.create_default_context()
    except Exception:
        ctx = None
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            body = resp.read()
            headers = resp.headers
            status = resp.status
            final_url = resp.geturl()
    except urllib.error.HTTPError as e:
        body = e.read() if hasattr(e, "read") else b""
        headers = e.headers
        status = e.code
        final_url = e.geturl()
    seconds = time.monotonic() - start
    hdrs = _norm_headers(headers.items()) if headers else {}
    cookies = []
    if headers is not None:
        try:
            cookies = headers.get_all("Set-Cookie") or []
        except Exception:
            cookies = [v for k, v in headers.items()
                       if k.lower() == "set-cookie"]
    return status, final_url, hdrs, cookies, body, seconds


def audit_html(html: str, base_url: str = "", source: str = "html",
               headers: dict | None = None,
               set_cookie_values: list | None = None,
               status_code: int | None = None,
               final_url: str | None = None,
               fetch_seconds: float | None = None) -> AuditResult:
    """Audit already-fetched HTML (and optional headers/cookies)."""
    body = html.encode("utf-8", "replace") if isinstance(html, str) else html
    page_bytes = len(body)
    text = body.decode("utf-8", "replace")
    info = parse_html(text, base_url or final_url or "")
    result = AuditResult(
        target=base_url or final_url or "(html input)",
        source=source,
        status_code=status_code,
        final_url=final_url or base_url or None,
        fetch_seconds=fetch_seconds,
        page_bytes=page_bytes,
        headers=headers or {},
        resources=list(info.scripts) + list(info.stylesheets),
    )
    if headers is not None:
        result.findings += analyze_headers(headers, final_url or base_url or "")
    if set_cookie_values:
        cookie_findings, summaries = analyze_cookies(
            set_cookie_values,
            is_https=urllib.parse.urlparse(
                final_url or base_url or "").scheme.lower() == "https")
        result.findings += cookie_findings
        result.cookies = summaries
    result.findings += analyze_html(info, final_url or base_url or "", page_bytes)
    # resource inventory includes images too
    for img in info.images:
        result.resources.append(Resource(url=img["src"], kind="image",
                                         external=img["external"]))
    result.findings.sort(key=lambda f: (SEVERITY_ORDER.index(f.severity),
                                        f.rule_id))
    return result


def audit_url(url: str, timeout: int = 15) -> AuditResult:
    """Fetch a URL and audit it."""
    status, final_url, headers, cookies, body, seconds = fetch_url(url, timeout)
    text = body.decode("utf-8", "replace")
    result = audit_html(text, base_url=url, source="url", headers=headers,
                        set_cookie_values=cookies, status_code=status,
                        final_url=final_url, fetch_seconds=seconds)
    result.target = url
    # BS-011 — downgrade redirect: started https, ended http
    if (urllib.parse.urlparse(url).scheme.lower() == "https"
            and urllib.parse.urlparse(final_url).scheme.lower() == "http"):
        result.findings.insert(0, _finding(
            "BS-011", "high", "headers",
            "HTTPS request redirected down to HTTP",
            f"{url} redirected to {final_url}.",
            "Never redirect HTTPS to HTTP; redirect HTTP to HTTPS instead."))
        result.findings.sort(key=lambda f: (SEVERITY_ORDER.index(f.severity),
                                            f.rule_id))
    return result


def audit_har_file(har: dict, target: str = "(har input)") -> AuditResult:
    """Audit a parsed HAR object."""
    requests, findings = analyze_har(har)
    result = AuditResult(target=target, source="har", requests=requests,
                         findings=findings)
    # also audit the first HTML page in the HAR, if any
    for e in har.get("log", {}).get("entries", []):
        resp = e.get("response", {})
        content = resp.get("content", {})
        if "text/html" in (content.get("mimeType", "") or "") and content.get("text"):
            page_url = e.get("request", {}).get("url", "")
            hdrs = {h["name"]: h["value"] for h in resp.get("headers", [])
                    if "name" in h and "value" in h}
            sub = audit_html(content["text"], base_url=page_url, source="har",
                             headers=hdrs)
            result.findings += sub.findings
            result.resources += sub.resources
            result.headers = hdrs
            result.page_bytes = sub.page_bytes
            result.status_code = resp.get("status")
            result.final_url = page_url
            break
    result.findings.sort(key=lambda f: (SEVERITY_ORDER.index(f.severity),
                                        f.rule_id))
    return result


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def render_text(result: AuditResult) -> str:
    lines = []
    lines.append("=" * 64)
    lines.append(f"BrowserSeeker v{__version__} — page audit report")
    lines.append("=" * 64)
    lines.append(f"Target      : {result.target}")
    lines.append(f"Source      : {result.source}")
    if result.final_url:
        lines.append(f"Final URL   : {result.final_url}")
    if result.status_code is not None:
        lines.append(f"Status      : {result.status_code}")
    if result.fetch_seconds is not None:
        lines.append(f"Fetch time  : {result.fetch_seconds:.2f} s")
    lines.append(f"Page size   : {result.page_bytes} bytes "
                 f"({result.page_bytes / 1024:.1f} KB)")
    lines.append(f"Resources   : {len(result.resources)}")
    if result.requests:
        lines.append(f"HAR requests: {len(result.requests)}")
    counts = result.counts_by_severity()
    lines.append(f"Score       : {result.score}/100  (grade {result.grade})")
    lines.append("Findings    : " + ", ".join(
        f"{counts[s]} {s}" for s in SEVERITY_ORDER if counts[s]))
    lines.append("")
    if not result.findings:
        lines.append("No findings — clean audit. Nice work.")
    else:
        current_sev = None
        for f in result.findings:
            if f.severity != current_sev:
                current_sev = f.severity
                lines.append(f"--- {current_sev.upper()} ---")
            lines.append(f"[{f.rule_id}] {f.title}")
            lines.append(f"    {f.detail}")
            lines.append(f"    Fix: {f.fix}")
            lines.append("")
    lines.append("-" * 64)
    lines.append("BrowserSeeker is a STATIC audit: no JavaScript is executed, "
                 "no live browser is used.")
    lines.append("Authorized use only — audit only sites you own or have "
                 "permission to test.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="browserseeker",
        description="BrowserSeeker — static web-page inspection + audit CLI "
                    "(no live Chrome needed).")
    p.add_argument("target", nargs="?", help="URL to audit, or a saved "
                   ".html / .har file (use --file / --har to force a mode).")
    p.add_argument("--file", dest="html_file", metavar="FILE",
                   help="Audit a saved HTML file instead of fetching a URL.")
    p.add_argument("--har", dest="har_file", metavar="FILE",
                   help="Audit a saved HAR file (offline network inventory).")
    p.add_argument("--url", dest="url", metavar="URL",
                   help="URL to fetch and audit.")
    p.add_argument("--json", action="store_true",
                   help="Output JSON instead of the human-readable report.")
    p.add_argument("--output", "-o", metavar="FILE",
                   help="Write the report to FILE as well as stdout.")
    p.add_argument("--timeout", type=int, default=15,
                   help="Fetch timeout in seconds (default 15).")
    p.add_argument("--version", action="version",
                   version=f"BrowserSeeker {__version__}")
    return p


def run(argv=None) -> int:
    args = build_parser().parse_args(argv)

    try:
        if args.har_file:
            with open(args.har_file, "r", encoding="utf-8") as fh:
                har = json.load(fh)
            result = audit_har_file(har, target=args.har_file)
        elif args.html_file:
            with open(args.html_file, "r", encoding="utf-8") as fh:
                html = fh.read()
            result = audit_html(html, base_url=args.html_file, source="html")
        elif args.url or args.target:
            url = args.url or args.target
            if url.endswith((".html", ".htm")) and "://" not in url:
                with open(url, "r", encoding="utf-8") as fh:
                    html = fh.read()
                result = audit_html(html, base_url=url, source="html")
            elif url.endswith(".har") and "://" not in url:
                with open(url, "r", encoding="utf-8") as fh:
                    har = json.load(fh)
                result = audit_har_file(har, target=url)
            else:
                result = audit_url(url, timeout=args.timeout)
        else:
            build_parser().print_help()
            return 2
    except FileNotFoundError as e:
        print(f"Error: file not found: {e.filename}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as e:
        print(f"Error: invalid JSON in HAR file: {e}", file=sys.stderr)
        return 2
    except (urllib.error.URLError, ValueError, OSError) as e:
        print(f"Error: could not fetch target: {e}", file=sys.stderr)
        return 1

    output = (json.dumps(result.to_dict(), indent=2)
              if args.json else render_text(result))
    print(output)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output + "\n")
        print(f"\nReport written to {args.output}", file=sys.stderr)
    # exit 0 on pass (>= 60), 1 when the audit found serious problems
    return 0 if result.score >= 60 else 1


def main():
    sys.exit(run())


if __name__ == "__main__":
    main()
