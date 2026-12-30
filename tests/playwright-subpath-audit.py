#!/usr/bin/env python3
"""
Playwright Chromium Subpath Audit for CertCliff 2027 Zero-Install Workbench (docs/).

Mounts docs/ at GitHub Pages subpath `/certcliff-2027/` over a local 127.0.0.1 HTTP server
and verifies:
  1. Static security hygiene on docs/ HTML & JS:
     - Exact Strict CSP meta tag present on every HTML page
     - 0 CDN URLs, 0 innerHTML, 0 outerHTML, 0 insertAdjacentHTML, 0 eval(, 0 new Function
     - 0 inline on*= event attributes, 0 inline style= attributes
     - 0 private key PEM material (GH013 check)
  2. Live Chromium Subpath Rendering at Desktop (1440x900) and Mobile (390x844):
     - index.html, privacy.html, terms.html, refund.html
     - 0 console errors, 0 uncaught pageerror exceptions
     - 0 failed HTTP responses (>=400) and 0 external network requests (strictly 127.0.0.1)
     - 0 horizontal overflow (scrollWidth <= innerWidth)
  3. Interactive Workbench E2E Flows:
     - Preset (a) Legacy 398-Day -> CLIFF VIOLATION
     - Preset (b) Mixed 200-Day -> CLIFF VIOLATION + P-256 CA hit
     - Preset (c) Automated ACME 60-Day -> PASS with 100/100 Readiness Score
     - BigInt Outage Risk & Renewal Workload Calculator live updates
     - 1-Click Auto-Fix YAML tabs (cert-manager, Caddy, Nginx)
  4. Active XSS Probe:
     - Injects `<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>` into
       workbench JSON input, runs audit, inspects DOM + exported printable HTML report in Chromium
     - Asserts `window.__xss === undefined` on both workbench and exported printable HTML!
"""

from __future__ import annotations

import functools
import http.server
import json
import os
import re
import socketserver
import struct
import sys
import threading
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = ROOT / "docs"
SUBPATH = "/certcliff-2027"

EXPECTED_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'self'; object-src 'none';"
)

VIEWPORTS = [
    ("desktop-1440x900", {"width": 1440, "height": 900}),
    ("mobile-390x844", {"width": 390, "height": 844}),
]


def _launch_browser(p):
    candidates = [
        {"headless": True},
        {"headless": True, "channel": "chrome"},
        {"headless": True, "channel": "msedge"},
    ]
    ms_pw = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    if ms_pw.is_dir():
        for exe in sorted(ms_pw.glob("chromium-*/chrome-win*/chrome.exe"), reverse=True):
            candidates.append({"headless": True, "executable_path": str(exe)})
    for kwargs in candidates:
        try:
            return p.chromium.launch(**kwargs)
        except Exception:
            continue
    raise RuntimeError("No Chromium/Chrome/Edge executable available for Playwright")


class SubpathHandler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path: str) -> str:
        clean = path.split("?", 1)[0].split("#", 1)[0]
        if clean == SUBPATH or clean == SUBPATH + "/":
            rel = "index.html"
        elif clean.startswith(SUBPATH + "/"):
            rel = clean[len(SUBPATH) + 1 :]
        else:
            return str(DOCS_DIR / "__not_found__")
        return str((DOCS_DIR / rel).resolve())

    def log_message(self, format: str, *args) -> None:
        return


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


def start_local_server():
    server = ReusableTCPServer(("127.0.0.1", 0), SubpathHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def run_static_security_audit() -> None:
    html_files = sorted(DOCS_DIR.glob("*.html"))
    assert len(html_files) == 4, f"Expected 4 HTML files in docs/, found {[f.name for f in html_files]}"

    forbidden_html_patterns = [
        (re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE), "inline on* event handler"),
        (re.compile(r"\bstyle\s*=", re.IGNORECASE), "inline style= attribute"),
        (re.compile(r"https?://(?:cdn\.|unpkg\.|cdnjs\.|fonts\.googleapis|fonts\.gstatic)", re.IGNORECASE), "external CDN URL"),
        (re.compile(r"BEGIN " + r"(?:RSA |EC |OPENSSH )?" + r"PRIVATE KEY"), "private key secret"),
    ]

    for html_file in html_files:
        text = html_file.read_text(encoding="utf-8")
        assert EXPECTED_CSP in text, f"Missing exact Strict CSP in {html_file.name}"
        for pat, desc in forbidden_html_patterns:
            assert not pat.search(text), f"Forbidden {desc} found in {html_file.name}"

    app_js = (DOCS_DIR / "app.js").read_text(encoding="utf-8")
    forbidden_js_patterns = [
        (re.compile(r"\binnerHTML\b"), "innerHTML sink"),
        (re.compile(r"\bouterHTML\b"), "outerHTML sink"),
        (re.compile(r"\binsertAdjacentHTML\b"), "insertAdjacentHTML sink"),
        (re.compile(r"\bdocument\.write\b"), "document.write sink"),
        (re.compile(r"\beval\s*\("), "eval() call"),
        (re.compile(r"\bnew\s+Function\b"), "new Function() call"),
        (re.compile(r"\bstyle\s*="), "inline style= attribute"),
    ]
    for pat, desc in forbidden_js_patterns:
        assert not pat.search(app_js), f"Forbidden {desc} found in docs/app.js"

    # Verify live Polar.sh checkout links & zero commercial pro-pack/ leakage
    assert not (ROOT / "pro-pack").exists(), "Commercial pro-pack/ directory must not exist in public MIT repo"
    expected_polar_links = {
        "https://buy.polar.sh/polar_cl_MEMuHSn6WPp6FbUtZcr0HiwLJ9Tx3j2Ts3VmF4XzAHy",
        "https://buy.polar.sh/polar_cl_6Gcbn4eWT1eNlTLQfqzgjVDH1lkpUSIHwB7PO0ttGcM",
    }
    index_text = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    found_polar = set(re.findall(r"https://buy\.polar\.sh/[A-Za-z0-9_-]+", index_text))
    assert found_polar == expected_polar_links, f"Expected exact 2 Polar.sh checkout links in docs/index.html, got {found_polar}"

    # Check whole repo for static private keys (GH013 protection)
    priv_re = re.compile(r"-----BEGIN " + r"(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?" + r"PRIVATE KEY-----")
    for p in ROOT.rglob("*"):
        if p.is_file() and p.name != "playwright-subpath-audit.py" and p.suffix in {".ts", ".js", ".json", ".pem", ".crt", ".yaml", ".yml", ".md", ".html"}:
            content = p.read_text(encoding="utf-8", errors="ignore")
            assert not priv_re.search(content), f"GH013 violation: private key marker found in {p}"


def run_browser_audit() -> dict:
    run_static_security_audit()
    server, port = start_local_server()
    base_url = f"http://127.0.0.1:{port}{SUBPATH}"
    summary = {"pagesChecked": [], "xssProbePassed": False, "presetsVerified": False}

    try:
        with sync_playwright() as p:
            browser = _launch_browser(p)
            try:
                pages = ["index.html", "privacy.html", "terms.html", "refund.html"]
                for page_name in pages:
                    for vp_name, vp_size in VIEWPORTS:
                        context = browser.new_context(viewport=vp_size)
                        page = context.new_page()
                        console_errors: list[str] = []
                        page_errors: list[str] = []
                        failed_requests: list[str] = []
                        external_requests: list[str] = []

                        page.on(
                            "console",
                            lambda msg: console_errors.append(f"{msg.type}: {msg.text}")
                            if msg.type == "error"
                            else None,
                        )
                        page.on("pageerror", lambda err: page_errors.append(str(err)))
                        page.on(
                            "request",
                            lambda req: external_requests.append(req.url)
                            if not (req.url.startswith(f"http://127.0.0.1:{port}/") or req.url.startswith("data:") or req.url.startswith("blob:"))
                            else None,
                        )
                        page.on(
                            "response",
                            lambda res: failed_requests.append(f"{res.status} {res.url}")
                            if res.status >= 400
                            else None,
                        )

                        url = f"{base_url}/{page_name}"
                        page.goto(url, wait_until="networkidle")

                        metrics = page.evaluate(
                            """() => {
                              const docEl = document.documentElement;
                              const body = document.body;
                              const h1 = document.querySelector('h1');
                              return {
                                innerWidth: window.innerWidth,
                                docScrollWidth: docEl.scrollWidth,
                                bodyScrollWidth: body.scrollWidth,
                                overflowPx: Math.max(docEl.scrollWidth, body.scrollWidth) - window.innerWidth,
                                h1Visible: Boolean(h1 && h1.getBoundingClientRect().height > 0),
                                xssFlag: typeof window.__xss,
                              };
                            }"""
                        )

                        assert len(console_errors) == 0, f"Console errors on {page_name} ({vp_name}): {console_errors}"
                        assert len(page_errors) == 0, f"Page errors on {page_name} ({vp_name}): {page_errors}"
                        assert len(failed_requests) == 0, f"Failed requests on {page_name} ({vp_name}): {failed_requests}"
                        assert len(external_requests) == 0, f"External requests on {page_name} ({vp_name}): {external_requests}"
                        assert metrics["overflowPx"] <= 0, (
                            f"Horizontal overflow {metrics['overflowPx']}px on {page_name} ({vp_name}): "
                            f"scrollWidth={metrics['docScrollWidth']} > innerWidth={metrics['innerWidth']}"
                        )
                        assert metrics["h1Visible"], f"Missing visible <h1> on {page_name} ({vp_name})"
                        assert metrics["xssFlag"] == "undefined"

                        # Deep interactive & XSS audit on desktop index.html
                        if page_name == "index.html" and vp_name == "desktop-1440x900":
                            og_meta = page.evaluate(
                                """() => ({
                                  ogImage: document.querySelector('meta[property="og:image"]')?.getAttribute('content') || '',
                                  twitterCard: document.querySelector('meta[name="twitter:card"]')?.getAttribute('content') || '',
                                  twitterImage: document.querySelector('meta[name="twitter:image"]')?.getAttribute('content') || '',
                                  suiteLinks: Array.from(document.querySelectorAll('.suite-strip a[href]')).map((a) => ({
                                    href: a.getAttribute('href'),
                                    target: a.getAttribute('target') || '',
                                    rel: a.getAttribute('rel') || '',
                                  })),
                                })"""
                            )
                            assert og_meta["ogImage"] == "https://ngrey9.github.io/certcliff-2027/og-card.png"
                            assert og_meta["twitterCard"] == "summary_large_image"
                            assert og_meta["twitterImage"] == "https://ngrey9.github.io/certcliff-2027/og-card.png"
                            suite_hrefs = {item["href"] for item in og_meta["suiteLinks"]}
                            for req_href in (
                                "https://ngrey9.github.io/veristack-studio/",
                                "https://ngrey9.github.io/veristack-studio/#mcp-bundle",
                                "https://ngrey9.github.io/burnclamp/",
                                "https://ngrey9.github.io/pinfence/",
                                "https://ngrey9.github.io/hookguard/",
                                "https://ngrey9.github.io/rowfence/",
                            ):
                                assert req_href in suite_hrefs, f"Footer missing {req_href}"
                            for item in og_meta["suiteLinks"]:
                                assert item["target"] == "_blank" and "noopener" in item["rel"] and "noreferrer" in item["rel"]

                            with urllib.request.urlopen(f"{base_url}/og-card.png") as r:
                                assert r.status == 200
                                png_bytes = r.read()
                                assert png_bytes[:8] == b"\x89PNG\r\n\x1a\n"
                                assert struct.unpack(">II", png_bytes[16:24]) == (1200, 630)
                            for seo_file, needle in [
                                ("llms.txt", "io.github.NGrey9/certcliff-2027"),
                                ("robots.txt", "Sitemap: https://ngrey9.github.io/certcliff-2027/sitemap.xml"),
                                ("sitemap.xml", "<loc>https://ngrey9.github.io/certcliff-2027/llms.txt</loc>"),
                            ]:
                                with urllib.request.urlopen(f"{base_url}/{seo_file}") as r:
                                    assert r.status == 200
                                    assert needle in r.read().decode("utf-8"), f"{seo_file} missing {needle}"

                            # Verify Preset (a) default Legacy 398-Day
                            verdict_a = page.locator("#wb-verdict-pill").inner_text()
                            assert "CLIFF VIOLATION" in verdict_a, f"Expected CLIFF VIOLATION on preset (a), got {verdict_a}"

                            # Switch to Preset (b) Mixed 200-Day
                            page.click("#preset-mixed200")
                            verdict_b = page.locator("#wb-verdict-pill").inner_text()
                            assert "CLIFF VIOLATION" in verdict_b, f"Expected CLIFF VIOLATION on preset (b), got {verdict_b}"
                            p256_b = int(page.locator("#kpi-p256").inner_text().strip())
                            assert p256_b >= 1, f"Expected >=1 P-256 CA hit on preset (b), got {p256_b}"

                            # Switch to Preset (c) Automated ACME 60-Day -> 100/100 PASS
                            page.click("#preset-acmeReady60")
                            score_c = page.locator("#wb-score-value").inner_text().strip()
                            verdict_c = page.locator("#wb-verdict-pill").inner_text()
                            assert score_c == "100", f"Expected score 100 on preset (c), got {score_c}"
                            assert "PASS" in verdict_c, f"Expected PASS on preset (c), got {verdict_c}"
                            summary["presetsVerified"] = True

                            # Verify BigInt calculator responds to input change
                            page.click("#preset-legacy398")
                            before_exp = page.locator("#calc-exposure-2027").inner_text().strip()
                            page.fill("#calc-outage-cost", "50000")
                            after_exp = page.locator("#calc-exposure-2027").inner_text().strip()
                            assert before_exp != after_exp, f"BigInt calculator did not update ({before_exp} vs {after_exp})"

                            # Verify Auto-Fix tabs (cert-manager, Caddy, Nginx)
                            page.click("#tab-caddy")
                            assert "key_type p384" in page.locator("#wb-remediation-code").inner_text()
                            page.click("#tab-nginx")
                            assert "--keylength ec-384" in page.locator("#wb-remediation-code").inner_text()
                            page.click("#tab-cert-manager")
                            assert "cert-manager.io/v1" in page.locator("#wb-remediation-code").inner_text()

                            # Active XSS Probe on Live Workbench DOM
                            xss_inventory = json.dumps(
                                [
                                    {
                                        "commonName": '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>',
                                        "sans": ['<svg/onload="window.__xss=3">', "xss.example.com"],
                                        "lifetimeDays": 200,
                                        "issuer": 'Entrust <img src=x onerror="window.__xss=4">',
                                        "issuerKeyAlgorithm": "ECDSA P-256",
                                        "automation": "manual",
                                    }
                                ]
                            )
                            page.fill("#wb-input", xss_inventory)
                            page.click("#wb-analyze-btn")

                            xss_check = page.evaluate(
                                """() => {
                                  const report = window.CertCliffWorkbench.analyzeFleet(
                                    document.getElementById('wb-input').value,
                                    { cutoffDate: '2027-03-15' }
                                  );
                                  return {
                                    xssType: typeof window.__xss,
                                    tableText: document.getElementById('wb-cert-tbody').textContent || '',
                                    printableHtml: window.CertCliffWorkbench.buildPrintableHtmlReport(report),
                                  };
                                }"""
                            )
                            assert xss_check["xssType"] == "undefined", "XSS executed in workbench DOM!"
                            assert '<img src=x onerror="window.__xss=1">' in xss_check["tableText"], "Payload should render literally as escaped text"

                            # Also load generated printable HTML directly into a fresh Chromium page to prove 0 XSS execution
                            report_page = context.new_page()
                            report_errors: list[str] = []
                            report_page.on("pageerror", lambda err: report_errors.append(str(err)))
                            report_page.set_content(xss_check["printableHtml"], wait_until="load")
                            report_xss = report_page.evaluate("() => typeof window.__xss")
                            assert report_xss == "undefined", "XSS executed inside printable Boardroom HTML report!"
                            assert len(report_errors) == 0, f"Printable HTML page errors: {report_errors}"
                            report_page.close()
                            summary["xssProbePassed"] = True

                            assert len(console_errors) == 0, f"Console errors after interactions: {console_errors}"
                            assert len(page_errors) == 0, f"Page errors after interactions: {page_errors}"

                        summary["pagesChecked"].append(
                            {
                                "page": page_name,
                                "viewport": vp_name,
                                "overflowPx": metrics["overflowPx"],
                                "consoleErrors": len(console_errors),
                                "pageErrors": len(page_errors),
                                "failedRequests": len(failed_requests),
                                "externalRequests": len(external_requests),
                            }
                        )
                        context.close()
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()

    return summary


if __name__ == "__main__":
    result = run_browser_audit()
    print(json.dumps(result, indent=2))
