#!/usr/bin/env python3
"""
Smoke test: builds SENTINEL, loads each build in headless Chromium, runs the app's
own built-in self-test (About tab -> "Run self-test") and fails on any problem.

Optional dev dependency (not needed to build or use SENTINEL):
    pip install playwright && playwright install chromium

Run from the project root:
    python3 tests/smoke.py
"""
import functools
import shutil
import http.server
import subprocess
import sys
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
EXPECTED_MODULES = len(list((ROOT / "src/modules").glob("*.html")))  # Keep aligned with source
MIN_SELFTEST_PASSES = 20   # the v6.5 self-test has 23 passing checks


def serve(directory):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(directory))
    handler.log_message = lambda *a, **k: None
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def check(browser, name, url):
    problems = []
    page = browser.new_page()
    errors = []
    page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
    page.on("pageerror", lambda e: errors.append(f"uncaught: {e}"))
    page.goto(url, wait_until="domcontentloaded")
    page.wait_for_selector(".nav-btn")

    nav, panels = page.locator(".nav-btn").count(), page.locator("section.module-panel").count()
    categories = page.locator("details.nav-category").count()
    if categories < 2:
        problems.append(f"expected collapsible categories, found {categories}")
    if nav != EXPECTED_MODULES or panels != EXPECTED_MODULES:
        problems.append(f"expected {EXPECTED_MODULES} nav buttons/panels, found {nav}/{panels}")

    page.evaluate("window._showMod('m-about')")
    page.click("#st-btn")
    # Poll from Python: the page's strict CSP (correctly) forbids Playwright's in-page eval.
    for _ in range(120):
        if "✓" in page.inner_text("#st-out"):
            break
        page.wait_for_timeout(500)
    page.wait_for_timeout(10000)  # async checks (Web Crypto, workers) finish
    lines = page.inner_text("#st-out").splitlines()
    passed = sum(l.lstrip().startswith("✓") for l in lines)
    failed = [l for l in lines if l.lstrip().startswith(("✗", "✘", "×", "✖"))]
    if failed:
        problems.append("self-test failures: " + "; ".join(failed))
    if passed < MIN_SELFTEST_PASSES:
        problems.append(f"only {passed} self-test checks passed (expected >= {MIN_SELFTEST_PASSES})")

    # Offline runs cannot load Google Fonts; that is expected and harmless.
    harmless = ("fonts.g", "ERR_INTERNET", "ERR_NAME_NOT_RESOLVED", "ERR_FAILED")
    real = [e for e in errors if not any(h in e for h in harmless)]
    if real:
        problems.append("console errors: " + "; ".join(real[:3]))

    print(f"{'PASS' if not problems else 'FAIL'}  {name}: {nav} modules, {passed} self-test checks passed")
    for p in problems:
        print("      -", p)
    page.close()
    return not problems


def main():
    subprocess.run([sys.executable, str(ROOT / "build.py"), "--all"], check=True)
    release = next((ROOT / "dist").glob("*.html"))
    srv = serve(ROOT / "dist")
    ok = True
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome"))
        ok &= check(browser, "release (single file, http://)", f"http://127.0.0.1:{srv.server_port}/{release.name}")
        ok &= check(browser, "dev (multi-file, http://)", f"http://127.0.0.1:{srv.server_port}/dev/index.html")
        browser.close()
    srv.shutdown()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
