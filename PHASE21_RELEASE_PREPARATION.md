# Phase 21 — Release readiness and regression checks

## Changes
- Fixed a stale smoke-test expectation of 102 modules; the test now derives its count from source files (currently 100).
- Corrected the smoke-test label that incorrectly called the HTTP-served release a `file://` test.
- Added a smoke-test assertion that collapsible sidebar categories exist.
- Added an offline regression test for each category count, total module count, and generated release/dev panel counts.

## Limitations
- Chromium navigation to localhost is blocked by this hosted environment (`ERR_BLOCKED_BY_ADMINISTRATOR`). No interactive browser verification is claimed.
- This pass does not certify all tool handlers, all online services, or the factual accuracy of Reference Sheet entries.
- The new test checks structural consistency, not whether every tool produces correct results.

## Running on your computer
1. Extract this ZIP to a new folder.
2. Open `dist/SENTINEL-v6_5-Security-Toolkit.html` in a browser for a first visual check.
3. For the multi-file development build, run `python -m http.server 8000 -d dist/dev` from the project root and visit `http://localhost:8000`.
4. For automated source tests, run `python tests/test_navigation.py` and `python tests/test_release_consistency.py`.
5. For full browser smoke tests, install Playwright and Chromium, then run `python tests/smoke.py`. If the browser test fails, record the exact message.

**Release status: testing candidate, not a fully verified stable release.**
- Corrected two inaccurate sidebar category count badges (6→4 and 6→5), discovered by the new regression test.

## Verified in this pass
- 100 navigation targets and 100 modules match.
- 19 category counts total 100.
- 25 Reference Sheet sections and 499 row-count checks pass (not an external fact-check).
- Existing Node tests for encoding, DNS, CT, GitHub path validation, and HIBP pass.
- All 29 source JavaScript files pass `node --check`.
- Both application builds complete.
