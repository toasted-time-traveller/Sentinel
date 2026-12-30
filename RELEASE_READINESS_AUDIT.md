# Sentinel release-readiness audit — checkpoint after Pass 22

## What was actually checked
- 100 module panels and matching navigation targets; 19 category counts.
- 184 buttons located **inside module source files**; every one has a literal JavaScript reference or a delegated copy target. This is **not** a click-through test. Global navigation and dynamically generated controls require separate checks.
- 29 JavaScript syntax checks; development and single-file release builds.
- Existing automated test cases for text codec, HIBP response handling, DNS, certificate transparency, GitHub repository parsing, WebRTC message correctness, reference section counts and release consistency.
- 25 reference sections and 499 rows counted. The correctness/currency of all 499 facts was **not** independently established.

## What is NOT certified
1. **Buttons:** source references do not prove an event listener executes, produces correct output, or works under the browser's CSP. All 100 modules require interactive QA; use `MANUAL_BROWSER_QA.csv`.
2. **Functional duplicates:** previously identified overlaps include the general Encoder/Decoder and Payload Encoding Lab (Base64, hex, URL). Sharing the underlying codec removes implementation duplication, **not user-visible duplication**. Further semantic comparisons across all modules are required.
3. **About/Verify and Reference Sheet:** structural checks and checksum UI exist, but the full guide and 499 reference facts have not been individually verified against primary sources. Do not describe them as fully updated.
4. **Payload obfuscation:** the current Payload Encoding Lab performs reversible text encodings; it is not a full script-obfuscation suite. It intentionally does not execute inputs or promise to evade security products.
5. **Browser testing:** Chromium in this environment returns `ERR_BLOCKED_BY_ADMINISTRATOR` for both HTTP localhost and `file://` access to Sentinel. Consequently no end-to-end browser test or live external API integration test was completed here.

## How to test on a normal computer
1. Extract the ZIP to a new folder, preserving your earlier backup.
2. Open `dist/SENTINEL-v6_5-Security-Toolkit.html` in Chrome/Edge to try the single-file release. Note that some network functionality may be restricted on `file://` pages.
3. For development testing, from the project root run `python3 -m http.server 8000 -d dist/dev` and visit `http://localhost:8000`.
4. Install Python 3, Node.js and (for browser tests) Playwright + Chromium. Run `python3 tests/run_release_checks.py --browser`. Without `--browser`, it runs source/build checks only.
5. Work through `MANUAL_BROWSER_QA.csv`, record reproducible failures, and do not use unverified security results for important decisions.

## Release status
**Release candidate for hands-on testing only. NOT a fully certified or complete release.** No module-count reduction or new obfuscation functionality is claimed for this checkpoint.
