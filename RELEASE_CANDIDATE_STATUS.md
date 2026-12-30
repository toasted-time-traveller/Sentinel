# Sentinel v6.5 — release candidate for USER TESTING (not production certified)

## Work in this checkpoint
- Updated Reference Sheet to distinguish withdrawn NIST SP 800-61 Rev. 2 from current Rev. 3 (April 2025), with an official NIST link.
- Corrected misleading HTTP 403 explanation and clarified that an MZ signature alone does not establish a valid PE file.
- Added reference regression assertions to the release test runner.
- Recorded 10 concrete potential functional overlaps, their differentiating capabilities, and follow-up decisions in DUPLICATE_FUNCTION_AUDIT.csv. This is a targeted overlap review, **not** a complete pairwise semantic audit of all 100 modules.
- Built development and standalone distributions and ran all automated checks.

## Not yet verified
- The remaining 499+ reference entries have not been independently checked against their authoritative publishers.
- Interactive Chromium smoke test and manual 100-module browser QA are outstanding. Run `python tests/run_release_checks.py --browser` after installing Playwright and Chromium, and inspect `MANUAL_BROWSER_QA.csv`.
- Some reference-only modules are intentionally not active scanners. The YARA notes module does not run YARA rules.
- Online modules need real-network testing, and security results should not be treated as authoritative without independent validation.

## Suggested test order on PC
1. Open `dist/SENTINEL-v6_5-Security-Toolkit.html` in Chrome or Edge; check category navigation and search.
2. About / Verify: run built-in self-test and compare a trusted downloaded-file SHA-256.
3. Test local text encoding round trips, file inspection on known-safe fixtures, and empty/error states.
4. Test network-backed modules only on services and assets you are authorized to assess.
5. Record results and console errors in `MANUAL_BROWSER_QA.csv`.
