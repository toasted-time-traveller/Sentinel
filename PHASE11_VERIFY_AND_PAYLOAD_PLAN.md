# Repair Pass 11 — About/Verify

- Added a dedicated Verify selected file action that calculates SHA-256 using Web Crypto and compares against a supplied 64-character trusted hash.
- Missing or malformed expected hashes cannot yield a PASS result. Errors and mismatches are explicit.
- Added independent-source guidance and corrected misleading CSP authenticity wording.
- Existing legacy About diagnostics and self-test remain; the self-test has not been independently browser-validated in this pass.
- Kept the existing Script Obfuscator module untouched. A future payload encoding/obfuscation module should have defined, testable transformations and clear warnings about encoding not providing security. No evasive or execution-bypass functionality was added in this pass.
- Validation: all 25 JavaScript files passed Node syntax checks, both builds succeeded, navigation regression test passed (101 modules).
- Browser interactions, actual self-test results, and full functionality uniqueness are not verified by these checks.
