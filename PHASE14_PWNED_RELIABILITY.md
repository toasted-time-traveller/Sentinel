# Repair Pass 14 — Breach lookup reliability

- Extracted Pwned Passwords range query into a testable helper (`00a-pwned-api.js`).
- Uses SHA-1 locally and sends only the first five hexadecimal hash characters to the HIBP Pwned Passwords range endpoint. Uses `Add-Padding: true` and `cache: no-store`.
- Validates response rows, rejects empty/malformed responses and HTTP errors rather than reporting a false negative.
- Disables repeated clicks while querying and prevents stale results when the input changes.
- Makes clear that not appearing in the queried corpus is **not** a guarantee of password safety.
- Added mocked API tests; no live API request was performed. Browser interactions remain unverified.

Run `node tests/test_pwned.js`, `node tests/test_encoding_lab.js`, `python3 tests/test_navigation.py`, and `python3 build.py --all`.
