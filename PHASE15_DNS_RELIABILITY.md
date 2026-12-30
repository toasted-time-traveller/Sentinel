# Repair Pass 15 — DNS-over-HTTPS reliability

- Added a shared, testable DNS-over-HTTPS response validator (`src/js/00b-dns-api.js`).
- Single resolver checks now reject HTTP failures and malformed responses rather than displaying misleading empty results.
- Multi-resolver comparisons distinguish failures from valid empty DNS answers and only report agreement when all three resolvers succeed.
- Compared DNS response statuses as well as answer data.
- Added mocked DNS tests for valid answers, NXDOMAIN, HTTP errors and malformed responses.
- No live DNS service calls or browser interaction tests were performed. Browser CORS and availability may vary.

Run `node tests/test_dns.js`, `node tests/test_pwned.js`, `node tests/test_encoding_lab.js`, `python3 tests/test_navigation.py`, and `python3 build.py --all`.
