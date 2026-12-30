# Phase 18 — Certificate transparency consolidation

- Removed the standalone **Certificate Transparency Explorer** module, whose handler only printed a link and never fetched or parsed records. Its offline JSON field and filter checkboxes were non-functional, so no working feature was removed.
- Kept the existing **DNS + Multi-Resolver + CT** certificate-transparency tab and replaced its inline fetch logic with a reusable, tested helper.
- Added input validation, HTTP and JSON response checks, and exact domain-suffix filtering (excluding lookalike suffixes and unrelated names).
- Normalized wildcard certificate names for display, deduplicated and sorted results, and clarified that CT data is historical.
- Added mocked CT tests for success, unrelated names, HTTP errors, malformed data and invalid JSON.

## Limitations

- The crt.sh service may be unavailable, rate-limited or blocked by CORS. No live API call or browser interaction test was performed.
- The remaining 100 modules have **not** been certified functionally unique or fully working.
- This does not independently validate certificate ownership, validity, expiration or live DNS.
