# Phase 4 — conservative duplicate consolidation

## Removed: 2 duplicate panels

- `m-email-header`: newer analyzer only prints generic guidance and counts Received lines; retained `m-mail` which actually parses headers and authentication-results. Removed duplicate sidebar entry and its JavaScript handler.
- `m-passphrase`: newer generator uses insecure `Math.random()` and a 30-word list; retained `m-pass` which uses cryptographic randomness via `ri()`. Removed duplicate sidebar entry and its JavaScript handler.

## Deferred overlaps (not safe to delete blindly)

- `m-container` vs `m-k8s-audit` / `m-dockerfile-linter`: broad scanner versus specialist UIs.
- `m-iac` vs `m-iam-analyzer`: broad infrastructure scan versus IAM-specific analysis.
- `m-hash` vs `m-hash-identifier`: hashing and format identification are separate workflows.
- `m-pwstr` vs `m-breach-check`: related credential checks; newer `m-breach-check` currently **does not actually query HIBP and does not compute SHA-1**. Its status output is misleading and must not be trusted. Older `m-pwstr` has a real HIBP implementation.
- `m-dns` vs `m-whois-dns` / `m-ct-logs`: related but different data sources.
- `m-bin` vs `m-pe-analyzer`: generic versus PE-specific inspection.

## UI correction

Reduced incorrect NETWORK badges on reference and local-only modules. A badge denotes an expected network-capable code path, not a verified successful connection. `m-breach-check` is deliberately not badged because its implementation is not real.

## Validation

Node syntax checks, both builds, and static panel/sidebar target assertions passed. Full browser UI testing is still outstanding.
