# Phase 5 — credential checker duplicate cleanup

## Removed
- `src/modules/143-breach-check.html` (the newer Breached Credential Checker panel).
- Its sidebar navigation entry.
- The `bcGen` event handlers and misleading pseudo-SHA-1 logic from `src/js/25-redteam-passwords.js`.

The removed checker **never checked an online database**, did not implement SHA-1, and could display a reassuring status without checking anything. Its local breach list upload was not read.

## Preserved and improved
- `m-pwstr` / Strength + Pwned retains the real HIBP Pwned Passwords range lookup.
- The HIBP client now rejects non-2xx HTTP responses rather than interpreting error bodies as a clean password result.
- No network lookup was performed in this environment; live API behavior remains to be verified.

## Validation
- Expected navigation and module count updated to 107.
- JavaScript syntax and both builds checked. Browser interaction tests remain pending.

## Deferred
- Other overlapping tools have distinct capabilities; do not remove without comparing actual handlers and UI.
- About/Verify page, README and comprehensive button-by-button tests remain separate tasks.
