# Consolidated release cycle — checkpoint 4

## Completed
- Replaced permissive shellcode byte conversion with strict data-only byte parsing and formatting.
- Supports contiguous or space-separated hex; optional `\\x`, `0x`, and comma syntax when the user enables the cleanup option.
- Rejects invalid hex, incomplete bytes, unsupported output formats, and oversized input instead of silently discarding characters.
- Uses chunked Base64 conversion to avoid argument-size errors.
- Added `tests/test_byte_formatter.js` to the main release-check runner.

## Validation
`python tests/run_release_checks.py` passed, including both builds, navigation/reference consistency, utility tests and all 30 JavaScript syntax checks. Interactive browser smoke and live online integrations were not tested.

## Still outstanding
Complete module-level behavioural audit; semantic duplicate review; About/Verify and individual Reference Sheet fact-check; expanded encoding lab; interactive browser QA and live API testing. This checkpoint is not a certified release.
