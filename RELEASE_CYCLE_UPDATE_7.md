# Consolidated release cycle — checkpoint 7

## Reference Sheet improvements
- Verified the 15 IPv4 subnet cheat-sheet entries programmatically against Python's standard-library `ipaddress` calculations, checking masks, wildcards and usable-host counts (including /31 point-to-point and /32 single-host cases).
- Added `tests/test_reference_values.py` to the standard release-check runner, with no extra Python dependencies.
- Corrected the Reference Sheet search placeholder: it searches the 25 expandable detailed sections, not the three introductory static tables.
- Tidied the search handler and ensured clearing a query collapses previously opened search-result sections.

## Scope and limitations
These are deterministic checks of one reference section, **not** a fact-check of all 499 reference rows. The full semantic duplicate audit and interactive browser QA remain outstanding. No module was removed or added. Both builds and the automated release suite passed.
