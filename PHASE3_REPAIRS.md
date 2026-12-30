# Sentinel — Phase 3: verified local binary analysis

## Implemented
- String Extractor now reads actual selected file bytes locally and extracts printable ASCII and UTF-16LE strings, including odd-byte UTF-16LE offsets. Minimum length, offsets and hex display are supported. Output capped at 2,000 matches; files capped at 20 MiB.
- Entropy Analyzer now calculates Shannon entropy on actual file or validated pasted hex bytes, with configurable byte windows and optional high-entropy flags. Output capped at 512 windows; files capped at 20 MiB.
- Existing output Copy buttons are preserved when results are updated.
- Neither tool uploads input data or makes a network request.

## Validation and limitations
- Node syntax check and both builds pass. Browser UI execution remains unverified due to sandbox navigation restrictions.
- Entropy does not identify PE sections and is not a malware verdict.
- Other modules (including PE analyzer and sandbox evasion checker) still contain descriptive placeholders; not represented as fixed.
- Duplicate-module consolidation and About/Verify updates are deliberately deferred pending feature-level audit.
