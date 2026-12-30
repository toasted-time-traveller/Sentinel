# Pass 10 — Encoding consolidation

## Change
Removed the newer **Payload Encoder** module, its navigation entry and its JavaScript event handlers. The established **Encoder / Decoder** module remains available for Base64, Base32, hex, URL, HTML and Caesar/ROT13 transformations.

## Rationale
The newer module repeated Base64, hex, URL and ROT13, while its Unicode option had no implementation, its PowerShell compression option produced a string rather than compressing data, and its XOR mode failed with an empty key. Its hex/Base64 routines were also not Unicode-safe. Keeping it would perpetuate misleading or defective functionality.

## Scope and limitations
The removed module's standalone XOR and CharCode modes were not migrated. These are not currently offered as equivalent options in the retained Encoder / Decoder. This is an intentional feature reduction pending a separately specified and tested implementation, not a claim of perfect parity. Other encoding/decoding capabilities in the Pipeline Builder and specialist modules are not assumed duplicates without comparing their use cases.

## Validation
Run `python3 build.py --all`, `node --check src/js/*.js` (individually) and `python3 tests/test_navigation.py`. Browser-level verification remains necessary.
