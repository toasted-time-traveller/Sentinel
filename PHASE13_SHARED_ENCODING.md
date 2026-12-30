# Repair Pass 13 — Shared encoding engine

## Why
The general Encoder/Decoder and Payload Encoding Lab independently implemented Base64, hex, and URL-component transformations. This duplicated functionality and allowed inconsistent Unicode and input-validation behavior.

## Change
Added `src/js/00-text-codec.js` as the single shared implementation for these three transformations. Both existing UIs now call the same engine. The general Encoder/Decoder retains Base32, HTML and Caesar-shift options; the Payload Encoding Lab retains its focused sample-transformation workflow. No new standalone module was added.

## Notes
The shared engine strictly validates UTF-8 and rejects malformed Base64 and hex. The general decoder no longer tolerates whitespace in Base64 or hex input; users should remove whitespace first. The 1,000,000-character limit now applies to these three transformations in both UIs. This is a deliberate consistency change.

## Verification
Run `node tests/test_encoding_lab.js`, `python3 tests/test_navigation.py`, `node --check src/js/*.js` (run individually), and `python3 build.py --all`. Browser interactions remain unverified.
