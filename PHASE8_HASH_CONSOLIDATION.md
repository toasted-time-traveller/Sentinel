# Pass 8 — Hash identifier consolidation

- Moved the newer Hash Identifier batch interface into an expandable section of the existing Hash & HMAC module, preserving its Hashcat/John suggestions and multi-line input.
- Removed the standalone Hash Identifier module and sidebar entry. Total modules: 103.
- Corrected the misleading claim that 32-character hex strings are definitively MD5 (they may also be NTLM or other formats). A two-part 32:32 hex string is no longer automatically classified as NTLM.
- Wired length and Hashcat/John checkboxes to actually control displayed output.
- Clarified About/Verify's guide: checking hashes against the CSP embedded in the same HTML file is not independent proof of provenance. Independent SHA-256 comparison is required.
- Updated smoke-test expected module count to 103.

## Limits
Hash type inference is heuristic. Build and syntax tests do not establish that every tool works. The remaining overlapping modules need individual review, not bulk deletion.
