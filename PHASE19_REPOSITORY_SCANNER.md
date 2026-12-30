# Phase 19 — GitHub repository scanner reliability

- Validated GitHub owner/repository inputs and rejected URLs for other hosts, extra path segments, credentials, query strings and fragments.
- Encoded path segments for sampled raw file downloads.
- Rejected malformed GitHub tree responses; explicitly warned when the GitHub tree API marks its result as truncated.
- Explicitly warned when sampled files could not be downloaded, rather than implying they were scanned.
- Changed no-findings messages to avoid implying the repository is safe or comprehensively scanned.
- Added regression tests for repository input validation and warning text.

## Remaining limitations

- The scanner is sampled and pattern-based; it is not a comprehensive SAST or vulnerability assessment.
- Live GitHub/OSV requests and interactive browser behaviour have not been verified.
- The remaining 100 modules are not yet certified unique or functional.
