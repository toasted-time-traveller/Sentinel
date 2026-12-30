# Phase 16 — documentation accuracy pass

- Updated README to describe the current 101-panel hybrid toolkit rather than the original 49-module offline toolkit.
- Corrected the README explanation of About/Verify: it performs selected-file SHA-256 comparison using an externally trusted digest, not independent proof from embedded CSP hashes.
- Qualified the About/Verify self-test language: a passing subset of checks does not certify all modules.
- Added an explicit freshness/provenance warning to the Reference Sheet.
- Retained version 6.5 as declared in project.json rather than silently changing the version.

## Still outstanding

- Every Reference Sheet entry needs individual standards/source verification.
- The user guide needs a full 101-module coverage and accuracy review.
- Browser interaction and live network tests remain outstanding.
- Other modules may still duplicate functionality or contain placeholders.

No security reference facts were silently rewritten without source verification.
