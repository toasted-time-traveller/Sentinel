# Pass 6 — navigation and functionality-overlap review

## Implemented
- Replaced the endless horizontal tool strip with collapsible categories.
- Each category exposes its tools on demand, with a bounded vertical list.
- Keyboard-operable native details/summary; selecting a module expands its category.
- Updated About/Verify introduction, navigation guide and dynamic counts.
- Kept all existing module IDs and handler wiring intact.

## Functional duplicates — further investigation required
These are **potential overlaps, not confirmed duplicates**. They must be compared at handler/output level before deleting:
- `Hash & HMAC` hash-type identification vs `Hash Identifier`.
- `Dockerfile / K8s Linter` vs `Dockerfile Linter` and `Kubernetes Audit`.
- `Terraform / IAM Linter` vs `IAM Policy Analyzer`.
- `DNS + Multi-Resolv` vs `WHOIS / DNS Deep-Dive`.
- `TLS Cert Decoder` vs `Cert Chain / Pins` (different certificate tasks may justify both).
- `Encode / Decode` vs `Payload Encoder` (could be different workflows).
- `Secret Scanner` vs `Source Code Scanner` (scope may differ).

No further modules were removed in this pass: overlapping names alone do not establish duplicate functionality.

## Verification limits
Static syntax and builds are checkable. A successful build does not prove tool correctness. Browser and API integration tests remain outstanding.
