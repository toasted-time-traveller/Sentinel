# Pass 7 — functional duplicate removal (source-level comparison)

## Confirmed and removed

Three newer tools were not genuine scanners. Their handlers generated findings from **checkbox selections** rather than examining supplied policy, Dockerfile or Kubernetes content. The older tools already perform content-based pattern checks:

| Removed newer tool | Retained working baseline | Evidence |
|---|---|---|
| IAM Policy Analyzer (`m-iam-analyzer`) | Terraform / Cloud IAM Linter (`m-iac`) | `iamGen()` emitted wildcard/privilege findings when corresponding checkboxes were ticked, even if the policy contained no such issue. `iacScan()` examines input text. |
| Kubernetes Audit (`m-k8s-audit`) | Dockerfile / Kubernetes Linter (`m-container`) | `k8sGen()` used checkboxes to trigger fixed warnings and did not parse the uploaded file. `ctrScan()` examines pasted manifest text. |
| Dockerfile Linter (`m-dockerfile-linter`) | Dockerfile / Kubernetes Linter (`m-container`) | `dfGen()` emitted findings based on checkboxes rather than Dockerfile contents. `ctrScan()` examines pasted Dockerfile text. |

Removed the three HTML panels, their sidebar entries and corresponding JavaScript handlers. Cloud SSRF Helper and other unrelated cloud tools remain intact.

## Still to review — not deleted without proof

- Hash & HMAC vs Hash Identifier: both identify hash shapes, but the newer tool adds Hashcat/John format suggestions and multi-line identification. It is not yet safe to remove without transferring those features.
- Encode / Decode vs Payload Encoder: encoding overlaps, but modes and workflows differ.
- DNS + Multi-Resolv vs WHOIS / DNS Deep-Dive: record lookups overlap; the latter includes zone-file parsing and other workflows.
- Secret Scanner vs Source Code Scanner: one identifies secrets, the other patterns of vulnerable code.

## Verification and limitations

Static navigation and syntax checks, plus release/dev builds, are reproducible. Browser interaction testing and live API testing remain outstanding. The retained scanners are heuristic pattern matchers, not full policy engines. This pass does not claim that all remaining modules are functionally unique or fully working.
