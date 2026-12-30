# Pass 9 — DNS functionality consolidation

Removed **WHOIS / DNS Deep-Dive** as a standalone module, its navigation entry and associated handlers. The module did not perform DNS, WHOIS or reverse DNS queries: it printed instructions/placeholders. Its zone-file drop target had no processing handler.

Retained the existing **DNS + Multi-Resolver + CT** module (real DoH and CT functionality) and the existing RDAP lookup for domain registration information. No fake WHOIS or PTR results were migrated.

Corrected misleading About/Verify claims implying the NETWORK badges and documented network tools are an exhaustive guarantee.

Expected module count: **102**.

Remaining overlaps: encoding tools and separate CT log explorer require further functionality review. No claim is made that all functional duplicates are eliminated. Browser-level interactive checks remain outstanding.
