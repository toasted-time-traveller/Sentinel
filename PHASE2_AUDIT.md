# Sentinel — Phase 2: static button audit and targeted repairs

## Scope and verified findings
- Audited the **110 module panels** in the rebuilt development HTML.
- Found **207 non-navigation HTML buttons**: **142** have an ID referenced in at least one source JavaScript file; **65** are output **Copy** buttons with `data-copy` targets, handled centrally by `01-core.js`.
- **No duplicated HTML IDs** found.
- These are **static wiring checks**, NOT proof that 207 buttons work. A JavaScript reference may only read an element; it may not attach a click handler. Dynamic controls are not exhaustively counted.
- All **25 JavaScript source files** pass `node --check`; both release and development builds regenerate successfully.
- Chromium launches, but the environment blocks both `file://` and localhost navigation with `ERR_BLOCKED_BY_ADMINISTRATOR`. Browser execution, user interaction, API responses, and the built-in self-test **remain unverified**.

## Confirmed deceptive / incomplete behavior
- `16-redteam-recon.js`: the CT log explorer previously printed guessed subdomain names under the heading “Subdomains discovered,” without querying CT logs. Now it clearly says no records have been fetched and provides an external lookup URL.
- `16-redteam-recon.js`: WHOIS and reverse-DNS panels print offline reference text, not actual lookup results. **Not yet implemented**.
- `23-redteam-malware.js`: the YARA tester printed a generic “Result: MATCH / NO MATCH” and implied evaluation without evaluating rules. Now it clearly states no YARA rule execution has taken place.
- `23-redteam-malware.js`: the string extractor currently displays generic sample-description text rather than extracting bytes from the uploaded file. **Not yet implemented**.
- `18-redteam-network.js`: ARP spoof is explicitly a simulation, not a live network operation.
- `05-security-analysis.js`: CVSS 4.0 explicitly not implemented.

## Bugs repaired in this pass
1. DNS record selection: filtering checkboxes and then mapping by the shortened index returned the **wrong record names** when non-consecutive checkboxes were checked. Now indexes remain aligned.
2. Port reference: a Boolean precedence bug caused rows to bypass the search filter when both TCP and UDP were unchecked. Now filters apply consistently (no protocol checked = no rows).
3. CT log explorer: removed invented “discovered” subdomains.
4. YARA tester: removed misleading pretend match output.
5. Test runner: detects installed system Chromium and serves both builds over HTTP rather than assuming a Playwright browser download or local file access. This still cannot overcome this environment's browser navigation policy.

## Next priorities
- Run `python tests/smoke.py` on a machine where Chromium can access localhost; fix any actual runtime failures.
- Implement legitimate offline file analysis (e.g. string extraction) with actual file reads and tests.
- Review each module's **functional behavior**, especially features that merely generate instructions or generic prose.
- Verify the Pwned Passwords API path with known safe test vectors, request failures, privacy guarantees and response parsing in an internet-enabled test environment.
- Review duplicates at the function and feature level; the absence of duplicate HTML IDs does not establish absence of duplicate modules.

See `AUDIT_BUTTONS.csv` for a source-reference inventory. **Do not treat `source reference found` as `working`.**
