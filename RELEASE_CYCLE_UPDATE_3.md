# Consolidated cycle — checkpoint 3: OSV lookup reliability

The GitHub repository scanner previously treated a missing, shortened, or malformed OSV.dev `querybatch` response as a clean dependency scan. It now validates that the API returns exactly one result for each requested dependency, checks each vulnerability list and ID, and explicitly reports a failed lookup instead of claiming no vulnerabilities. Empty vulnerability arrays remain valid. Added an isolated regression test and included it in the release-check runner.

This does not prove that every dependency has been discovered: repository sampling, manifest parsing and live API/browser integration still require further work. No claims of complete release certification.
