# Architecture

## Build model
`build.py` reads `src/index.template.html` and fills five placeholders:
`{{STYLES}}`, `{{MODULES}}`, `{{SCRIPTS}}`, `{{SCRIPT_SRC}}` (CSP script sources) and
`{{STYLE_SELF}}`; `{{include:partials/x.html}}` pulls in the fixed page chrome.
Release mode inlines CSS/JS and writes a SHA-256 for each script into the CSP; dev mode emits
`<link>`/`<script src>` and uses `'self'`.

## Script contract
Each `js/NN-*.js` is its own `(function(){"use strict"; ... })();` IIFE. They do not share a
module system: `01-core.js` defines the shared helpers on `window` and later files read them
at the top (`var $=window._$, esc=window._esc, toast=window._toast ...`). Shared globals include
`_$ _enc _dec _b2h _fmtDur _esc _toast _showMod _COMMON _derParse _oidStr _cvss _secPat _defang
_refang _hotp _pin _peel _smart _hack _pipeSet _sastScan _sastRender _apkReport _axml _icoCount`.
**Load order matters**: a file can only use globals defined by files before it.

## JS files (what each mainly contains)
| File | Mainly |
|---|---|
| 01-core | shared helpers, theme, Ctrl-K palette, navigation, export/clear |
| 02-hash-vault-passwords-regex | hashing, encode/decode, vault, password generator/strength, UUID, regex, subnet |
| 03-network-headers-dns-cipher | DNS, headers/CSP/CORS, HTTP, cipher tools, TLS, privacy checks |
| 04-web-analyzer-hex-keys-ipv6 | web analyzer, hex, magic bytes, EC, key tools, IPv6, JWT |
| 05-security-analysis | CVSS 3.1, secret scanner, IOC, mail headers, SPF/DKIM/DMARC, TOTP/HOTP, URL, report |
| 06-cert-chain | certificate chain (DER/ASN.1) |
| 07-logs-rdap-cidr-binary-passphrase | log analyzer, RDAP/CVE, CIDR/VLSM, ELF/PE, passphrase |
| 08-icons | offline SVG icon set |
| 09-network-guard-deobfuscator-about | Network Guard, Deobfuscator, Smart Paste, About/Verify, hacker mode |
| 10-reference-search | reference-table filter |
| 11-pipeline-and-file-metadata | pipeline builder, file metadata, APK/AXML |
| 12-shell-indicator-scanner | defensive shell/C2 indicator scanner |
| 13-source-and-repo-scanner | SAST-lite, GitHub repo scanner (OSV, CI checks) |
| 14-self-test | the "Run self-test" harness |
| 15-key-docker-iac-diff | SSH/PGP key inspector, Dockerfile/K8s linter, Terraform/IAM linter, diff |

## Adding a module
1. Add `src/modules/NN-<id>.html` containing a `<section class="module-panel" id="m-<id>" style="display:none;">`.
2. Add a nav button (`data-target="m-<id>"`) in `src/partials/sidebar.html`.
3. Put its logic in a new `js/NN-<name>.js` IIFE placed after the helpers it needs
   (or extend an existing file); register for the palette as the existing modules do.
4. Update the in-app guide (`modules/40-about.html`) and the module count in the header.
5. Run `python3 tests/smoke.py`.

## Constraints to preserve
- Strict CSP: no inline event handlers, no `eval`, no `unsafe-inline` scripts.
- Network use stays opt-in and visible (modules that can make requests are marked; Network Guard logs them).
- Offline-first: everything must work from a single file with no network.
