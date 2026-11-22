# SENTINEL — hybrid security / DevSecOps toolkit (v6.5 project version)

101 module panels in the current repaired build; local and network-assisted features. No application server is required for the single-file release, but online features require network access. This repository is the source for the single-file
release `dist/SENTINEL-v6_5-Security-Toolkit.html` — open that file in any modern browser.

## Quick start

```
python3 build.py            # single-file release  -> dist/SENTINEL-v6_5-Security-Toolkit.html
python3 build.py --dev      # multi-file dev build -> dist/dev/  (serve over HTTP)
python3 -m http.server -d dist/dev 8000     # then open http://localhost:8000
python3 build.py --clean    # remove dist/
```

Python 3.8+ and the standard library only. Node is not required.

## Layout

```
build.py                 build script (assembles src/ into dist/)
project.json             name, version, release filename
src/
  index.template.html    page skeleton: <head>, CSP, wrappers, placeholders
  partials/              overlays (toast/palette), header, sidebar/nav, footer
  modules/NN-<id>.html   one or more module panels per source file, in page order
  css/NN-*.css           stylesheet, split in cascade order
  js/NN-*.js             scripts, split in load order (see docs/ARCHITECTURE.md)
tests/smoke.py           headless-browser smoke test (optional, needs Playwright)
docs/ARCHITECTURE.md     how the pieces fit together; how to add a module
dist/                    build output (release file included for convenience)
```

Files in `css/`, `js/` and `modules/` are concatenated **in filename order** — keep the
`NN-` prefixes when adding or renaming.

## Release vs dev build

| | Release | Dev |
|---|---|---|
| Output | one self-contained `.html` | `index.html` + `css/` + `js/` |
| Scripts | inline, allowed by SHA-256 hash in the CSP | external, CSP `'self'` |
| Opens from | `file://` (double-click) | needs `http://` (local server) |
| About → Verify | file SHA-256 comparison with independently obtained digest | same file SHA-256 comparison |

Script hashes are recomputed on every build, so nothing is maintained by hand. Never add
`'unsafe-inline'` for scripts; the hash-only CSP is a deliberate property of the tool.

## Testing

```
pip install playwright && playwright install chromium     # one-time, optional
python3 tests/smoke.py
```

Builds both variants, loads each in headless Chromium with the CSP enforced, checks that all
101 modules render with no console errors, and attempts the app's **Run self-test**
(RFC/NIST vectors, CVSS reference vectors, Cryptopals, APK manifest). Exits non-zero on failure.

## Releasing a new version

1. Edit files under `src/`.
2. Bump `version` and `output` in `project.json`, plus the title in `src/index.template.html`
   and the version text in `src/partials/header.html`.
3. Update the in-app guide (`src/modules/40-about.html`) and Reference Sheet (`src/modules/16-ref.html`) where relevant. These pages are not automatically kept in sync.
4. `python3 tests/smoke.py`, then commit `dist/<output>.html` if you track releases.

## Verification limitations

A successful build, syntax check, navigation check or self-test does not establish that every module is correct. Online API behaviour and browser interactions require separate testing. The Reference Sheet is a quick reference, not a live standards database; verify critical entries independently. The project version remains 6.5 until a release/versioning decision is made.
