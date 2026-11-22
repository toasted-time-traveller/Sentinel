#!/usr/bin/env python3
"""
SENTINEL build script. Python 3.8+, standard library only.

  python3 build.py          Single-file release   -> dist/<output>.html
  python3 build.py --dev    Multi-file dev build  -> dist/dev/index.html
  python3 build.py --all    Both
  python3 build.py --clean  Remove dist/

Release build: CSS and JS are inlined and the Content-Security-Policy lists the
SHA-256 hash of every inline <script>, so no 'unsafe-inline' is ever needed for
scripts. Hashes are recomputed on every build, so you never maintain them by hand.

Dev build: CSS/JS stay as separate files (readable stack traces and line numbers
in DevTools) and the CSP uses 'self' instead of hashes. Serve it over HTTP:
    python3 -m http.server -d dist/dev 8000
"""
import argparse
import base64
import hashlib
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
DIST = ROOT / "dist"


def read(path):
    with open(path, encoding="utf-8", newline="") as f:
        return f.read()


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def ordered(subdir, ext):
    """Files in src/<subdir>, sorted by name. The NN- prefix defines the order."""
    files = sorted((SRC / subdir).glob("*" + ext))
    if not files:
        sys.exit(f"error: no {ext} files found in src/{subdir}")
    return files


def with_final_newline(text):
    return text if text.endswith("\n") else text + "\n"


def script_hash(js_text):
    # The browser hashes the exact text between <script> and </script>.
    # We emit "<script>\n" + file + "</script>", so the hashed text is "\n" + file.
    digest = hashlib.sha256(("\n" + js_text).encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


def expand_includes(text):
    return re.sub(r"\{\{include:([^}]+)\}\}",
                  lambda m: read(SRC / m.group(1)).rstrip("\n"), text)


def assemble(dev):
    page = read(SRC / "index.template.html")
    css_files, js_files = ordered("css", ".css"), ordered("js", ".js")
    mod_files = ordered("modules", ".html")

    if dev:
        styles = "\n".join(f'<link rel="stylesheet" href="css/{p.name}">' for p in css_files)
        scripts = "\n".join(f'<script src="js/{p.name}"></script>' for p in js_files)
        script_src, style_self = "'self'", " 'self'"
    else:
        css = "".join(with_final_newline(read(p)) for p in css_files)
        styles = "<style>\n" + css + "</style>"
        js_texts = [with_final_newline(read(p)) for p in js_files]
        scripts = "\n".join("<script>\n" + t + "</script>" for t in js_texts)
        script_src, style_self = " ".join(script_hash(t) for t in js_texts), ""

    modules = "\n".join(read(p).rstrip("\n") for p in mod_files)
    page = expand_includes(page)
    for key, val in (("{{SCRIPT_SRC}}", script_src), ("{{STYLE_SELF}}", style_self),
                     ("{{STYLES}}", styles), ("{{MODULES}}", modules), ("{{SCRIPTS}}", scripts)):
        page = page.replace(key, val)
    left = re.findall(r"\{\{[^}]*\}\}", page)
    if left:
        sys.exit(f"error: unresolved placeholders in template: {left}")
    return page


def build_release(cfg):
    out = DIST / cfg["output"]
    write(out, assemble(dev=False))
    print(f"release: {out.relative_to(ROOT)}  ({out.stat().st_size:,} bytes)")


def build_dev():
    out = DIST / "dev"
    if out.exists():
        shutil.rmtree(out)
    write(out / "index.html", assemble(dev=True))
    for sub, ext in (("css", ".css"), ("js", ".js")):
        for p in ordered(sub, ext):
            write(out / sub / p.name, read(p))
    print(f"dev:     {(out / 'index.html').relative_to(ROOT)}  (serve over HTTP, see --help)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--dev", action="store_true", help="multi-file dev build")
    g.add_argument("--all", action="store_true", help="release + dev")
    g.add_argument("--clean", action="store_true", help="delete dist/")
    a = ap.parse_args()
    cfg = json.loads(read(ROOT / "project.json"))
    if a.clean:
        shutil.rmtree(DIST, ignore_errors=True)
        print("cleaned dist/")
        return
    if a.dev or a.all:
        build_dev()
    if not a.dev:
        build_release(cfg)


if __name__ == "__main__":
    main()
