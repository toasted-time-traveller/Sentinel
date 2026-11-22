#!/usr/bin/env python3
"""Source-level navigation regression test; no browser required."""
from pathlib import Path
import re
root=Path(__file__).resolve().parents[1]
modules='\n'.join(p.read_text() for p in sorted((root/'src/modules').glob('*.html')))
sidebar=(root/'src/partials/sidebar.html').read_text()
ids=re.findall(r'<section\b[^>]*\bid="(m-[^"]+)"',modules)
nav=re.findall(r'data-target="(m-[^"]+)"',sidebar)
assert len(ids)==len(set(ids)), 'Duplicate module IDs'
assert len(nav)==len(set(nav)), 'Duplicate navigation targets'
assert set(ids)==set(nav),f'Orphan modules: {set(ids)-set(nav)}; broken links: {set(nav)-set(ids)}'
assert 'm-payload-encoder' not in ids
assert 'm-enc' in ids
print(f'PASS: {len(ids)} modules, {len(nav)} matching navigation targets')
