#!/usr/bin/env python3
"""Reference Sheet and About/Verify structural regression checks."""
from pathlib import Path
from html import unescape
import re
ROOT = Path(__file__).resolve().parents[1]
ref = (ROOT/'src/modules/16-ref.html').read_text(encoding='utf-8')
about = (ROOT/'src/modules/40-about.html').read_text(encoding='utf-8')
blocks = re.findall(r'<details class="refsec">(.*?)</details>', ref, re.S)
assert len(blocks) == 25, f'Expected 25 reference sections, found {len(blocks)}'
total = 0
for block in blocks:
    label = re.search(r'<span class="refn">(\d+) rows</span>', block)
    assert label, 'Missing reference row count label'
    actual = len(re.findall(r'<tr>', block)) - 1 # table header
    assert actual == int(label.group(1)), f'Row label {label.group(1)} != {actual}'
    total += actual
assert 'Trusted SHA-256' in about and 'id="ab-verify"' in about
assert 'id="st-btn"' in about and 'id="m-about"' in about
assert 'not a verified manual for every module' in about
assert 'IANA port assignments' in ref and 'MITRE ATT&amp;CK' in ref
print(f'PASS: {len(blocks)} reference sections, {total} table rows; About/Verify checks')
