#!/usr/bin/env python3
"""Offline structural regression tests for category navigation and generated releases."""
from pathlib import Path
import re, sys, html
root = Path(__file__).resolve().parents[1]
sidebar = (root/'src/partials/sidebar.html').read_text()
modules = list((root/'src/modules').glob('*.html'))
sections = re.findall(r'<details\b[^>]*class="[^"]*nav-category[^"]*"[^>]*>(.*?)</details>',sidebar,re.S)
assert sections, 'No collapsible sidebar categories found'
counts=[]
for i,section in enumerate(sections,1):
    m = re.search(r'class="nav-category-count"[^>]*>(\d+)</span>',section)
    assert m, f'Category {i} missing count'
    actual = len(re.findall(r'class="nav-btn(?: [^"]*)?"',section))
    assert int(m.group(1)) == actual, f'Category {i}: label {m.group(1)}, actual {actual}'
    assert actual, f'Empty category {i}'
    counts.append(actual)
assert sum(counts) == len(modules), f'Categories total {sum(counts)}, modules {len(modules)}'
release = root/'dist/SENTINEL-v6_5-Security-Toolkit.html'
dev = root/'dist/dev/index.html'
for p in (release,dev):
    assert p.exists(), f'Missing built file: {p}'
    contents=p.read_text()
    actual=len(re.findall(r'<section\b[^>]*class="module-panel"',contents))
    assert actual==len(modules), f'{p.name}: {actual} panels, source {len(modules)}'
    assert '{{' not in contents, f'Unresolved placeholder in {p}'
print(f'PASS: {len(sections)} categories, {sum(counts)} tools; release and dev panels match source')
