#!/usr/bin/env python3
"""Guardrails for security-relevant claims in the user guide."""
from pathlib import Path
s=(Path(__file__).resolve().parent.parent/'src/modules/40-about.html').read_text()
for phrase in ['Payload Encoding Lab','decoding reverses the order','not encryption','other secrets (tokens, passwords, API keys','not a guarantee that browser history']:
 assert phrase in s, f'Guide missing: {phrase}'
assert 'Private keys are automatically replaced' not in s
print('Guide accuracy checks passed')
