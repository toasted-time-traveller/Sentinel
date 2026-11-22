#!/usr/bin/env python3
"""Guard against false assurances in the browser-only WebRTC diagnostic."""
from pathlib import Path
p = Path(__file__).resolve().parents[1] / 'src/js/03-network-headers-dns-cipher.js'
s = p.read_text(encoding='utf-8')
assert '✓ No leak' not in s, 'Do not claim that an empty ICE result proves no leak'
assert 'Inconclusive: WebRTC test failed' in s
assert 'does not prove no WebRTC leak' in s
assert 'rtcStatus="failed"' in s
print('PASS: WebRTC diagnostics do not claim leak-free status on empty/failed probes')
