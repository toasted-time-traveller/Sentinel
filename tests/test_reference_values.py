#!/usr/bin/env python3
"""Check deterministic subnet reference facts with Python's standard library."""
from pathlib import Path
import ipaddress,re,html
root=Path(__file__).resolve().parents[1]
s=(root/'src/modules/16-ref.html').read_text(encoding='utf-8')
sections=re.findall(r'<details class="refsec">(.*?)</details>',s,re.S)
matched=[d for d in sections if 'Subnet cheat sheet' in d.split('</summary>',1)[0]]
assert len(matched)==1
rows=re.findall(r'<tbody>(.*?)</tbody>',matched[0],re.S)
assert len(rows)==1
entries=re.findall(r'<tr>(.*?)</tr>',rows[0],re.S)
assert len(entries)==15
for tr in entries:
    cells=[html.unescape(re.sub('<[^>]*>','',v)).strip() for v in re.findall(r'<td[^>]*>(.*?)</td>',tr,re.S)]
    assert len(cells)==4,cells
    prefix,mask,wildcard,hosts=cells
    n=int(prefix.strip('/'))
    net=ipaddress.IPv4Network(f'0.0.0.0/{n}')
    assert mask==str(net.netmask), (prefix,'mask',mask)
    assert wildcard==str(net.hostmask), (prefix,'wildcard',wildcard)
    expected=2**(32-n)-2 if n<=30 else (2 if n==31 else 1)
    actual=int(hosts.split()[0].replace(',',''))
    assert actual==expected,(prefix,'hosts',actual,expected)
assert 'Search the 25 detailed reference sections' in s
print('PASS: all 15 subnet rows validated (mask, wildcard, usable hosts)')
