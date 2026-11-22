from pathlib import Path
s=(Path(__file__).resolve().parent.parent/'src/js/19-redteam-ad.js').read_text()
start=s.index('function adPath(){');end=s.index('\n$("ad-source")&&',start)
body=s[start:end]
assert 'NO GRAPH LOADED' in body
assert 'Shortest paths (simulated)' not in body
assert 'Finance Admins' not in body
assert 'cannot calculate shortest paths' in body
print('AD path preview no longer fabricates relationships: PASS')
