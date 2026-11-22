from pathlib import Path
s=(Path(__file__).resolve().parent.parent/'src/js/23-redteam-malware.js').read_text()
start=s.index('function saGen(){'); end=s.index('var saCbs=',start)
fn=s[start:end]
assert 'input.match(c.re)' in fn
assert 'No selected text indicators found. This does NOT rule out evasion.' in fn
assert 'does not execute, disassemble or inspect a binary' in fn
assert 'Select at least one indicator category' in fn
assert 'Input exceeds 200,000 characters' in fn
assert 'lines.push("", "Evasion techniques:' not in fn
print('Sandbox text scanner guardrail checks passed')
