from pathlib import Path
s=(Path(__file__).resolve().parents[1]/'src/modules/16-ref.html').read_text()
assert 'NIST SP 800-61 Rev. 3 (current, April 2025)' in s
assert 'NIST SP 800-61 Rev. 2 (historical)' in s
assert 'Access denied (authentication may or may not be present)' in s
assert 'validate PE\\0\\0 at e_lfanew' in s
print('PASS: reference corrections and NIST Rev. 3 provenance')
