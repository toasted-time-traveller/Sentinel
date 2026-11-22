#!/usr/bin/env python3
"""Reproducible release checks. Browser smoke is opt-in via --browser."""
import subprocess,sys,shutil
from pathlib import Path
R=Path(__file__).resolve().parent.parent
commands=[['python3','build.py','--all'],['python3','tests/test_navigation.py'],['python3','tests/test_reference_sheet.py'],['python3','tests/test_reference_values.py'],['python3','tests/test_reference_corrections.py'],['python3','tests/test_release_consistency.py'],['python3','tests/test_guide_accuracy.py'],['python3','tests/test_button_wiring.py'],['python3','tests/test_webrtc_privacy.py'],['python3','tests/test_sandbox_text_scan.py']]
commands += [['node',f'tests/{n}'] for n in ['test_encoding_lab.js','test_byte_formatter.js','test_pwned.js','test_dns.js','test_ct.js','test_gh_parse.js','test_pe_parser.js','test_osv_validation.js']]
fail=[]
for c in commands:
 print('\n>>>',' '.join(c),flush=True)
 r=subprocess.run(c,cwd=R)
 if r.returncode:fail.append(' '.join(c))
js=sorted((R/'src/js').glob('*.js'))
for p in js:
 r=subprocess.run(['node','--check',str(p)],capture_output=True,text=True)
 if r.returncode:fail.append('syntax '+p.name);print(r.stderr)
print(f'\nJS syntax: {len(js)-sum(x.startswith("syntax ") for x in fail)}/{len(js)} passed')
if '--browser' in sys.argv:
 print('\n>>> Browser smoke test (requires accessible local HTTP server)',flush=True)
 r=subprocess.run([sys.executable,'tests/smoke.py'],cwd=R)
 if r.returncode:fail.append('browser smoke')
else:print('Browser smoke NOT RUN (use --browser on your own computer).')
print('RESULT:', 'PASS for checks run' if not fail else 'FAILED: '+', '.join(fail))
sys.exit(bool(fail))
