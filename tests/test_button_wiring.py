#!/usr/bin/env python3
"""Static wiring inventory; does not assert browser functionality."""
from pathlib import Path
from html.parser import HTMLParser
import re, sys, csv
ROOT=Path(__file__).resolve().parent.parent
class Scan(HTMLParser):
 def __init__(self): super().__init__(); self.buttons=[];self.ids=set();self.panels=[]
 def handle_starttag(self,tag,attrs):
  a=dict(attrs)
  if 'id' in a:self.ids.add(a['id'])
  if tag=='button':self.buttons.append(a)
  if tag=='section' and 'module-panel' in a.get('class','').split():self.panels.append(a.get('id',''))
js='\n'.join(p.read_text(encoding='utf8') for p in sorted((ROOT/'src/js').glob('*.js')))
rows=[];issues=[];allids=set()
for f in sorted((ROOT/'src/modules').glob('*.html')):
 p=Scan();p.feed(f.read_text(encoding='utf8'));allids.update(p.ids)
 for a in p.buttons:
  bid=a.get('id',''); copy=a.get('data-copy','')
  if copy: status='delegated-copy'
  elif bid and re.search(r'(?<![\w-])'+re.escape(bid)+r'(?![\w-])',js):status='source-reference'
  elif a.get('type')=='submit':status='form-submit-unverified'
  else:status='NO-SOURCE-REFERENCE';issues.append((f.name,bid))
  rows.append((f.name,bid,copy,status))
out=ROOT/'BUTTON_WIRING_INVENTORY.csv'
with out.open('w',newline='',encoding='utf8') as fp:
 w=csv.writer(fp);w.writerow(('module_file','button_id','copy_target','static_status'));w.writerows(rows)
print(f'{len(rows)} module buttons inspected; {len(issues)} without an identifiable source reference')
print('NOTE: a source reference is NOT proof of a working click handler.')
for issue in issues:print('CHECK:',*issue)
sys.exit(bool(issues))
