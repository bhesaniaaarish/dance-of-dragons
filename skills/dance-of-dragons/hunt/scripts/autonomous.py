#!/usr/bin/env python3
"""Dance of Dragons autonomous research layer (local source only).

Produces candidate hypotheses, source provenance and coverage accounting. It never
executes repository code, contacts networks, or labels a candidate a vulnerability.
"""
from __future__ import annotations
import argparse
import ast
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path

def _version():
 """The bundle's own version, so that this file cannot fall behind it again."""
 try: return re.search(r"(?m)^version:\s*[\"']?([\d.]+)", Path(__file__).resolve().parent.parent.parent.joinpath("SKILL.md").read_text(encoding="utf-8")).group(1)
 except (OSError, AttributeError): return "unknown"

VERSION = _version()
EXT = {
 '.py':'python', '.pyi':'python', '.js':'javascript', '.jsx':'javascript', '.mjs':'javascript', '.cjs':'javascript',
 '.ts':'typescript', '.tsx':'typescript', '.java':'java', '.kt':'kotlin', '.kts':'kotlin', '.go':'go',
 '.rs':'rust', '.c':'c', '.h':'c', '.cc':'cpp', '.cpp':'cpp', '.cxx':'cpp', '.hpp':'cpp', '.hh':'cpp',
 '.cs':'csharp', '.php':'php', '.rb':'ruby', '.swift':'swift', '.m':'objective-c', '.mm':'objective-c++',
 '.scala':'scala', '.ex':'elixir', '.exs':'elixir', '.erl':'erlang', '.hs':'haskell', '.lua':'lua',
 '.sh':'shell', '.bash':'shell', '.sql':'sql', '.yaml':'yaml', '.yml':'yaml', '.toml':'toml', '.json':'json',
 '.xml':'xml', '.html':'html', '.vue':'vue', '.svelte':'svelte', '.dart':'dart', '.pl':'perl', '.r':'r',
 '.R':'r', '.zig':'zig', '.sol':'solidity', '.v':'verilog', '.sv':'systemverilog'
}
SKIP_DIRS={'.git','.hg','.svn','node_modules','vendor','third_party','dist','build','target','.venv','venv','__pycache__','.tox'}
MAX_FILE=2_000_000
RULES=[
 ('DOD-A001','dynamic-evaluation','CWE-95','high','Dynamic evaluation primitive; trace whether untrusted input can reach it.',r'\b(?:eval|exec)\s*\('),
 ('DOD-A002','unsafe-deserialisation','CWE-502','high','Deserialisation primitive; establish whether the input is trusted and constrained.',r'\b(?:pickle\.loads?|yaml\.unsafe_load|unserialize)\s*\('),
 ('DOD-A003','shell-execution','CWE-78','high','Shell execution primitive; inspect argument provenance and shell mode.',r'\b(?:os\.system|popen|subprocess\.(?:Popen|run|call))\s*\('),
 ('DOD-A004','disabled-tls-verification','CWE-295','medium','TLS verification appears disabled; establish environment and connection scope.',r'\b(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true)\b'),
 ('DOD-A005','weak-randomness','CWE-330','medium','Non-cryptographic random API; check whether it protects secrets or tokens.',r'\b(?:Math\.random|random\.(?:random|randint|choice))\s*\('),
 ('DOD-A006','embedded-secret-candidate','CWE-798','medium','Credential-like assignment; determine whether the value is live and sensitive.',r'(?i)\b(?:api[_-]?key|secret|password|token|private[_-]?key)\b\s*[:=]\s*[\"\'][^\"\']{8,}[\"\']'),
 ('DOD-A007','unsafe-html-output','CWE-79','medium','HTML output primitive; determine whether untrusted data is encoded for its context.',r'\b(?:innerHTML|outerHTML|dangerouslySetInnerHTML)\b'),
 ('DOD-A008','path-construction','CWE-22','medium','Path construction or traversal primitive; trace input and canonicalise containment.',r'\b(?:\.\.[/\\]|join\s*\([^\n]*(?:request|params|query|input)|Path\s*\([^\n]*(?:request|params|query|input))'),
 ('DOD-A009','assertion-security-control','CWE-617','low','Assertion may be used as a security control; assertions can be disabled in some runtimes.',r'\bassert\s*\('),
 ('DOD-A010','debug-mode-candidate','CWE-489','low','Debug mode configuration; verify whether reachable in a production build.',r'(?i)\b(?:debug|development_mode)\s*[:=]\s*(?:true|1)'),
]

def digest(p):
 h=hashlib.sha256()
 with open(p,'rb') as f:
  for b in iter(lambda:f.read(131072),b''): h.update(b)
 return h.hexdigest()

def files(root):
 for base,dirs,names in os.walk(root):
  dirs[:]=sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith('.cache'))
  for n in sorted(names):
   p=os.path.join(base,n); ext=Path(n).suffix
   if ext not in EXT or os.path.islink(p): continue
   try:
    if os.path.commonpath([root,os.path.realpath(p)]) != root: continue
    if os.path.getsize(p)>MAX_FILE: continue
    yield p,os.path.relpath(p,root).replace(os.sep,'/'),EXT[ext]
   except OSError: continue

def py_hypotheses(rel, text):
 out=[]
 try: tree=ast.parse(text, filename=rel)
 except (SyntaxError,ValueError,MemoryError,RecursionError): return out
 for node in ast.walk(tree):
  if not isinstance(node,ast.Call): continue
  name=''
  if isinstance(node.func,ast.Name): name=node.func.id
  elif isinstance(node.func,ast.Attribute):
   chain=[]; cur=node.func
   while isinstance(cur,ast.Attribute): chain.append(cur.attr); cur=cur.value
   if isinstance(cur,ast.Name): chain.append(cur.id)
   name='.'.join(reversed(chain))
  if name in {'eval','exec'}: rule='DOD-A001'
  elif name in {'pickle.load','pickle.loads','yaml.unsafe_load'}: rule='DOD-A002'
  elif name in {'os.system','os.popen','subprocess.Popen','subprocess.run','subprocess.call'}: rule='DOD-A003'
  elif name in {'random.random','random.randint','random.choice'}: rule='DOD-A005'
  else: continue
  out.append((rule,getattr(node,'lineno',1),name))
 return out

def scan(root,outdir):
 root=os.path.realpath(root)
 if not os.path.isdir(root): raise ValueError('repository path is not a directory')
 rows=[]; inventory=[]; errors=[]
 for p,rel,lang in files(root):
  try: text=Path(p).read_text(encoding='utf-8',errors='replace')
  except OSError as e: errors.append({'file':rel,'error':str(e)}); continue
  sha=digest(p); inventory.append({'file':rel,'language':lang,'bytes':len(text.encode('utf-8')),'sha256':sha})
  candidates=[]
  if lang=='python': candidates.extend(py_hypotheses(rel,text))
  # Generic patterns are deliberately candidate-only and deduplicated by rule/line.
  for rid,name,cwe,sev,why,pat in RULES:
   try:
    for m in re.finditer(pat,text,re.M):
     line=text.count('\n',0,m.start())+1
     candidates.append((rid,line,m.group(0)[:120]))
   except re.error as e: errors.append({'file':rel,'error':'rule compile: '+str(e)})
  seen=set()
  lines=text.splitlines()
  for rid,line,matched in candidates:
   if (rid,line) in seen: continue
   seen.add((rid,line)); meta=next(x for x in RULES if x[0]==rid)
   rows.append({'id':hashlib.sha256(f'{sha}:{rid}:{line}'.encode()).hexdigest()[:16], 'rule_id':rid,'title':meta[1], 'cwe':meta[2], 'priority':meta[3], 'file':rel,'line':line,'language':lang,'matched':matched,'context':lines[line-1].strip()[:500] if 0<line<=len(lines) else '', 'rationale':meta[4], 'source_sha256':sha,'status':'candidate-unverified','required_validation':['trace input provenance','inspect guards and callers','construct isolated local test','attempt counterexample','record impact and affected configuration']})
 # The pattern list above only marks places. The discovery engine follows values and compares siblings.
 shas={x['file']:(x['sha256'],x['language']) for x in inventory}; seen={(x['file'],x['line'],x['cwe']) for x in rows}
 try:
  sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import engine
  r=engine.scan(root); errors.extend({'file':'','error':e} for e in r['errors'])
  for l in r['leads']:
   if l['tier'] not in 'AB' or l['file'] not in shas or (l['file'],l['line'],l['cwe']) in seen: continue
   rows.append({'id':l['id'],'rule_id':l['rule'],'title':l['rule'],'cwe':l['cwe'],'priority':'high' if l['tier']=='A' else 'medium','file':l['file'],'line':l['line'],'language':shas[l['file']][1],'matched':l['detail'][:120],'context':l['text'][:500],'rationale':l['why'],'path':l.get('trace',[]),'source_sha256':shas[l['file']][0],'status':'candidate-unverified','required_validation':['witness.py','skeptic.py','proof.py build','claim.py check']})
 except Exception as e: errors.append({'file':'','error':f'engine: {type(e).__name__}: {e}'})
 rows.sort(key=lambda x:( {'high':0,'medium':1,'low':2}[x['priority']],x['file'],x['line']))
 os.makedirs(outdir,exist_ok=True)
 manifest={'schema':'dod.autonomous.manifest.v1','version':VERSION,'repository':root,'created_unix':int(time.time()),'files_scanned':len(inventory),'candidate_count':len(rows),'languages':sorted({x['language'] for x in inventory}),'inventory':inventory,'errors':errors,'candidates':rows,'limitations':['Pattern and AST matches are leads, not confirmed vulnerabilities.','No repository code is executed.','No network activity is performed.','Unsupported languages receive inventory coverage only.','Coverage is limited to recognised source extensions and files under the size limit.']}
 path=os.path.join(outdir,'autonomous-manifest.json')
 tmp=path+'.tmp'; Path(tmp).write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n',encoding='utf-8'); os.replace(tmp,path)
 md=['# Autonomous research report','',f"Version: {VERSION}",f"Repository: `{root}`",f"Files inventoried: {len(inventory)}",f"Candidate hypotheses: {len(rows)}",'','**Interpretation:** every item below is an unverified research lead, not a vulnerability finding.','', '## Coverage','', '| Language | Files |','|---|---:|']
 for lang in manifest['languages']: md.append(f"| {lang} | {sum(1 for x in inventory if x['language']==lang)} |")
 md+=['','## Candidate hypotheses','']
 for x in rows:
  md += [f"### {x['id']} · {x['title']}",f"`{x['file']}:{x['line']}` · {x['cwe']} · {x['priority']}",f"Matched: `{x['matched']}`",x['rationale'],'','Validation required: '+', '.join(x['required_validation']),'']
 md += ['## Limitations','']+['- '+x for x in manifest['limitations']]
 Path(os.path.join(outdir,'autonomous-report.md')).write_text('\n'.join(md)+'\n',encoding='utf-8')
 return manifest

def verify(manifest_path):
 m=json.loads(Path(manifest_path).read_text(encoding='utf-8')); root=os.path.realpath(m['repository']); checks=[]
 for item in m.get('inventory',[]):
  p=os.path.realpath(os.path.join(root,item['file']))
  inside=os.path.commonpath([root,p])==root
  exists=inside and os.path.isfile(p)
  actual=digest(p) if exists else None
  checks.append({'file':item['file'],'exists':exists,'hash_matches':actual==item['sha256'] if exists else False})
 return {'schema':'dod.autonomous.verification.v1','manifest':os.path.abspath(manifest_path),'files_checked':len(checks),'integrity_pass':all(x['exists'] and x['hash_matches'] for x in checks),'checks':checks}

def selftest():
 import tempfile
 with tempfile.TemporaryDirectory(prefix='dod228-test-') as d:
  root=os.path.join(d,'repo'); os.mkdir(root)
  Path(root,'sample.py').write_text('import os, pickle, random\ndef f(x):\n    eval(x)\n    pickle.loads(x)\n    os.system("echo " + x)\n    return random.random()\n',encoding='utf-8')
  out=os.path.join(d,'out'); m=scan(root,out)
  ids={x['rule_id'] for x in m['candidates']}
  assert {'DOD-A001','DOD-A002','DOD-A003','DOD-A005'}<=ids,ids
  v=verify(os.path.join(out,'autonomous-manifest.json')); assert v['integrity_pass'],v
  Path(root,'sample.py').write_text('changed\n',encoding='utf-8')
  v=verify(os.path.join(out,'autonomous-manifest.json')); assert not v['integrity_pass']
 return {'passed':3,'failed':0,'checks':['AST and pattern candidate generation','manifest provenance verification','modified-source tamper detection']}

def main():
 p=argparse.ArgumentParser(description=__doc__); s=p.add_subparsers(dest='cmd',required=True)
 q=s.add_parser('scan'); q.add_argument('repo'); q.add_argument('--out',default='dod-autonomous')
 q=s.add_parser('verify'); q.add_argument('manifest')
 s.add_parser('selftest')
 a=p.parse_args()
 try:
  if a.cmd=='scan':
   m=scan(a.repo,a.out); print(f"inventoried {m['files_scanned']} files across {len(m['languages'])} languages; {m['candidate_count']} unverified candidates; {len(m['errors'])} read/rule errors; output: {a.out}"); return 0 if not m['errors'] else 1
  if a.cmd=='verify':
   v=verify(a.manifest); print(json.dumps(v,indent=2)); return 0 if v['integrity_pass'] else 1
  r=selftest(); print(json.dumps(r,indent=2)); return 0
 except (OSError,ValueError,KeyError,json.JSONDecodeError) as e: print(f'error: {e}',file=sys.stderr); return 2
if __name__=='__main__': sys.exit(main())
