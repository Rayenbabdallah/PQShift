"""Summarizes scripts/corpus.sh results as the Markdown table in docs/evaluation.md.

Usage: python scripts/corpus_table.py <root>/results/<tag>
"""
import json, os, sys, collections
root = sys.argv[1]
def rd(d, f):
    try: return open(os.path.join(d, f), encoding='utf-8').read()
    except OSError: return ''
def js(d, f):
    try: return json.loads(rd(d, f))
    except Exception: return None
rows=[]; tot=collections.Counter(); rules=collections.Counter(); sinks=collections.Counter()
for name in sorted(os.listdir(root)):
    d=os.path.join(root,name)
    if not os.path.isdir(d) or not os.path.exists(os.path.join(d,'plan.json')): continue
    t={l.split()[0]:(int(l.split()[1]),int(l.split()[2])) for l in rd(d,'timing').splitlines() if l.strip()}
    s=js(d,'scan.json') or {}; i=js(d,'impact.json') or {}; p=js(d,'plan.json') or {}
    fs=s.get('findings') or []
    sev=collections.Counter(f['severity'] for f in fs)
    ops=[f for f in fs if f['kind']!='type']
    for f in fs: rules[f['ruleId']]+=1
    imps=i.get('impacts') or []
    for x in imps: sinks[x['ruleId']]+=1
    diff=rd(d,'fix.diff'); files=sum(1 for l in diff.splitlines() if l.startswith('+++ '))
    hunks=sum(1 for l in diff.splitlines() if l.startswith('@@'))
    fc=rd(d,'fixcheck').split(); fc0=rd(d,'fixcheck0').split()
    fixck=''
    if fc:
        kv=dict(zip(fc[::2],fc[1::2])); kv0=dict(zip(fc0[::2],fc0[1::2]))
        fixck=f"build {'ok' if kv.get('build')=='0' else 'FAIL'} (before {'ok' if kv0.get('prebuild')=='0' else 'fail'}), vet {'ok' if kv.get('vet')=='0' else 'FAIL'} (before {'ok' if kv0.get('prevet')=='0' else 'fail'}), rerun diff {kv.get('refix')} B"
    items=p.get('items') or []
    eff=collections.Counter(it.get('effort') for it in items)
    loaderr=bool(rd(d,'scan.err').strip()) and 'warning' in rd(d,'scan.err')
    commit=rd(d,'commit').strip()[:7]
    r=dict(name=name.replace('_','/',1),commit=commit,pkgs=int(rd(d,'packages') or 0),scan=t.get('scan',(0,0))[1],impact=t.get('impact',(0,0))[1],plan=t.get('plan',(0,0))[1],
           n=len(fs),high=sev['high'],med=sev['medium'],low=sev['low'],info=sev['info'],sup=len(s.get('suppressed') or []),
           sources=i.get('sources'),imps=len(imps),items=len(items),eff=' '.join(f'{k}{v}' for k,v in sorted(eff.items())),
           rewrites=hunks,files=files,fixck=fixck,loaderr=loaderr)
    rows.append(r)
    for k in ('pkgs','n','high','med','low','info','imps','items','rewrites'): tot[k]+=r[k]
print('| Project | Commit | Pkgs | Findings | High | Med | Low | Info | Impacts | Plan items | Fix hunks | scan s |')
print('|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|')
for r in rows:
    print(f"| {r['name']} | `{r['commit']}` | {r['pkgs']} | {r['n']} | {r['high']} | {r['med']} | {r['low']} | {r['info']} | {r['imps']} | {r['items']} | {r['rewrites']} | {r['scan']/1000:.1f} |")
print(f"| **Total** | | {tot['pkgs']} | {tot['n']} | {tot['high']} | {tot['med']} | {tot['low']} | {tot['info']} | {tot['imps']} | {tot['items']} | {tot['rewrites']} | |")
print()
for r in rows:
    if r['fixck'] or r['loaderr']: print(r['name'], '| fix:', r['fixck'], '| load warnings' if r['loaderr'] else '')
print('rules', rules.most_common(40))
print('sinks', dict(sinks))
