"""Scores the tools for unused packages.
score.py <tuning|held-out> <raw dir> <evidence.json> <judged.json> <packgo name>[,<another>] [-v]
Only projects whose packages could be installed and that every tool answered on. Truth per (project, package.json, package);
the rules know nothing of PackGO's code, rule names in brackets:
  used    [import] a file of this package imports it, and Knip or PackGO think that file is in use
          [script] a script runs one of its commands
          [config] a settings file or a style sheet of this package names it as a string
          [peer]   a package that is itself used needs it (not optional)
          [types]  types of a package that the code imports and that has none of its own
  files   [files]  only files import it that both Knip and PackGO say nobody uses
  unused  [no]     nothing outside of manifests, lock files and documentation names it, and none of the above
  judged by hand, with the reason, where the rules say nothing: judged.json {key: [truth, reason]}
"""
import json,sys,os,re,collections,hashlib
import flagged
S,RAW,EV,JU,PG=sys.argv[1:6]; V='-v' in sys.argv; PG=PG.split(',')
OUT={'abhishek3008_requestly-free-version':'its archive leaves out the source code (export-ignore)'}
E=json.load(open(EV,encoding='utf8')); J=json.load(open(JU,encoding='utf8')) if os.path.exists(JU) else {}
bad={}; F=flagged.collect(S,RAW,bad)
OTHER=['knip','depcheck','fallow']
names=[r['name'] for r in flagged.rows(S)]
INST={l.split()[0]:l.split()[1] for l in open(RAW+'/install.txt')}
ok=[n for n in names if n not in OUT and INST.get(n)=='0' and not any(n in bad.get(t,[]) for t in OTHER+PG)]
F={k:v for k,v in F.items() if k[0] in ok}
# At most 25 per project (plus what the maintainers removed), in the order of a
# hash, so that one large monorepo does not decide the result.
ALL=F; F={}; per=collections.Counter()
for k in sorted(ALL,key=lambda k: hashlib.sha1('|'.join(k).encode()).hexdigest()):
    if 'maintainer' in ALL[k]: F[k]=ALL[k]
    elif any(not t.startswith('packgo') or t in PG for t in ALL[k]) and per[k[0]]<25: F[k]=ALL[k]; per[k[0]]+=1
knipfiles={n:{f['name'] for i in (flagged.load(f'{RAW}/knip/{n}.json') or {'issues':[]})['issues'] for f in i.get('files',[])} for n in ok}
idle={}
for n in ok:
    for f in flagged.load(f'{RAW}/{PG[-1]}/{n}.json')['findings']:
        if f['rule_id']=='hygiene.unused-files': idle.setdefault(n,set()).update(p['file'] for p in f.get('places',[]))
DOC=re.compile(r'(?i)\.(md|mdx|txt|rst)$|licen[cs]e|notice|changelog')
SHORT=re.compile(r'(eslint|stylelint|babel|commitlint|prettier|postcss|semantic-release|remark|rehype|grunt|gulp|karma|jest|vitest|rollup|vite|tsconfig|preset|plugin|config|adapter|loader)')
COMMENT=re.compile(r'\s*(//|\*|/\*|#|<!--)')
CONF=re.compile(r'(?i)(^|/)(\.[a-z-]+rc(\.\w+)?|[\w.-]*(config|conf)[\w.-]*\.(js|cjs|mjs|ts|cts|mts|json)|(tsconfig|angular|nest-cli|app|components|vercel|babel|project)[\w.-]*\.json)$')
def hits(k): return [x for x in E.get('|'.join(k),{}).get('hits',[]) if not DOC.search(x[0]) and not re.match(r'"@types/',x[2])]
def own(k,h): return [x for x in h if x[3]==k[1]]
def imports(k,h):
    n=re.escape(k[2]); return [x for x in h if re.search(r'''(from|require\(|require\.resolve\(|import\(|import|@import|@plugin|@use)\s*['"]'''+n+r'''(/[^'"]*)?['"]''',x[2]) and not COMMENT.match(x[2])]
memo={}
def truth(k,why=False):
    if k not in memo: memo[k]=('open','loop'); memo[k]=judge(k)
    return memo[k] if why else memo[k][0]
def judge(k):
    s='|'.join(k)
    if s in J: return J[s][0],'hand: '+J[s][1]
    v=E.get(s)
    if v is None: return None,''
    h=own(k,hits(k)); im=imports(k,h); n=k[2]
    if any(re.match(r'[\w:.@/-]+: ',b) and not re.match(r'(package\.json|.*\.(ya?ml|sh)|\.husky.*|Makefile|Dockerfile.*): ',b) for b in v['bins']): return 'used','script'
    live=[x for x in im if not (x[0] in knipfiles[k[0]] and x[0] in idle.get(k[0],()))]
    if any(x[0] not in knipfiles[k[0]] for x in live): return 'used','import'
    if live: return None,'only in files that Knip alone calls unused'
    if any(CONF.search(x[0]) and re.search(r'''['"]'''+re.escape(n)+r'''(/[^'"]*)?['"]''',x[2]) and not COMMENT.match(x[2]) for x in h): return 'used','config'
    for p in v['peer_of']:
        if p.endswith(' (optional)'): continue
        q=(k[0],k[1],p); t=truth(q) if q in ALL else 'used'
        if t=='used': return 'used','peer of '+p
        if t is None or t=='open': return None,'peer of '+p
    if im: return 'files','files'
    if n.startswith('@types/'):
        if v['types_owners'] and k[1] in v['types_owners'] and not v['base_has_types']: return 'used','types'
        if v['types_used'] or v['types_for'] in ('node','jest','mocha','jasmine','react','react-dom','bun','chrome','google.maps','gtag.js'): return None,'types'
    if v['bins']: return None,'command elsewhere'
    if SHORT.search(n): return None,'may be named in short'
    if not hits(k) and not [p for p in v['peer_of'] if p.endswith(' (optional)')]: return 'unused','no'
    return None,''
def level(t,k): return F[k].get(t)
if __name__=='__main__':
    todo=[k for k in F if truth(k) is None]
    print(len(ok),'projects;',len(ALL),'items flagged or removed,',len(F),'looked at;',len(todo),'not judged yet;',dict(collections.Counter(truth(k,True)[1].split(':')[0].split(' of ')[0] for k in F)))
    json.dump({'|'.join(k):{'why':truth(k,True)[1],'by':F[k],**{x:E.get('|'.join(k),{}).get(x) for x in ('bins','peer_of','types_used','types_owners','base_has_types','hits')}} for k in todo},open(RAW+'.todo.json','w',encoding='utf8'),indent=1,ensure_ascii=False)
    json.dump({'|'.join(k):truth(k,True) for k in F},open(RAW+'.labels.json','w',encoding='utf8'),indent=0,ensure_ascii=False)
    lab={k for k,v in F.items() if 'maintainer' in v and truth(k) in ('unused','files')}
    def line(t,lv):
        got={k for k in F if level(t,k) in lv}; c=collections.Counter(truth(k) for k in got); right=c['unused']+c['files']; wrong=c['used']
        print(f'{t:11} {"+".join(lv):24} says {len(got):4}: right {right:4} (of these only in unused files {c["files"]:3}), wrong {wrong:3}, open {c["open"]+c[None]:3} | right {right/max(1,right+wrong):6.1%} | maintainers {len(got&lab)}/{len(lab)}')
    for t in OTHER: line(t,('unused',))
    for t in PG:
        for lv in (('confirmed',),('likely',),('confirmed','likely','idle'),('review',),('unclear',)): line(t,lv)
    if V:
        g={k for k,v in F.items() if v.get(PG[-1]) in ('confirmed','likely','idle')}
        print('WRONG'); 
        for k in sorted(g):
            if truth(k)=='used': print('  ','|'.join(k),{a:b[:4] for a,b in F[k].items() if a not in PG[:-1]},truth(k,True)[1])
        print('SILENT OR UNSURE, BUT UNUSED')
        for k in sorted(F):
            if truth(k) in ('unused','files') and k not in g: print('  ','|'.join(k),truth(k),{a:b[:4] for a,b in F[k].items() if a not in PG[:-1]})
