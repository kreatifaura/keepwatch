import json, re, ipaddress, subprocess, time, os
from pathlib import Path
import threat_intelligence_collector
ROOT=Path('/var/lib/keepwatch-ssh-collector'); OUT=Path('/var/lib/keepwatch-ssh-feed/feed.json')
MAX=5000

def parse(row):
    msg=row.get('MESSAGE','');
    if not isinstance(msg,str): return None
    m=re.search(r'(?:from |user \S+ )([0-9a-fA-F:.]+) port (\d+)',msg)
    if not m: return None
    try: ip=str(ipaddress.ip_address(m[1]))
    except ValueError: return None
    kind='success' if msg.startswith('Accepted ') else 'failure' if msg.startswith(('Failed ','Invalid user ')) else 'preauth' if '[preauth]' in msg and ('closed' in msg or 'Disconnected' in msg) else None
    if not kind: return None
    return {'id':row['__CURSOR'],'time':int(row['__REALTIME_TIMESTAMP'])/1e6,'ip':ip,'kind':kind,'connection':ip+':'+m[2]+':'+str(row.get('_PID','')),'root':bool(re.search(r'\bfor (?:invalid user )?root\b',msg))}

def save(path,data,mode=0o600):
    tmp=path.with_suffix('.tmp'); fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,mode)
    with os.fdopen(fd,'w') as f: json.dump(data,f); f.flush(); os.fsync(f.fileno())
    os.replace(tmp,path)

def main():
    p=ROOT/'state.json'; old=json.loads(p.read_text()) if p.exists() else {}; now=time.time(); boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(); gap=old.get('gap',0)
    args=['journalctl','-u','sshd.service','-b','-o','json','--no-pager','--output-fields=MESSAGE,_PID','--quiet','--lines=5001']
    if old.get('boot')==boot and old.get('cursor'): args+=['--after-cursor',old['cursor']]
    else:
        args+=['--since','@'+str(int(now-120))]; gap+=int(bool(old))
    r=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=15)
    if r.returncode:
        if old.get('cursor'): old.pop('cursor'); old['gap']=gap+1; save(p,old)
        raise RuntimeError('journal read failed')
    rows=[json.loads(x) for x in r.stdout.splitlines()];
    if len(rows)>=5001: gap+=1
    events=[e for e in old.get('events',[]) if e['time']>=now-7200]
    events.extend(e for row in rows if (e:=parse(row)) is not None)
    events=list({e['id']:e for e in events}.values())
    if len(events)>MAX: gap+=1; events=events[-MAX:]
    state={'boot':boot,'cursor':rows[-1]['__CURSOR'] if rows else old.get('cursor') if old.get('boot')==boot else None,'events':events,'gap':gap,'updated':now}
    feed={k:state[k] for k in ('events','gap','updated')}
    save(OUT,feed,0o640); save(p,state)
    if threat_intelligence_collector.enabled():
        intelligence=threat_intelligence_collector.build(
            feed,
            threat_intelligence_collector.prior_sources(
                threat_intelligence_collector.OUTPUT
            ),
            now,
        )
        threat_intelligence_collector.save(
            threat_intelligence_collector.OUTPUT,
            intelligence,
        )
if __name__=='__main__': main()
