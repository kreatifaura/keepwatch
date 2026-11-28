"""Root-only publisher; precreated root-owned directory, no raw state export."""
import os, json, tempfile, time, re
from pathlib import Path
ROOT=Path('/var/lib/keepwatch-report-feed')
def publish(name, data):
    if name not in ('backup','logrotate'): raise ValueError('unknown feed')
    fd,tmp=tempfile.mkstemp(dir=ROOT)
    try:
        with os.fdopen(fd,'w') as f:
            os.fchmod(f.fileno(),0o640)
            json.dump(dict(data,updated=time.time()),f); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,ROOT/(name+'.json'))
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
def rotation():
    try: raw=Path('/var/lib/keepwatch-logrotate/status').read_text()
    except OSError: raw=''
    match=re.search(r'^"/opt/pangolin/config/traefik/logs/access\.json" (\d{4}-\d{1,2}-\d{1,2}-\d{1,2}:\d{1,2}:\d{1,2})$',raw,re.M)
    publish('logrotate',{'check_success':os.environ.get('SERVICE_RESULT')=='success','rotation_host_time':match[1] if match else None})
if __name__=='__main__': rotation()
