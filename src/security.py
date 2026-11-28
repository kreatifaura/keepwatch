#!/usr/bin/env python3
"""Read-only host monitoring, with durable Telegram notification intent."""
import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import time
import urllib.parse
import urllib.request
import statistics
import aggregates
import alert_graph
import notifications
import security_alerts
import incident_lifecycle

ROOT = Path('/var/lib/keepwatch-security')
SGT = dt.timezone(dt.timedelta(hours=8))

def atomic_save(path, state):
    tmp = path.with_suffix('.tmp')
    with tmp.open('w') as f:
        json.dump(state, f, indent=2)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)

def sample(interface):
    proc_stat = Path('/proc/stat').read_text().splitlines()
    cpu = list(map(int, proc_stat[0].split()[1:9]))

    mem = {
        k: int(v.split()[0])
        for k, v in (
            line.split(':', 1)
            for line in Path('/proc/meminfo').read_text().splitlines()
        )
    }

    disk = shutil.disk_usage('/')
    usable = disk.used + disk.free
    disk_pct = 100 * disk.used / usable

    net = Path('/sys/class/net') / interface / 'statistics'

    counters = {
        key: int((net / key).read_text())
        for key in (
            'rx_errors', 'tx_errors',
            'rx_dropped', 'tx_dropped',
        )
    }

    diagnostic = {
        'memory_total_bytes': mem['MemTotal'] * 1024,
        'memory_available_bytes': mem['MemAvailable'] * 1024,
        'swap_total_bytes': mem['SwapTotal'] * 1024,
        'swap_free_bytes': mem['SwapFree'] * 1024,
        'disk_used_bytes': disk.used,
        'disk_free_bytes': disk.free,
        'disk_usable_bytes': usable,
        'network_counters': counters,
        'interface': interface,
        'cpu_count': os.cpu_count(),
    }

    try:
        diagnostic['load_average'] = list(os.getloadavg())
    except (OSError, AttributeError):
        pass

    return {
        'time': time.monotonic(),
        'boot': Path(
            '/proc/sys/kernel/random/boot_id'
        ).read_text().strip(),
        'cpu_total': sum(cpu),
        'cpu_idle': cpu[3] + cpu[4],
        'memory': 100 * (
            1 - mem['MemAvailable'] / mem['MemTotal']
        ),
        'disk': disk_pct,
        'swap': 100 * (
            1 - mem['SwapFree'] / mem['SwapTotal']
        ) if mem['SwapTotal'] else 0,
        'rx': int((net / 'rx_bytes').read_text()),
        'tx': int((net / 'tx_bytes').read_text()),
        'errors': sum(counters.values()),
        'diagnostic': diagnostic,
    }


def metrics(current, previous):
    result = {k:current[k] for k in ('memory','disk','swap')}
    if not previous or previous['boot'] != current['boot']:
        return result
    elapsed = current['time']-previous['time']
    if not 0 < elapsed <= 120:
        return result
    total = current['cpu_total']-previous['cpu_total']
    idle = current['cpu_idle']-previous['cpu_idle']
    if total > 0 and 0 <= idle <= total:
        result['cpu']=100*(1-idle/total)
    for key in ('rx','tx','errors'):
        delta=current[key]-previous[key]
        if delta >= 0: result[key]=delta/elapsed
    return result

def transition(item, value, rule, now):
    old=item.get('level','normal')
    desired='critical' if value>=rule['critical'] else 'warning' if value>=rule['warning'] else 'normal' if value<rule['recovery'] else old
    if desired==old:
        item.pop('pending',None); item.pop('since',None)
        return None
    if item.get('pending')!=desired or now<item.get('since',now):
        item.update(pending=desired,since=now)
    if now-item['since']>=rule['seconds']:
        item.update(level=desired); item.pop('pending',None); item.pop('since',None)
        return desired
    return None

def enqueue(state,message):
    if len(state['outbox'])>=100:
        state['outbox'].pop(0)
        state['dropped']=state.get('dropped',0)+1
    state['outbox'].append(message)

MAX_PHOTO_OUTBOX = 8

def enqueue_graph(state,component,metric,level,value,rule,now):
    """Queue a bounded, identifier-free supplemental metric chart."""
    catalogs={'Security':notifications.SECURITY_METRICS,
              'Traffic':notifications.TRAFFIC_METRICS}
    catalog=catalogs.get(component)
    if (catalog is None or metric not in catalog
            or level not in notifications.LEVELS
            or type(now) not in (int,float)):
        return False
    samples=state.get('recent_samples')
    if not isinstance(samples,list): samples=[]
    samples=[row for row in samples[-120:] if isinstance(row,dict)]
    if (not samples or samples[-1].get('time') != now):
        samples.append({'time':now,'values':{metric:value},'gap':False})
    label,unit=catalog[metric]
    valid=sum(1 for row in samples
              if not row.get('gap') and isinstance(row.get('values'),dict)
              and type(row['values'].get(metric)) in (int,float))
    caption=(label+' ('+(unit or 'value')+') — '
             +notifications.LEVELS[level][1]
             +' — 60-minute window — '+str(valid)+' samples')
    if any(bool(row.get('gap')) for row in samples):
        caption+=' — partial coverage'
    intent={'component':component,'metric':metric,'level':level,
            'samples':samples[-121:],'start':now-3600,'end':now,
            'threshold':rule.get('critical'),'caption':caption[:1024]}
    outbox=state.setdefault('photo_outbox',[])
    if not isinstance(outbox,list):
        outbox=[]; state['photo_outbox']=outbox
    if len(outbox)>=MAX_PHOTO_OUTBOX:
        outbox.pop(0)
        state['photo_dropped']=min(state.get('photo_dropped',0)+1,1000000000)
    outbox.append(intent)
    return True

def _photo_failure(state,reason):
    allowed={'invalid_intent','render_failed','insufficient_samples',
             'telegram_rejected','transport'}
    reason=reason if reason in allowed else 'render_failed'
    status=state.setdefault('photo_status',{})
    if not isinstance(status,dict): status={}; state['photo_status']=status
    status['last_failure']=reason
    status['failures']=min(status.get('failures',0)+1,1000000000)

def _multipart(chat,caption,png,boundary):
    fields=[]
    for name,value in (('chat_id',chat),('caption',caption)):
        fields.extend((b'--'+boundary+b'\r\n',
                       ('Content-Disposition: form-data; name="'+name+'"\r\n\r\n').encode(),
                       str(value).encode('utf-8'),b'\r\n'))
    fields.extend((b'--'+boundary+b'\r\n',
                   b'Content-Disposition: form-data; name="photo"; filename="guardian-trend.png"\r\n',
                   b'Content-Type: image/png\r\n\r\n',png,b'\r\n',
                   b'--'+boundary+b'--\r\n'))
    return b''.join(fields)

def deliver_photo(state,path,token,chat,timeout,save,opener):
    outbox=state.get('photo_outbox')
    if not isinstance(outbox,list) or not outbox: return True
    intent=outbox[0]
    try:
        encoded=json.dumps(intent,sort_keys=True,separators=(',',':')).encode()
        fingerprint=hashlib.sha256(encoded).hexdigest()
    except (TypeError,ValueError):
        outbox.pop(0); state.pop('photo_delivery',None)
        _photo_failure(state,'invalid_intent'); save(path,state); return True
    delivery=state.get('photo_delivery')
    if type(delivery) is not dict or delivery.get('fingerprint')!=fingerprint:
        delivery={'fingerprint':fingerprint,'status':'pending','attempts':0,
                  'ambiguous_retries':0}
        state['photo_delivery']=delivery
    if delivery.get('status')=='accepted':
        outbox.pop(0); state.pop('photo_delivery',None); save(path,state); return True
    try:
        png=alert_graph.render(intent['samples'],intent['metric'],
                               intent['start'],intent['end'],intent['threshold'])
        caption=intent['caption']
        if type(caption) is not str or not caption or len(caption)>1024:
            raise ValueError('Invalid caption')
    except (KeyError,TypeError,ValueError):
        outbox.pop(0); state.pop('photo_delivery',None)
        _photo_failure(state,'render_failed'); save(path,state); return True
    if png is None:
        outbox.pop(0); state.pop('photo_delivery',None)
        _photo_failure(state,'insufficient_samples'); save(path,state); return True
    if delivery.get('status')=='sending':
        delivery['ambiguous_retries']=min(
            delivery.get('ambiguous_retries',0)+1,1000000000)
    delivery['status']='sending'
    delivery['attempts']=min(delivery.get('attempts',0)+1,1000000000)
    save(path,state)
    boundary=('guardian-'+fingerprint[:24]).encode('ascii')
    request=urllib.request.Request(
        'https://api.telegram.org/bot'+token+'/sendPhoto',
        data=_multipart(chat,caption,png,boundary),
        headers={'Content-Type':'multipart/form-data; boundary='+boundary.decode()})
    try:
        with opener.open(request,timeout=timeout) as response:
            accepted=bool(json.load(response).get('ok'))
    except Exception as exc:
        _photo_failure(state,'transport'); save(path,state)
        print('Telegram photo delivery pending:',type(exc).__name__); return False
    if not accepted:
        outbox.pop(0); state.pop('photo_delivery',None)
        _photo_failure(state,'telegram_rejected'); save(path,state); return True
    delivery['status']='accepted'; save(path,state)
    outbox.pop(0); state.pop('photo_delivery',None); save(path,state)
    return True

def deliver(state,path,token=None,chat=None,timeout=8,save=None):
    if not state.get('outbox') and not state.get('photo_outbox'): return True
    if save is None: save=atomic_save
    message=state['outbox'][0] if state.get('outbox') else None
    if message is None:
        token=token if token is not None else os.environ.get('TELEGRAM_BOT_TOKEN')
        chat=chat if chat is not None else os.environ.get('TELEGRAM_CHAT_ID')
        if not token or not chat: raise RuntimeError('Telegram environment missing')
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args,**kwargs): return None
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        return deliver_photo(state,path,token,chat,timeout,save,opener)
    fingerprint=hashlib.sha256(message.encode('utf-8')).hexdigest()
    delivery=state.get('delivery')
    if type(delivery) is not dict or delivery.get('fingerprint')!=fingerprint:
        delivery={'fingerprint':fingerprint,'status':'pending','attempts':0,'ambiguous_retries':0}
        state['delivery']=delivery
    if delivery.get('status')=='accepted':
        state['outbox'].pop(0); state.pop('delivery',None); save(path,state); return True
    token=token if token is not None else os.environ.get('TELEGRAM_BOT_TOKEN')
    chat=chat if chat is not None else os.environ.get('TELEGRAM_CHAT_ID')
    if not token or not chat: raise RuntimeError('Telegram environment missing')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs): return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    if delivery.get('status')=='sending':
        delivery['ambiguous_retries']=min(
            delivery.get('ambiguous_retries',0)+1,1000000000
        )
    delivery['status']='sending'
    delivery['attempts']=min(delivery.get('attempts',0)+1,1000000000)
    save(path,state)
    data=urllib.parse.urlencode({'chat_id':chat,'text':message}).encode()
    try:
        with opener.open(urllib.request.Request('https://api.telegram.org/bot'+token+'/sendMessage',data=data),timeout=timeout) as response:
            if not json.load(response).get('ok'): raise RuntimeError('Telegram rejected')
    except Exception as exc:
        print('Telegram delivery pending:',type(exc).__name__); return False
    delivery['status']='accepted'; save(path,state)
    state['outbox'].pop(0); state.pop('delivery',None); save(path,state)
    return deliver_photo(state,path,token,chat,timeout,save,opener)

def run(config,state,current,wall):
    previous=state.get('previous'); values=metrics(current,previous)
    if previous and previous['boot']!=current['boot']:
        for item in state['alerts'].values(): item.pop('pending',None); item.pop('since',None)
    state['previous']=current
    now=current['time']
    gap=bool(previous and (
        previous['boot']!=current['boot']
        or not 0<now-previous['time']<=120
    ))

    if gap:
        incident_lifecycle.mark_gap(state)

    baselines={}
    for key in ('rx','tx'):
        if key not in values: continue
        history=state.setdefault('history',{}).setdefault(key,[])
        history[:]=[p for p in history if wall-604800<=p[0]<=wall]
        # One sample per five-minute bucket; require seven days of elapsed learning.
        first=state.setdefault('learning_since',{}).setdefault(key,wall)
        if wall-first>=604800 and len(history)>=1000:
            baseline=max(config['network_floor_bytes_per_second'],statistics.median(p[1] for p in history))
            baselines[key]=baseline
            values[key+'_ratio']=values[key]/baseline
        if not history or int(history[-1][0]/300)!=int(wall/300):
            history.append([wall,values[key]])
    for key,rule in config['thresholds'].items():
        item=state['alerts'].setdefault(key,{})
        if key not in values:
            item.pop('pending',None)
            item.pop('since',None)

            incidents=state.setdefault('incidents',{})
            if key in incidents:
                isolated={'incidents':{key:incidents[key]}}
                incident_lifecycle.mark_gap(isolated)
                if key not in isolated['incidents']:
                    incidents.pop(key,None)

            continue
        if previous and (previous['boot']!=current['boot'] or not 0<now-previous['time']<=120):
            item.pop('pending',None); item.pop('since',None)
        previous_level=item.get('level','normal')
        level=transition(item,values[key],rule,now)

        incident=incident_lifecycle.observe(
            state,key,values[key],rule,wall,
            previous_level,level,gap=gap
        )

        if level:
            def render():
                details=incident_lifecycle.describe(
                    key,incident,wall,
                    previous_level=previous_level,
                    component="Security",
                )

                return security_alerts.alert(
                    key,level,values[key],rule,wall,
                    current,previous,values,baselines,
                    incident_details=details,
                )

            enqueue(state,notifications.safe_render(
                render,
                lambda: notifications.metric_fallback(
                    "Security",key,level,values[key],wall
                ),
            ))
            enqueue_graph(state,'Security',key,level,values[key],rule,wall)
    aggregates.observe(state,wall,values,gap=bool(previous and (previous['boot']!=current['boot'] or not 0<now-previous['time']<=120)))
    return values

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--config',default='/etc/keepwatch/security.json'); parser.add_argument('--test-alert',action='store_true'); parser.add_argument('--dry-run',action='store_true'); args=parser.parse_args()
    config=json.loads(Path(args.config).read_text())
    if args.dry_run:
        print(json.dumps(sample(config['interface']),indent=2)); return
    path=ROOT/'state.json'
    with (ROOT/'security.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        state=json.loads(path.read_text()) if path.exists() else {'alerts':{},'outbox':[]}
        if args.test_alert: enqueue(state,'Keepwatch Security — TEST ONLY: notification delivery')
        else: print(json.dumps(run(config,state,sample(config['interface']),time.time())))
        atomic_save(path,state); deliver(state,path)
if __name__=='__main__': main()
