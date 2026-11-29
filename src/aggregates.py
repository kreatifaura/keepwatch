"""Bounded report buckets, stored atomically with each producer checkpoint."""
import datetime as dt
import math
import notifications

SGT = notifications.SGT
REPORT_START = dt.time(8)
RECENT_SPAN=3600
RECENT_LIMIT=121
RECENT_METRICS=frozenset((
    'cpu','memory','disk','swap','rx','tx','rx_ratio','tx_ratio','errors',
    'rps','client_per_min','4xx','5xx','429','log_mb',
))

def recent_sample(state, now, values=None, gap=False):
    """Retain a bounded, numeric-only incident chart source."""
    if type(now) not in (int,float) or not math.isfinite(now):
        return
    prior=state.get('recent_samples',[])
    if not isinstance(prior,list): prior=[]
    kept=[]
    for row in prior[-RECENT_LIMIT:]:
        if (isinstance(row,dict) and type(row.get('time')) in (int,float)
                and math.isfinite(row['time'])
                and now-RECENT_SPAN<=row['time']<now):
            stored=row.get('values')
            if not isinstance(stored,dict): stored={}
            safe={}
            for key in RECENT_METRICS:
                value=stored.get(key)
                if type(value) in (int,float) and math.isfinite(value):
                    safe[key]=round(value,4)
            kept.append({'time':row['time'],'values':safe,
                         'gap':bool(row.get('gap') or not safe)})
    clean={}
    if isinstance(values,dict) and not gap:
        for key in RECENT_METRICS:
            value=values.get(key)
            if type(value) in (int,float) and math.isfinite(value):
                clean[key]=round(value,4)
    kept.append({'time':now,'values':clean,'gap':bool(gap or not clean)})
    state['recent_samples']=kept[-RECENT_LIMIT:]

def boundary(t):
    zone = notifications.display_timezone()
    local = dt.datetime.fromtimestamp(t, zone)
    day = local.date()
    start = dt.datetime.combine(day, REPORT_START, zone).timestamp()
    if t < start:
        start = dt.datetime.combine(
            day - dt.timedelta(days=1), REPORT_START, zone
        ).timestamp()
    return int(start)


def shift_boundary(start, days):
    zone = notifications.display_timezone()
    day = dt.datetime.fromtimestamp(start, zone).date() + dt.timedelta(days=days)
    return int(dt.datetime.combine(day, REPORT_START, zone).timestamp())


def is_boundary(t):
    try:
        return boundary(t) == t
    except (OverflowError, OSError, ValueError):
        return False


def bucket(state, now, event_time=None):
    a=state.setdefault('daily',{'started':now,'days':{}})
    today=boundary(now)
    earliest = shift_boundary(today, -7)
    a['days']={k:v for k,v in a['days'].items() if earliest<=int(k)<=today}
    t=now if event_time is None else event_time
    day = boundary(t)
    if not a['started']<=t<=now+5 or not earliest<=day<=today: return None
    return a['days'].setdefault(str(day),{'counts':{},'peaks':{},'samples':0,'gaps':0})

def count(state,now,key,n=1,event_time=None):
    b=bucket(state,now,event_time)
    if b is not None: b['counts'][key]=b['counts'].get(key,0)+n

def observe(state,now,values=None,gap=False,max_interval=120):
    b=bucket(state,now); a=state['daily']; last=a.get('last')
    if last is not None and not 0<=now-last<=max_interval:
        gap=True
        for day, old in a['days'].items():
            if boundary(last)<=int(day)<boundary(now): old['gaps']+=1
    a['last']=now
    if values is not None:
        recent_sample(state,now,values,gap=gap)
    if b is None: return
    b['samples']+=1; b['gaps']+=int(gap)
    for k,v in (values or {}).items():
        if isinstance(v,(float,int)) and math.isfinite(v): b['peaks'][k]=max(v,b['peaks'].get(k,v))
    a['latest']=values or {}

def summary(state,start,now,max_interval=120):
    a=state.get('daily',{}); b=a.get('days',{}).get(str(start),{})
    end = shift_boundary(start, 1)
    complete=bool(b.get('samples') and a.get('started',now)<=start and a.get('last',0)>=end and 0<=now-a.get('last',0)<=max_interval and not b.get('gaps') and not a.get('days',{}).get(str(end),{}).get('gaps'))
    return {'coverage':'observed' if complete else 'partial','counts':b.get('counts',{}),'peaks':b.get('peaks',{}),'samples':b.get('samples',0),'gaps':b.get('gaps',0)}
