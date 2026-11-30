#!/usr/bin/env python3
"""Bounded, read-only Traefik access log monitoring."""
import argparse
import collections
import datetime
import fcntl
import ipaddress
import json
import re
import os
from pathlib import Path
import time
import security
import aggregates
import traffic_diagnostics
import traffic_alerts
import notifications
import incident_lifecycle
import log_growth
import threat_intelligence_collector

ROOT = Path('/var/lib/keepwatch-traffic')

def compile_client_policy(config):
    policy=config.get('client_attribution')
    if policy is None: return None
    if type(policy) is not dict or set(policy)-{'trusted_proxies','forwarded_field','max_hops'}:
        raise ValueError('invalid client attribution policy')
    proxies=policy.get('trusted_proxies')
    field=policy.get('forwarded_field')
    hops=policy.get('max_hops',8)
    if type(proxies) is not list or not 1<=len(proxies)<=32: raise ValueError('invalid trusted proxies')
    if type(field) is not str or re.fullmatch(r'request_[A-Za-z0-9-]{1,64}',field) is None: raise ValueError('invalid forwarded field')
    if type(hops) is not int or not 1<=hops<=16: raise ValueError('invalid forwarded hop limit')
    networks=[]
    for value in proxies:
        if type(value) is not str: raise ValueError('invalid trusted proxy')
        networks.append(ipaddress.ip_network(value,strict=True))
    return {'networks':tuple(networks),'field':field,'max_hops':hops}

def client_address(entry,policy=None):
    try: peer=ipaddress.ip_address(entry['ClientHost'])
    except (KeyError,ValueError,TypeError): return None,'client address invalid'
    if policy is None: return str(peer),None
    trusted=lambda address:any(address.version==network.version and address in network for network in policy['networks'])
    if not trusted(peer): return str(peer),None
    raw=entry.get(policy['field'])
    if type(raw) is not str or not raw or len(raw)>512: return str(peer),'forwarded chain missing'
    parts=[part.strip() for part in raw.split(',')]
    if not 1<=len(parts)<=policy['max_hops']: return str(peer),'forwarded chain invalid'
    try: chain=[ipaddress.ip_address(part) for part in parts]
    except ValueError: return str(peer),'forwarded chain invalid'
    for address in reversed(chain):
        if not trusted(address): return str(address),None
    return str(peer),'forwarded chain ambiguous'

def source_resolver(now, locate=threat_intelligence_collector.locate):
    """Lazily locate alert sources at most once per address per run."""
    cache = {}
    state = {"available": True}
    def resolve(addresses):
        missing = [a for a in addresses if a not in cache]
        if missing and state["available"]:
            found = locate(missing, now)
            if found is None:
                state["available"] = False
            else:
                for address in missing:
                    cache[address] = found.get(address)
        if not state["available"]:
            return None
        return {a: cache[a] for a in addresses if cache.get(a)}
    return resolve

def collect(path, cursor, limit, now, daily=None, diagnostics=None, client_policy=None):
    counts = collections.Counter(); clients = collections.Counter(); issues = []
    used = 0
    def consume(p, offset, ceiling=None):
        nonlocal used
        with p.open('rb') as f:
            f.seek(offset)
            while used < limit and (ceiling is None or f.tell() < ceiling):
                start = f.tell(); line = f.readline(65537)
                if not line: break
                if len(line) > 65536 or not line.endswith(b'\n'):
                    if len(line) > 65536:
                        issues.append('oversized log record'); f.seek(start)
                    else: f.seek(start)
                    break
                used += len(line)
                rejection = 'invalid_json'
                try:
                    r = json.loads(line)
                    rejection = 'invalid_record_type'
                    if not isinstance(r, dict):
                        raise ValueError('access log record must be an object')
                    rejection = 'invalid_start_utc'
                    stamp = datetime.datetime.fromisoformat(re.sub(r'(\.\d{6})\d+', r'\1', r['StartUTC']).replace('Z','+00:00')).timestamp()
                    rejection = 'invalid_downstream_status'
                    status = int(r['DownstreamStatus'])
                    rejection = 'record_processing_error'
                    if daily is not None:
                        try:
                            duration = int(r['Duration'])
                            if duration < 0: raise ValueError('negative duration')
                            completed = stamp + duration / 1e9
                            if completed > now+5: raise ValueError('future completion')
                        except (KeyError, ValueError, TypeError, OverflowError):
                            completed = now
                            b = aggregates.bucket(daily,now)
                            if b is not None: b['gaps'] += 1
                        for key, match in [('requests',True),('4xx',400<=status<500),('5xx',500<=status<600),('429',status==429)]:
                            if match: aggregates.count(daily,now,key,event_time=completed)
                    if not now-120 <= stamp <= now+5: continue
                    counts['requests'] += 1
                    address,attribution_issue=client_address(r,client_policy)
                    if attribution_issue and attribution_issue not in issues: issues.append(attribution_issue)
                    if diagnostics is not None:
                        traffic_diagnostics.record(diagnostics,r,status,address=address)
                    if 400 <= status < 500: counts['4xx'] += 1
                    if 500 <= status < 600: counts['5xx'] += 1
                    if status == 429: counts['429'] += 1
                    if address is None: continue
                    addr=address
                    if addr in clients or len(clients)<10000: clients[addr]+=1
                    else: counts['client_cap'] += 1
                except (ValueError, KeyError, TypeError, OverflowError):
                    counts['invalid'] += 1
                    counts[rejection] += 1
            return f.tell()
    st = path.stat(); ident = [st.st_dev,st.st_ino]
    if not cursor: return {'id':ident,'offset':st.st_size}, counts, clients, issues
    offset = cursor['offset']
    if cursor['id'] != ident:
        old = path.with_name(path.name+'.1')
        if old.exists() and [old.stat().st_dev,old.stat().st_ino]==cursor['id']:
            offset = consume(old,offset)
            if offset < old.stat().st_size:
                issues.append('rotated log backlog'); return {'id':cursor['id'],'offset':offset},counts,clients,issues
        else: issues.append('rotation gap: previous inode unavailable')
        offset=0
    elif offset>st.st_size: issues.append('log truncated'); offset=0
    offset=consume(path,offset)
    if offset<path.stat().st_size and used>=limit: issues.append('read budget exceeded')
    return {'id':ident,'offset':offset},counts,clients,issues

def evaluate(state, counts, clients, issues, elapsed, size, config, now, diagnostics=None, growth=None, rotation=None, resolve=None):
    values={k:counts[k]*60/elapsed for k in ('4xx','5xx','429')}
    values['rps']=counts['requests']/elapsed
    values['client_per_min']=max(clients.values(),default=0)*60/elapsed
    values['log_mb']=size/1048576
    values['coverage']=int(bool(issues or counts['invalid'] or counts['client_cap']))
    for key,rule in config['thresholds'].items():
        item=state['alerts'].setdefault(key,{})
        previous_level=item.get('level','normal')

        degraded=bool(
            issues or counts['invalid']
            or counts['client_cap']
        )

        rate_metric=key not in ('coverage','log_mb')

        if degraded and rate_metric:
            item.pop('pending',None)
            item.pop('since',None)

            incidents=state.setdefault('incidents',{})

            if key in incidents:
                isolated={'incidents':{key:incidents[key]}}
                incident_lifecycle.mark_gap(isolated)

                if key not in isolated['incidents']:
                    incidents.pop(key,None)

            if previous_level!='normal':
                incident_lifecycle.observe(
                    state,key,values[key],rule,now,
                    previous_level,None,gap=True,
                )

            continue

        level=security.transition(item,values[key],rule,now)
        incident=incident_lifecycle.observe(
            state,key,values[key],rule,now,
            previous_level,level,
            gap=degraded and rate_metric,
        )
        if level:
            security.enqueue(
                state,
                notifications.safe_render(
                    lambda: traffic_alerts.alert(
                        key,level,values[key],rule,now,
                        counts,clients,issues,elapsed,
                        diagnostics,
                        incident=incident,
                        previous_level=previous_level,
                        growth=growth,
                        rotation=rotation,
                        resolve=resolve,
                    ),
                    lambda: notifications.metric_fallback(
                        "Traffic",key,level,values[key],now
                    ),
                ),
            )
            security.enqueue_graph(
                state,'Traffic',key,level,values[key],rule,now
            )
    return values

def main():
    p=argparse.ArgumentParser(); p.add_argument('--test-alert',action='store_true'); p.add_argument('--config',default='/etc/keepwatch/traffic.json'); a=p.parse_args()
    cfg=json.loads(Path(a.config).read_text()); client_policy=compile_client_policy(cfg); path=Path(cfg['log']); statefile=ROOT/'state.json'
    with (ROOT/'traffic.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        state=json.loads(statefile.read_text()) if statefile.exists() else {'alerts':{},'outbox':[]}
        now=time.time()
        if a.test_alert: security.enqueue(state,'Keepwatch Traffic — TEST ONLY: notification delivery')
        else:
            try:
                import copy
                staged=copy.deepcopy(state)
                diagnostics=traffic_diagnostics.new()
                cursor,counts,clients,issues=collect(
                    path,state.get('cursor'),
                    cfg['max_read_bytes'],now,staged,
                    diagnostics=diagnostics,client_policy=client_policy,
                )
                log_stat=path.stat()
                size=log_stat.st_size
                growth=log_growth.observe(
                    state,log_stat,now
                )
                rotation=log_growth.rotation_health(
                    '/var/lib',now
                )
                staged['daily']=staged.get('daily',state.get('daily',{'started':now,'days':{}}))
                aggregates.observe(staged,now,gap=bool(issues or counts['invalid'] or not state.get('cursor')))
                elapsed=now-state.get('last',now)
                if state.get('cursor') and 0<elapsed<=120:
                    values=evaluate(state,counts,clients,issues,elapsed,size,cfg,now,diagnostics=diagnostics,growth=growth,rotation=rotation,resolve=source_resolver(now))
                    aggregates.recent_sample(state,now,values,gap=bool(issues or counts['invalid'] or counts['client_cap']))
                    print(json.dumps({
                        'metrics': values,
                        'issues': issues,
                        'invalid_records': counts['invalid'],
                        'rejection_reasons': {
                            reason: counts[reason]
                            for reason in (
                                'invalid_json', 'invalid_record_type',
                                'invalid_start_utc', 'invalid_downstream_status',
                                'record_processing_error',
                            )
                            if counts[reason]
                        },
                        'source_limit_records': counts['client_cap'],
                    }))
                else:
                    aggregates.recent_sample(state,now,gap=True)
                    for item in state['alerts'].values(): item.pop('pending',None); item.pop('since',None)
                    incident_lifecycle.mark_gap(state)
                    print('Initial cursor or sampling gap; no rate calculated')
                state.update(cursor=cursor,last=now,daily=staged['daily'])
            except OSError as exc:
                aggregates.recent_sample(state,now,gap=True)
                incident_lifecycle.mark_gap(state)
                log_growth.mark_gap(state)

                for key, item in state['alerts'].items():
                    if key != 'unavailable':
                        item.pop('pending', None)
                        item.pop('since', None)

                aggregates.observe(state,now,gap=True)
                print('Log unavailable:',type(exc).__name__)
                item=state['alerts'].setdefault('unavailable',{})
                if security.transition(item,1,{'warning':1,'critical':1,'recovery':1,'seconds':0},now): security.enqueue(state,'Keepwatch Traffic — CRITICAL: access log unavailable')
            else:
                item=state['alerts'].setdefault('unavailable',{})
                if security.transition(item,0,{'warning':1,'critical':1,'recovery':1,'seconds':0},now): security.enqueue(state,'Keepwatch Traffic — NORMAL: access log readable')
        security.atomic_save(statefile,state); security.deliver(state,statefile)
if __name__=='__main__': main()
