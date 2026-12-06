import argparse, collections, datetime as dt, fcntl, ipaddress, json, os, re, stat, time, urllib.request
from pathlib import Path
import security
import aggregates
import auth_alerts
import notifications
import hashlib
ROOT=Path('/var/lib/keepwatch-auth'); FEED=Path('/var/lib/keepwatch-ssh-feed/feed.json')
INTELLIGENCE=Path('/var/lib/keepwatch-ssh-feed/intelligence.json')
INTELLIGENCE_MAX_BYTES=1024*1024
INTELLIGENCE_MAX_SOURCES=10000
INTELLIGENCE_MAX_AGE=900

def unique_json_keys(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError('Duplicate JSON key')
        result[key]=value
    return result

def intelligence_text(value,pattern,maximum):
    if not isinstance(value,str) or len(value)>maximum: return None
    return value if re.fullmatch(pattern,value) else None

def intelligence_source(value):
    if not isinstance(value,dict): raise ValueError('Invalid intelligence source')
    code=intelligence_text(value.get('country_code'),r'[A-Z]{2}',2)
    country=intelligence_text(value.get('country_name'),r"[A-Za-z0-9 .,'()-]{1,80}",80)
    owner=intelligence_text(value.get('network_owner'),r"[A-Za-z0-9 .,'&()/_-]{1,128}",128)
    asn=value.get('asn')
    if asn is not None and (type(asn) is not int or not 1<=asn<=4294967295): raise ValueError('Invalid ASN')
    raw=value.get('fail2ban'); ban=None
    if raw is not None:
        if not isinstance(raw,dict): raise ValueError('Invalid Fail2Ban intelligence')
        jail=intelligence_text(raw.get('jail'),r'[A-Za-z0-9_.-]{1,64}',64)
        banned=raw.get('banned'); count=raw.get('ban_count')
        if jail is None or type(banned) is not bool or type(count) is not int or not 0<=count<=1000000000: raise ValueError('Invalid Fail2Ban intelligence')
        ban={'jail':jail,'banned':banned,'ban_count':count}
    if code is None and country is not None: raise ValueError('Country name without country code')
    if not any((code,asn,owner,ban)): raise ValueError('Empty intelligence source')
    flag=''.join(chr(127397+ord(character)) for character in code) if code else None
    return {'country_code':code,'country_name':country,'country_flag':flag,'asn':asn,'network_owner':owner,'fail2ban':ban}

def parse_intelligence(data,now,max_age=INTELLIGENCE_MAX_AGE):
    if not isinstance(data,dict) or data.get('version')!=1: raise ValueError('Invalid intelligence version')
    generated=data.get('generated_at')
    if not isinstance(generated,(int,float)) or isinstance(generated,bool): raise ValueError('Invalid intelligence timestamp')
    if not 0<=now-generated<=max_age: raise ValueError('Stale intelligence')
    raw=data.get('sources')
    if not isinstance(raw,dict) or len(raw)>INTELLIGENCE_MAX_SOURCES: raise ValueError('Invalid intelligence sources')
    result={}
    for address,value in raw.items():
        try: ip=ipaddress.ip_address(address)
        except (TypeError,ValueError): raise ValueError('Invalid intelligence address')
        if str(ip)!=address or not ip.is_global: raise ValueError('Non-public intelligence address')
        result[address]=intelligence_source(value)
    return result

def load_intelligence(path,now,max_age=INTELLIGENCE_MAX_AGE):
    descriptor=os.open(Path(path),os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size>INTELLIGENCE_MAX_BYTES: raise ValueError('Invalid intelligence file')
        raw=os.read(descriptor,INTELLIGENCE_MAX_BYTES+1)
    finally: os.close(descriptor)
    if len(raw)>INTELLIGENCE_MAX_BYTES: raise ValueError('Intelligence file too large')
    try: data=json.loads(raw.decode('utf-8'),object_pairs_hook=unique_json_keys)
    except (UnicodeDecodeError,json.JSONDecodeError): raise ValueError('Invalid intelligence JSON')
    return parse_intelligence(data,now,max_age)
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw): return None

def stamp(s): return dt.datetime.fromisoformat(re.sub(r'(\.\d{6})\d+',r'\1',s).replace('Z','+00:00')).timestamp()
def clean(e):
    action=str(e.get('action',''))[:64]; context=e.get('context') or {}; model=context.get('model') if isinstance(context,dict) else None
    # Only model identifiers, never names, object representations, or arbitrary context.
    model_type=''
    if isinstance(model,dict):
        model_type='.'.join(str(model.get(k,'')) for k in ('app','model_name'))[:100]
    if not re.fullmatch(r'[\w.]*',model_type): model_type=''
    try: ip=str(ipaddress.ip_address(e.get('client_ip')))
    except (ValueError,TypeError): ip='unknown'
    return {'id':str(e['pk']),'time':stamp(e['created']),'action':action,'ip':ip,'model':model_type}

class CoverageGap(RuntimeError): pass

AUDIT_GAP_REASONS = {
    'audit response limit': 'response_limit',
    'audit ordering': 'ordering',
    'moving pages': 'moving_snapshot',
    'moving head': 'moving_snapshot',
    'pagination discontinuity': 'pagination_discontinuity',
    'audit pagination limit': 'pagination_limit',
}

COVERAGE_REASONS = {
    'audit': set(AUDIT_GAP_REASONS.values()) | {'api_unavailable'},
    'ssh': {'collector_unavailable', 'journal_gap', 'connection_capacity'},
}

def record_coverage_reason(s, component, reason, now):
    if component not in COVERAGE_REASONS or reason not in COVERAGE_REASONS[component]:
        raise ValueError('Invalid coverage reason')
    coverage=s.setdefault('coverage_reasons',{})
    group=coverage.setdefault(component,{})
    item=group.setdefault(reason,{'count':0,'last':now})
    count=item.get('count',0)
    if type(count) is not int or count<0: count=0
    item['count']=min(count+1,1000000000)
    item['last']=now

def fetch(cfg, since=None):
    import urllib.parse
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    def page_read(page):
        params={'page_size':100,'ordering':'-created','page':page}
        req=urllib.request.Request(cfg['api_url']+'?'+urllib.parse.urlencode(params),headers={'Authorization':'Bearer '+os.environ['AUTHENTIK_TOKEN'],'Accept':'application/json'})
        with opener.open(req,timeout=5) as r:
            raw=r.read(4*1024*1024+1)
            if len(raw)>4*1024*1024: raise CoverageGap('audit response limit')
            data=json.loads(raw)
        batch=[clean(e) for e in data['results']]
        if any(x['time']<y['time'] for x,y in zip(batch,batch[1:])): raise CoverageGap('audit ordering')
        return batch, data['pagination']['next']
    return collect_pages(page_read,since)

def collect_pages(read,since,limit=8):
    result={}; head=None; previous=None
    for page in range(1,limit+1):
        batch,nxt=read(page)
        if head is None: head=[e['id'] for e in batch]
        if batch and previous is not None and batch[0]['time']>previous: raise CoverageGap('moving pages')
        if batch: previous=batch[-1]['time']
        for e in batch: result[e['id']]=e
        if since is None or not nxt or (batch and previous<since):
            # Recheck head after multi-page reads; do not commit a moving snapshot.
            if page>1 and [e['id'] for e in read(1)[0]]!=head: raise CoverageGap('moving head')
            return sorted((e for e in result.values() if since is None or e['time']>=since),key=lambda e:(e['time'],e['id']))
        if nxt!=page+1 or not batch: raise CoverageGap('pagination discontinuity')
    raise CoverageGap('audit pagination limit')

HIGH={'authentik_core.user','authentik_core.group','authentik_core.token','authentik_core.userswitchingsession','authentik_rbac.role','authentik_policies.policy','authentik_policies.policybinding','authentik_providers_oauth2.oauth2provider','authentik_flows.flowstagebinding','authentik_stages_authenticator_validate.authenticatorvalidatestage'}
WARNING={'authentik_stages_authenticator_totp.totpdevice','authentik_stages_authenticator_static.staticdevice','authentik_stages_authenticator_webauthn.webauthndevice','authentik_flows.flow','authentik_core.application','authentik_providers_oauth2.scopemapping','authentik_outposts.outpost','authentik_stages_identification.identificationstage','authentik_stages_user_write.userwritestage','authentik_stages_email.emailstage','authentik_stages_prompt.promptstage','authentik_brands.brand'}
def severity(e):
    if e['action'] in ('password_set','secret_view','user_write'): return 'HIGH'
    if e['action'] not in ('model_created','model_updated','model_deleted'): return None
    m=e.get('model','').lower()
    if m=='guardian.rolemodelpermission': return 'CRITICAL'
    if m in HIGH: return 'HIGH'
    if m in WARNING: return 'WARNING'
    return None

def sensitive(e): return severity(e) is not None

def credential_reminder(s, key, date, today, label,
                        repeat_overdue=False,
                        now=None,last_rotated=None,
                        interval=None):
    if now is None:
        now = time.time()

    days = (dt.date.fromisoformat(date) - today).days
    state = s.setdefault(key, {})

    if state.get('date') != date:
        state.clear()
        state['date'] = date

    due = [d for d in (30, 14, 7, 1, 0) if days <= d]

    unit = 'day' if abs(days) == 1 else 'days'

    if due and state.get('threshold', 31) > min(due):
        state['threshold'] = min(due)
        state['last_notice'] = today.isoformat()

        if days < 0:
            message = f'{label}: overdue by {-days} {unit}'
        elif days == 0:
            message = f'{label}: due today'
        else:
            message = f'{label}: {days} {unit} remaining'

        security.enqueue(s,notifications.safe_render(lambda: auth_alerts.credential(
            label,date,today,message,now,
            last_rotated=last_rotated,interval=interval
        ), lambda: (
        f"Keepwatch Auth — Credential reminder: {label}; "
        f"{(dt.date.fromisoformat(date)-today).days} days until due; "
        f"due {date}"
    ) + chr(10) + notifications.timestamp(now)))

    elif repeat_overdue and days < 0:
        last = dt.date.fromisoformat(
            state.get('last_notice', date)
        )

        if (today - last).days >= 7:
            state['last_notice'] = today.isoformat()
            security.enqueue(
                s,
                notifications.safe_render(lambda: auth_alerts.credential(
                    label,date,today,
                    f'{label}: overdue by {-days} {unit}',
                    now,last_rotated=last_rotated,
                    interval=interval
                ), lambda: (
        f"Keepwatch Auth — Credential reminder: {label}; "
        f"{(dt.date.fromisoformat(date)-today).days} days until due; "
        f"due {date}"
    ) + chr(10) + notifications.timestamp(now))
            )


def expiry(s, cfg, today, now=None):
    if now is None:
        now = time.time()
    try:
        if 'token_expiry' not in cfg:
            raise ValueError('Missing token expiry configuration')

        date = cfg['token_expiry']
        rotation = None

        if date is not None:
            dt.date.fromisoformat(date)

        has_rotation = (
            'token_last_rotated' in cfg
            or 'token_rotation_days' in cfg
        )

        if has_rotation or date is None:
            last = dt.date.fromisoformat(
                cfg['token_last_rotated']
            )

            interval = cfg['token_rotation_days']

            if type(interval) is not int or not 1 <= interval <= 365:
                raise ValueError('Invalid rotation interval')

            if last > today:
                raise ValueError('Invalid rotation date')

            rotation = (
                last + dt.timedelta(days=interval)
            ).isoformat()

        if date is not None:
            credential_reminder(
                s, 'expiry', date, today,
                'API token expiry',now=now
            )

        if rotation is not None:
            credential_reminder(
                s, 'rotation', rotation, today,
                'API token rotation', repeat_overdue=True,
                now=now,last_rotated=last.isoformat(),
                interval=interval
            )

        s.pop('credential_config_error', None)

    except (KeyError, ValueError, TypeError, OverflowError):
        if not s.get('credential_config_error'):
            security.enqueue(
                s,
                notifications.safe_render(lambda: auth_alerts.invalid_credentials(now), lambda: (
        "Keepwatch Auth — WARNING: Invalid credential "
        "lifecycle configuration"
    ) + chr(10) + notifications.timestamp(now))
            )

        s['credential_config_error'] = True


def notify(s,key,msg,now,cool=900,formatted=False):
    alerts=s.setdefault('alerts',{})
    if key not in alerts or now-alerts[key]>=cool:
        security.enqueue(
            s,msg if formatted else 'Keepwatch Auth — '+msg
        )
        alerts[key]=now

def known_login_alerts(cfg):
    """Telegram alerts for successful non-root SSH logins from known_ssh_ips.

    On unless auth.json sets "notify_known_ssh_logins": false exactly. Any
    other value keeps alerting, so a typo can never silence alerts. Root
    logins and unknown sources always alert; every login is still counted.
    """
    return cfg.get('notify_known_ssh_logins', True) is not False

def ssh(s,feed,cfg,now,intelligence=None):
    intelligence = intelligence or {}
    if not 0<=now-feed['updated']<=120: raise RuntimeError('stale SSH collector')
    if 'gap' in s and feed['gap']!=s['gap']:
        record_coverage_reason(s,'ssh','journal_gap',now)
        notify(s,'gap',notifications.safe_render(lambda: auth_alerts.coverage(
            'SSH journal coverage gap',now
        ), lambda: (
        "Keepwatch Auth — WARNING: SSH journal coverage gap; "
        "monitoring coverage PARTIAL"
    ) + chr(10) + notifications.timestamp(now)),now,formatted=True)
    reporting=s.setdefault('ssh_daily',{})
    aggregates.observe(reporting,now,gap=('gap' in s and s['gap']!=feed['gap']))
    prior_connections={k:v for k,v in reporting.get('connections',{}).items() if v[0]>=now-7200}
    reporting['connections']=prior_connections
    capacity_reached=False
    for e in sorted(feed['events'],key=lambda e:e['time']):
        if e['time']<reporting['daily']['started']: continue
        key=hashlib.sha256((e['connection'] if e['kind']!='success' else e['id']).encode()).hexdigest()
        category=('root' if e['root'] else 'known' if e['ip'] in cfg['known_ssh_ips'] else 'unknown') if e['kind']=='success' else e['kind']
        old=prior_connections.get(key)
        if old is None:
            if len(prior_connections)>=10000:
                aggregates.observe(reporting,now,gap=True); capacity_reached=True; continue
            aggregates.count(reporting,now,category,event_time=e['time']); prior_connections[key]=[e['time'],category]
        elif old[1]=='preauth' and category=='failure':
            aggregates.count(reporting,now,'preauth',-1,event_time=old[0]); aggregates.count(reporting,now,'failure',event_time=old[0]); old[1]='failure'
    reporting['connections']={k:v for k,v in prior_connections.items() if v[0]>=now-7200}
    if capacity_reached:
        record_coverage_reason(s,'ssh','connection_capacity',now)
    s['gap']=feed['gap']; prior=set(s.get('ssh_seen',[])); events=feed['events']; first='ssh_seen' not in s
    for e in events:
        if not first and e['id'] not in prior and e['kind']=='success':
            if not e['root'] and e['ip'] in cfg['known_ssh_ips'] and not known_login_alerts(cfg):
                continue  # counted above and in the daily report; Telegram muted by choice
            notify(s,'login:'+e['id'],
                   notifications.safe_render(lambda: auth_alerts.ssh_login(
                       e,cfg['known_ssh_ips'],now
                   ), lambda: (
        "Keepwatch Auth — "
        + ("CRITICAL" if e["root"] else
           "INFO" if e["ip"] in cfg["known_ssh_ips"]
           else "WARNING")
        + ": Successful SSH login; source "
        + auth_alerts.source(e["ip"])
    ) + chr(10) + notifications.timestamp(now)),now,formatted=True)
    s['ssh_seen']=[e['id'] for e in events]
    candidates={}
    for seconds,warn,crit in [(300,5,15),(1800,10,25),(3600,25,25)]:
        by=collections.defaultdict(set)
        for e in events:
            if e['kind']!='success' and now-seconds<=e['time']<=now: by[e['ip']].add(e['connection'])
        for ip,ids in by.items():
            n=len(ids)
            if n>=warn:
                level='CRITICAL' if n>=crit else 'WARNING'
                if ip not in candidates or (level=='CRITICAL' and candidates[ip][0]!='CRITICAL'): candidates[ip]=(level,n,seconds,warn,crit)
    for ip,(level,n,seconds,warn,crit) in candidates.items():
        if level=='WARNING' and now-s.get('alerts',{}).get('ssh:'+ip+':CRITICAL',-1e12)<1800: continue
        notify(s,f'ssh:{ip}:{level}',
               notifications.safe_render(lambda: auth_alerts.suspicious(
                   ip,n,seconds,level,now,warn,crit,events
                   ,intelligence.get(auth_alerts.source(ip))
               ), lambda: (
        f"Keepwatch Auth — {level}: Suspicious SSH "
        f"connections; source {auth_alerts.source(ip)}; "
        f"{n} connections in {seconds} seconds"
    ) + chr(10) + notifications.timestamp(now)),now,1800,formatted=True)
    ips={e['ip'] for e in events if e['kind']!='success' and now-900<=e['time']<=now}
    if len(ips)>=20:
        level='CRITICAL' if len(ips)>=50 else 'WARNING'
        notify(s,'distributed:'+level,
               notifications.safe_render(lambda: auth_alerts.distributed(
                   events,level,now,intelligence
               ), lambda: (
        f"Keepwatch Auth — {level}: Possible distributed "
        f"SSH scanning; {len(ips)} sources in 15 minutes"
    ) + chr(10) + notifications.timestamp(now)),now,1800,formatted=True)

def audit(s,events,now,intelligence=None):
    seen=set(s.get('audit_seen',[])); first='audit_seen' not in s
    reporting=s.setdefault('audit_daily',{})
    aggregates.observe(reporting,now,max_interval=180)
    for e in events:
        if first or e['id'] in seen: continue
        if e['action'] in ('login','login_failed'): aggregates.count(reporting,now,e['action'],event_time=e['time'])
        if sensitive(e): aggregates.count(reporting,now,'sensitive',event_time=e['time'])
        a=e['action']
        if sensitive(e):
            notify(s,'audit:'+e['id'],
                   notifications.safe_render(lambda: auth_alerts.sensitive_event(
                       e,severity(e),now
                   ), lambda: (
        f"Keepwatch Auth — {severity(e)}: Sensitive "
        "Authentik security event; action "
        + auth_alerts.identifier(e.get("action"))
    ) + chr(10) + notifications.timestamp(now)),now,formatted=True)
    if not first:
        failures=[e for e in events if e['action']=='login_failed' and now-300<=e['time']<=now]
        if len(failures)>=5:
            level='CRITICAL' if len(failures)>=10 else 'WARNING'
            notify(s,'akfail:'+level,
                   notifications.safe_render(lambda: auth_alerts.failed_logins(
                       failures,level,now,intelligence
                   ), lambda: (
        f"Keepwatch Auth — {level}: Authentik failed logins; "
        f"{len(failures)} events in 5 minutes"
    ) + chr(10) + notifications.timestamp(now)),now,formatted=True)
    s['audit_seen']=list(dict.fromkeys(s.get('audit_seen',[])+[e['id'] for e in events]))[-20000:]

def poll(s,cfg,now,intelligence=None):
    if now<s.get('next_poll',0): return
    try:
        events=fetch(cfg,s['last_poll']-600 if 'last_poll' in s else None)
        audit(s,events,now,intelligence)
    except Exception as exc:
        aggregates.observe(
            s.setdefault('audit_daily',{}),now,gap=True
        )
        n=s.get('api_fail',0)+1
        s['api_fail']=n
        reason=(
            AUDIT_GAP_REASONS.get(str(exc),'api_unavailable')
            if isinstance(exc,CoverageGap)
            else 'api_unavailable'
        )
        record_coverage_reason(s,'audit',reason,now)
        retry=min(900,60*2**min(n-1,4))
        s['next_poll']=now+retry
        notify(s,'api_failure',notifications.safe_render(lambda: auth_alerts.api_failure(
            exc,n,retry,s.get('last_poll'),now,
            coverage_gap=isinstance(exc,CoverageGap)
        ), lambda: (
        "Keepwatch Auth — WARNING: Authentik audit polling "
        f"failed; {n} consecutive failures; "
        f"retry in {retry} seconds; coverage PARTIAL"
    ) + chr(10) + notifications.timestamp(now)),now,3600,formatted=True)
    else:
        try: remember_authentik(s.setdefault('threat',{}),events,now)
        except (KeyError,TypeError,ValueError): s.setdefault('threat',{}).pop('recent_authentik',None)
        failures=s.pop('api_fail',0)
        if failures:
            security.enqueue(s,notifications.safe_render(lambda: auth_alerts.api_recovered(
                failures,s.get('last_poll'),now
            ), lambda: (
        "Keepwatch Auth — RECOVERED: Authentik audit "
        f"polling restored after {failures} failures; "
        "previous coverage gaps may remain"
    ) + chr(10) + notifications.timestamp(now)))
        s['next_poll']=now+60; s['last_poll']=now

# --- Active threat response: observe and propose only -------------------
# See docs/active-threat-response-contract.md. Nothing here blocks, bans or
# changes any firewall, proxy, cloud or container state. A proposal is a
# bounded, expiring record and a notification; any block stays a manual
# operator decision. Enrichment (country, ASN, Fail2Ban) never counts as
# evidence. Disabled unless the root-owned policy file exists.
THREAT_POLICY=Path('/etc/keepwatch/threat-proposals.json')
RELEASE_METADATA=Path('/etc/keepwatch/release.json')
THREAT_POLICY_VERSION=1
THREAT_WINDOW=900
THREAT_MIN_SPAN=60
THREAT_MIN_OBSERVATIONS=3
THREAT_MIN_FAMILIES=2
THREAT_PROPOSAL_TTL=3600
THREAT_RETAIN_TERMINAL=86400
THREAT_MAX_ACTIVE=32
THREAT_MAX_RECORDS=256
THREAT_MAX_EXCEPTIONS=256
THREAT_MAX_RECENT=5000
THREAT_MAX_FINGERPRINTS=64
THREAT_AUTHENTIK_MAX_AGE=180
THREAT_FAMILIES=('ssh_auth','authentik_login')
THREAT_STATES=('PROPOSED','EXPIRED')
THREAT_REASONS=('disabled','policy_invalid','coverage_partial','clock_regression','capacity')

def threat_policy(path=THREAT_POLICY):
    """None when absent (disabled); networks and identity when valid."""
    try: descriptor=os.open(Path(path),os.O_RDONLY|os.O_NOFOLLOW)
    except FileNotFoundError: return None
    try:
        info=os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_nlink!=1
                or stat.S_IMODE(info.st_mode)!=0o640 or info.st_size>65536):
            raise ValueError('Unsafe threat policy file')
        raw=os.read(descriptor,65537)
    finally: os.close(descriptor)
    if len(raw)>65536: raise ValueError('Threat policy too large')
    return parse_threat_policy(raw)

def parse_threat_policy(raw):
    try: data=json.loads(raw.decode('utf-8'),object_pairs_hook=unique_json_keys)
    except (UnicodeDecodeError,json.JSONDecodeError): raise ValueError('Invalid threat policy JSON')
    if not isinstance(data,dict) or set(data)!={'schema','trusted_exceptions'} or data['schema']!=1:
        raise ValueError('Invalid threat policy')
    raw_exceptions=data['trusted_exceptions']
    if type(raw_exceptions) is not list or len(raw_exceptions)>THREAT_MAX_EXCEPTIONS:
        raise ValueError('Invalid trusted exceptions')
    networks=[]
    for value in raw_exceptions:
        if type(value) is not str: raise ValueError('Invalid trusted exception')
        networks.append(ipaddress.ip_network(value,strict=True))
    return {'networks':tuple(networks),'sha256':hashlib.sha256(raw).hexdigest()}

def release_identity(path=RELEASE_METADATA):
    try:
        data=json.loads(Path(path).read_bytes()[:65536])
        commit=data.get('commit') if isinstance(data,dict) else None
    except (OSError,ValueError): commit=None
    return commit if isinstance(commit,str) and re.fullmatch(r'[0-9a-f]{40}',commit) else 'UNVERIFIED'

def threat_target(value):
    """Normalized global unicast address, or None."""
    try: address=ipaddress.ip_address(value)
    except (TypeError,ValueError): return None
    mapped=getattr(address,'ipv4_mapped',None)
    if mapped is not None: address=mapped
    if not address.is_global or address.is_multicast: return None
    return str(address)

def excepted(target,networks):
    address=ipaddress.ip_address(target)
    return any(address.version==n.version and address in n for n in networks)

def fingerprint(family,identity):
    return family+':'+hashlib.sha256(str(identity).encode()).hexdigest()[:32]

def remember_authentik(t,events,now):
    """Keep a bounded 15-minute window of Authentik failed logins."""
    recent=[r for r in t.get('recent_authentik',[]) if type(r) is list and len(r)==3 and now-THREAT_WINDOW<=r[1]<=now]
    known={r[0] for r in recent}
    for e in events:
        if e.get('action')=='login_failed' and e['id'] not in known and now-THREAT_WINDOW<=e['time']<=now:
            recent.append([e['id'],e['time'],e.get('ip')]); known.add(e['id'])
    t['recent_authentik']=sorted(recent,key=lambda r:(r[1],r[0]))[-THREAT_MAX_RECENT:]

def threat_observations(ssh_events,authentik_recent,now):
    """Per-target evidence, one observation per upstream event.

    SSH preauth and failure lines from one connection are one observation;
    a duplicate Authentik delivery is one observation. Fail2Ban, GeoIP and
    portal data are never inputs.
    """
    observations=collections.defaultdict(dict)
    def add(family,identity,when,value):
        target=threat_target(value)
        if target is None or not isinstance(when,(int,float)) or isinstance(when,bool): return
        if not now-THREAT_WINDOW<=when<=now: return
        key=fingerprint(family,identity)
        old=observations[target].get(key)
        if old is None or when<old[0]: observations[target][key]=(when,family)
    for e in ssh_events:
        if e.get('kind') in ('failure','preauth') and e.get('connection'):
            add('ssh_auth',e['connection'],e.get('time'),e.get('ip'))
    for identity,when,value in authentik_recent:
        add('authentik_login',identity,when,value)
    return observations

def admissible(evidence,after=None):
    items=sorted((when,family,key) for key,(when,family) in evidence.items() if after is None or when>after)
    families=collections.Counter(family for _,family,_ in items)
    if len(items)<THREAT_MIN_OBSERVATIONS or len(families)<THREAT_MIN_FAMILIES: return None
    first,last=items[0][0],items[-1][0]
    if not THREAT_MIN_SPAN<=last-first<=THREAT_WINDOW: return None
    return {'first':first,'last':last,'families':dict(sorted(families.items())),
            'fingerprints':sorted(key for _,_,key in items)[:THREAT_MAX_FINGERPRINTS]}

def expire_proposals(t,now):
    records=t.setdefault('proposals',{})
    for record in records.values():
        if record['state']=='PROPOSED' and now>=record['expires']:
            record['state']='EXPIRED'; record['transitions'].append(['EXPIRED',now])
    for key in [k for k,r in records.items() if r['state']!='PROPOSED' and now-r['transitions'][-1][1]>THREAT_RETAIN_TERMINAL]:
        records.pop(key)

def threat_reason(t,reason,now):
    reasons=t.setdefault('reasons',{})
    item=reasons.setdefault(reason,{'count':0,'last':now})
    item['count']=min(int(item.get('count',0))+1,1000000000); item['last']=now
    t['last_reason']=reason

def propose(s,ssh_events,now,known_ips=(),policy_reader=threat_policy,ssh_ok=True,
            identity=release_identity,token=lambda: os.urandom(16).hex()):
    """Observe and propose only. Returns new proposal records."""
    t=s.setdefault('threat',{})
    try: policy=policy_reader()
    except (OSError,ValueError):
        threat_reason(t,'policy_invalid',now); t['policy']='INVALID'; return []
    if policy is None:
        t['policy']='DISABLED'; t.pop('recent_authentik',None); return []
    t['policy']='ACTIVE'
    previous=t.get('last_run')
    t['last_run']=max(now,previous or now)
    if previous is not None and now<previous:
        threat_reason(t,'clock_regression',now); return []
    expire_proposals(t,now)
    if not ssh_ok or 'api_fail' in s or not 0<=now-s.get('last_poll',-1e12)<=THREAT_AUTHENTIK_MAX_AGE:
        threat_reason(t,'coverage_partial',now); return []
    networks=policy['networks']+tuple(ipaddress.ip_network(threat_target(ip)) for ip in known_ips if threat_target(ip))
    records=t['proposals']
    created=[]
    for target,evidence in sorted(threat_observations(ssh_events,t.get('recent_authentik',[]),now).items()):
        if excepted(target,networks): continue
        prior=[r for r in records.values() if r['target']==target]
        if any(r['state']=='PROPOSED' for r in prior): continue
        window=admissible(evidence,after=max((r['last'] for r in prior),default=None))
        if window is None: continue
        if sum(r['state']=='PROPOSED' for r in records.values())>=THREAT_MAX_ACTIVE or len(records)>=THREAT_MAX_RECORDS:
            threat_reason(t,'capacity',now); break
        record=dict(window,id=token(),target=target,state='PROPOSED',created=now,
                    expires=now+THREAT_PROPOSAL_TTL,policy_version=THREAT_POLICY_VERSION,
                    policy_sha256=policy['sha256'],release=identity(),
                    transitions=[['PROPOSED',now]])
        records[record['id']]=record; created.append(record)
    return created

def main():
    p=argparse.ArgumentParser(); p.add_argument('--dry-run',action='store_true'); p.add_argument('--test-alert',action='store_true'); a=p.parse_args(); cfg=json.loads(Path('/etc/keepwatch/auth.json').read_text())
    if a.dry_run: print('Configuration readable; no network or state changes'); return
    path=ROOT/'state.json'
    with (ROOT/'auth.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB); s=json.loads(path.read_text()) if path.exists() else {'outbox':[]}; now=time.time()
        if a.test_alert: security.enqueue(s,'Keepwatch Auth — TEST ONLY')
        else:
            try:
                intelligence = load_intelligence(INTELLIGENCE, now)
            except Exception:
                # Context only: alerts still send, marked unavailable.
                intelligence = {}
            feed_events=[]; ssh_ok=False
            try:
                feed=json.loads(FEED.read_text())
                ssh(s,feed,cfg,now,intelligence)
                feed_events=feed['events']; ssh_ok=True
            except Exception as exc:
                aggregates.observe(
                    s.setdefault('ssh_daily',{}),now,gap=True
                )
                record_coverage_reason(
                    s,'ssh','collector_unavailable',now
                )
                notify(s,'collector',notifications.safe_render(lambda: auth_alerts.coverage(
                    'SSH collector unavailable',now,
                    type(exc).__name__
                ), lambda: (
        "Keepwatch Auth — WARNING: SSH collector unavailable; "
        "monitoring coverage PARTIAL"
    ) + chr(10) + notifications.timestamp(now)),now,3600,formatted=True)
            if cfg.get('authentik_enabled') is not False:
                poll(s,cfg,now,intelligence)
                try:
                    for record in propose(s,feed_events,now,cfg.get('known_ssh_ips',())):
                        notify(s,'threat:'+record['id'],notifications.safe_render(
                            lambda: auth_alerts.threat_proposal(record,now,intelligence),
                            lambda: ("Keepwatch Auth — WARNING: Threat response proposal "
                                     "(observe only); source "+record['target']
                                     +"; no action taken")+chr(10)+notifications.timestamp(now)),
                            now,formatted=True)
                except Exception:
                    threat_reason(s.setdefault('threat',{}),'coverage_partial',now)
                expiry(
                    s,cfg,
                    dt.datetime.fromtimestamp(
                        now,notifications.display_timezone()
                    ).date(),now=now
                )
            s['alerts']={k:v for k,v in s.get('alerts',{}).items() if now-v<604800}
        security.atomic_save(path,s); security.deliver(s,path)
if __name__=='__main__': main()
