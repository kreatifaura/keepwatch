import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import unittest,tempfile,json,datetime,time
import traffic
class TestTraffic(unittest.TestCase):
    def test_rejected_records_have_fixed_reason_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'access.json'
            path.touch()
            now = time.time()
            cursor, *_ = traffic.collect(path, None, 100000, now)
            stamp = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).isoformat()
            path.write_text('\n'.join((
                '{invalid-json',
                '[]',
                '{"StartUTC":"invalid-date"}',
                json.dumps({'StartUTC': stamp, 'DownstreamStatus': 'invalid-status'}),
                json.dumps({'StartUTC': stamp, 'DownstreamStatus': 200, 'ClientHost': '192.0.2.1'}),
            )) + '\n')
            cursor, counts, _, issues = traffic.collect(path, cursor, 100000, now)
            self.assertEqual(counts, {
                'invalid': 4, 'invalid_json': 1, 'invalid_record_type': 1,
                'invalid_start_utc': 1, 'invalid_downstream_status': 1,
                'requests': 1,
            })
            self.assertEqual(issues, [])
            self.assertEqual(cursor['offset'], path.stat().st_size)

    def test_default_client_attribution_ignores_forwarded_header(self):
        entry={'ClientHost':'192.0.2.1','request_X-Forwarded-For':'203.0.113.9'}
        self.assertEqual(traffic.client_address(entry),("192.0.2.1",None))

    def test_trusted_proxy_uses_closest_untrusted_address(self):
        policy=traffic.compile_client_policy({'client_attribution':{
            'trusted_proxies':['192.0.2.0/24','2001:db8::/32'],
            'forwarded_field':'request_X-Forwarded-For','max_hops':4,
        }})
        entry={'ClientHost':'192.0.2.10','request_X-Forwarded-For':'198.51.100.8, 192.0.2.20'}
        self.assertEqual(traffic.client_address(entry,policy),("198.51.100.8",None))

    def test_untrusted_peer_cannot_spoof_forwarded_address(self):
        policy=traffic.compile_client_policy({'client_attribution':{
            'trusted_proxies':['192.0.2.0/24'],
            'forwarded_field':'request_X-Forwarded-For',
        }})
        entry={'ClientHost':'198.51.100.2','request_X-Forwarded-For':'203.0.113.9'}
        self.assertEqual(traffic.client_address(entry,policy),("198.51.100.2",None))

    def test_invalid_forwarded_chain_falls_back_with_coverage_issue(self):
        policy=traffic.compile_client_policy({'client_attribution':{
            'trusted_proxies':['192.0.2.0/24'],
            'forwarded_field':'request_X-Forwarded-For',
        }})
        entry={'ClientHost':'192.0.2.10','request_X-Forwarded-For':'not-an-ip'}
        self.assertEqual(traffic.client_address(entry,policy),("192.0.2.10",'forwarded chain invalid'))

    def test_invalid_attribution_policy_rejected(self):
        for policy in (
            {'trusted_proxies':[],'forwarded_field':'request_X-Forwarded-For'},
            {'trusted_proxies':['192.0.2.1/24'],'forwarded_field':'request_X-Forwarded-For'},
            {'trusted_proxies':['192.0.2.0/24'],'forwarded_field':'ClientHost'},
        ):
            with self.subTest(policy=policy),self.assertRaises(ValueError):
                traffic.compile_client_policy({'client_attribution':policy})
    def test_collect_rotation(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'access.json'; p.touch(); now=time.time()
            c,*_=traffic.collect(p,None,100000,now)
            line=json.dumps(dict(StartUTC=datetime.datetime.fromtimestamp(now,datetime.timezone.utc).isoformat(),DownstreamStatus=503,ClientHost='192.0.2.1'))+'\n'
            p.write_text(line); p.rename(Path(str(p)+'.1')); p.write_text(line)
            c,n,ips,issues=traffic.collect(p,c,100000,now)
            self.assertEqual(n['5xx'],2); self.assertEqual(ips['192.0.2.1'],2); self.assertFalse(issues)
            _,n,_,_=traffic.collect(p,c,100000,now); self.assertEqual(n['requests'],0)
    def test_partial(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'access.json'; p.touch(); c,*_=traffic.collect(p,None,100000,time.time()); p.write_text('{')
            c,n,_,_=traffic.collect(p,c,100000,time.time()); self.assertEqual(c['offset'],0)
    def test_gap(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'access.json'; p.touch(); c,*_=traffic.collect(p,None,100000,time.time()); p.rename(Path(d)/'lost'); p.touch()
            _,_,_,issues=traffic.collect(p,c,100000,time.time()); self.assertTrue(issues)

    def test_traefik_nanosecond_timestamp(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'access.json'
            p.touch()
            now = time.time()

            c, *_ = traffic.collect(p, None, 100000, now)

            stamp = datetime.datetime.fromtimestamp(
                now, datetime.timezone.utc
            ).strftime('%Y-%m-%dT%H:%M:%S.%f') + '123Z'

            line = json.dumps(dict(
                StartUTC=stamp,
                DownstreamStatus=200,
                ClientHost='192.0.2.1',
                RouterName='next-router@file',
                Duration=43221613
            )) + '\n'

            p.write_text(line * 10)

            c, n, ips, issues = traffic.collect(
                p, c, 100000, now
            )

            self.assertEqual(n['requests'], 10)
            self.assertEqual(ips['192.0.2.1'], 10)
            self.assertEqual(n['4xx'], 0)
            self.assertEqual(n['5xx'], 0)
            self.assertFalse(issues)

            _, n, _, _ = traffic.collect(
                p, c, 100000, now
            )
            self.assertEqual(n['requests'], 0)
