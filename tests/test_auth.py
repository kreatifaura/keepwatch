import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import auth
class Tests(unittest.TestCase):
    def test_clean(self):
        e=auth.clean({'pk':1,'created':'2026-11-18T00:00:00.123456789Z','action':'login_failed','context':{'password':'SECRET'},'client_ip':'1.2.3.4'})
        self.assertNotIn('SECRET',str(e))
    def test_baseline(self):
        s={'outbox':[]}; e={'id':'a','action':'secret_view','model':'','ip':'unknown','time':1}; auth.audit(s,[e],1); self.assertEqual(s['outbox'],[]); auth.audit(s,[e],2); self.assertEqual(s['outbox'],[])
    def test_dedup(self):
        s={'outbox':[],'audit_seen':[]}; e={'id':'a','action':'secret_view','model':'','ip':'unknown','time':1}; auth.audit(s,[e],1); auth.audit(s,[e],2); self.assertEqual(len(s['outbox']),1)

    def test_sensitive(self):
        self.assertTrue(auth.sensitive({'action':'secret_view'}))
    def test_routine_model(self):
        self.assertFalse(auth.sensitive({'action':'model_updated','model':'other.model'}))
    def test_sensitive_model(self):
        self.assertTrue(auth.sensitive({'action':'model_updated','model':'authentik_core.user'}))
    def test_expiry_overlap(self):
        import datetime as dt
        s={'outbox':[]}; cfg={'token_expiry':'2027-11-18'}
        for _ in range(5): auth.expiry(s,cfg,dt.date(2027,11,17))
        self.assertEqual(len(s['outbox']),1)
    def test_expiry_renewal(self):
        import datetime as dt
        s={'outbox':[]}
        auth.expiry(s,{'token_expiry':'2027-11-18'},dt.date(2027,11,17))
        auth.expiry(s,{'token_expiry':'2028-11-18'},dt.date(2028,11,17))
        self.assertEqual(len(s['outbox']),2)
    def test_overlap_ssh(self):
        s={'outbox':[]}; events=[{'id':str(i),'kind':'failure','ip':'1.2.3.4','connection':str(i),'time':1000} for i in range(15)]
        auth.ssh(s,{'updated':1000,'gap':0,'events':events},{'known_ssh_ips':[]},1000)
        self.assertEqual(len(s['outbox']),1)
    def test_backoff(self):
        from unittest.mock import patch
        s={'outbox':[]}
        with patch.object(auth,'fetch',side_effect=RuntimeError):
            auth.poll(s,{},100); auth.poll(s,{},160)
        self.assertEqual(s['next_poll'],280)
    def test_pagination_overlap(self):
        a={'id':'a','time':20}; b={'id':'b','time':10}; c={'id':'c','time':1}
        pages={1:([a,b],2),2:([b,c],None)}
        self.assertEqual(auth.collect_pages(pages.__getitem__,5),[b,a])
    def test_pagination_limit(self):
        with self.assertRaises(auth.CoverageGap): auth.collect_pages(lambda p:([{'id':str(p),'time':100-p}],p+1),0,2)
    def test_moving_head(self):
        from unittest.mock import Mock
        a={'id':'a','time':20}; b={'id':'b','time':10}; c={'id':'c','time':30}
        with self.assertRaises(auth.CoverageGap): auth.collect_pages(Mock(side_effect=[([a],2),([b],None),([c],2)]),0)
    def test_initial_page_only(self):
        from unittest.mock import Mock
        read=Mock(return_value=([{'id':'a','time':20}],2)); auth.collect_pages(read,None); read.assert_called_once_with(1)
    def test_permission_severity(self):
        self.assertEqual(auth.severity({'action':'model_updated','model':'guardian.rolemodelpermission'}),'CRITICAL')
    def test_mfa_severity(self):
        self.assertEqual(auth.severity({'action':'model_deleted','model':'authentik_stages_authenticator_totp.totpdevice'}),'WARNING')
    def test_gap_checkpoint(self):
        from unittest.mock import patch
        s={'outbox':[],'last_poll':50}
        with patch.object(auth,'fetch',side_effect=auth.CoverageGap): auth.poll(s,{},100)
        self.assertEqual(s['last_poll'],50)
        self.assertIn('coverage incomplete',s['outbox'][0])
        self.assertEqual(
            s['coverage_reasons']['audit']['api_unavailable']['count'],1
        )

    def test_pagination_reason_is_bounded_and_nonsecret(self):
        from unittest.mock import patch
        s={'outbox':[],'last_poll':50}
        with patch.object(
            auth,'fetch',side_effect=auth.CoverageGap('moving head')
        ):
            auth.poll(s,{},100)
        self.assertEqual(s['coverage_reasons'],{
            'audit': {'moving_snapshot': {'count':1,'last':100}}
        })

    def test_ssh_journal_gap_reason(self):
        s={'outbox':[],'gap':1}
        auth.ssh(s,{'updated':100,'gap':2,'events':[]},{'known_ssh_ips':[]},100)
        self.assertEqual(
            s['coverage_reasons']['ssh']['journal_gap']['count'],1
        )


class TestAuthLocationWiring(unittest.TestCase):
    """Multi-source alerts receive the loaded intelligence snapshot."""

    INTEL = {"192.0.2.10": {"country_flag": "🇺🇸", "country_code": "US",
                            "country_name": "United States", "asn": 15169,
                            "network_owner": "Google LLC", "fail2ban": None}}

    def test_failed_logins_alert_shows_location(self):
        s = {'outbox': [], 'audit_seen': []}
        events = [{'id': str(i), 'action': 'login_failed', 'model': '',
                   'ip': '192.0.2.10', 'time': 1000} for i in range(6)]
        auth.audit(s, events, 1000, self.INTEL)
        text = "\n".join(str(item) for item in s['outbox'])
        self.assertIn("192.0.2.10 🇺🇸 US AS15169 (6)", text)

    def test_distributed_alert_shows_location(self):
        events = [{'id': 'e%d' % i, 'kind': 'failure', 'ip': '192.0.2.%d' % (10 + i),
                   'connection': 'c%d' % i, 'time': 1000, 'root': False}
                  for i in range(20)]
        feed = {'updated': 1000, 'gap': 0, 'events': events}
        s = {'outbox': [], 'ssh_seen': [], 'gap': 0}
        auth.ssh(s, feed, {'known_ssh_ips': []}, 1000, self.INTEL)
        text = "\n".join(str(item) for item in s['outbox'])
        self.assertIn("Possible distributed SSH scanning", text)
        self.assertIn("192.0.2.10 🇺🇸 US AS15169 (1)", text)
        self.assertIn("192.0.2.11 location unavailable (1)", text)
