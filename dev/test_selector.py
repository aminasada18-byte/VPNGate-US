"""Deterministic tests for the direct US download selector."""
from pathlib import Path
import sys,threading,unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import gate as g, networks as nw

class FakeTunnel:
    def __init__(self,node):
        self.node=node
        self.port=node['p']
        self.closed=False
        opened.append(self)
    def verify(self,exclude):
        self.ms=self.port*10
        self.ip=self.node['ip']
        if self.ip in exclude:raise RuntimeError()
        return self
    def close(self):self.closed=True

class Selection(unittest.TestCase):
    def setUp(self):
        global opened
        opened=[]
        self.stop=threading.Event()
        self.nodes=[dict(ip='entry'+str(i),p=i,proxy={'type':'ss'}) for i in range(1,5)]
        self.history={n['ip']:{'speed':1} for n in self.nodes}
        self.data={1:[1],2:[30,1,1],3:[12,13,14],4:[2]}
        self.profile={n['ip']:'dc' for n in self.nodes}
    def pick(self,skip=(),manual=False,policy=nw.PREFER,quick=False):
        def measure(port):
            value=self.data[port].pop(0)
            if value==0:raise RuntimeError()
            return value
        with patch.multiple(g,check_binary=lambda:None,get_ip=lambda:'local',available=lambda *a:True,
                            Tunnel=FakeTunnel,speed=measure,record=lambda *args:None,
                            exit_profile=lambda ip:{'kind':self.profile[ip]},
                            request=lambda port,*a:'entry'+str(port)) :
            return g.find_tunnel(self.nodes,set(skip),self.stop,lambda _:None,self.history,manual,policy,quick)
    def test_quick_no_download(self):
        self.nodes=self.nodes[:1]
        t=self.pick(quick=True)
        self.assertFalse(t.manual)
        self.assertEqual(t.port,1)
        self.assertEqual(self.data[1],[1])
    def test_download_service_unavailable(self):
        self.data={i:[0] for i in self.data}
        t=self.pick()
        self.assertEqual((t.port,t.rate,t.samples),(1,0,[]))
        self.assertTrue(all(x.closed or x is t for x in opened))
    def test_trace_backup(self):
        with patch.object(g,'request',side_effect=[OSError(),'ip=1.2.3.4\nloc=US']):
            self.assertEqual(g.us_trace(5000),'1.2.3.4')
    def test_reject_explicit_non_us(self):
        with patch.object(g,'request',side_effect=['ip=1.2.3.4\nloc=DE','ip=1.2.3.4\nloc=US']) as req:
            with self.assertRaises(RuntimeError):g.us_trace(5000)
            self.assertEqual(req.call_count,1)
    def test_web_probe_requires_real_content(self):
        with patch.object(g,'request',return_value='<html>Blocked</html>'):
            with self.assertRaises(RuntimeError):g.web_check(5000)
        with patch.object(g,'request',side_effect=[OSError(),'<title>Success</title>']):
            g.web_check(5000)
    def test_exit_without_web_access_is_rejected(self):
        with patch.object(g,'us_trace',return_value='1.2.3.4'),patch.object(g,'web_check',side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):g.Tunnel.verify(FakeTunnel(self.nodes[0]),set())
    def test_quick_enforces_strict(self):
        self.nodes[0]['proxy']['type']='openvpn'
        with self.assertRaises(RuntimeError):self.pick(policy=nw.STRICT,quick=True)
        self.assertTrue(all(t.closed for t in opened))
    def test_short_download_cannot_be_reported(self):
        with patch.object(g,'request',return_value='100 1250000'):
            with self.assertRaises(RuntimeError):g.speed(5000)
    def test_new_web_result_beats_stale_high_speed(self):
        h={'entry1':{'web_ok':g.time.time()-90000,'speed':200,'bytes':g.SAMPLE},
           'entry2':{'web_ok':g.time.time(),'ms':1000}}
        self.assertEqual(g.ordered(self.nodes,h)[0]['ip'],'entry2')
    def test_median_over_peak_and_delay(self):
        t=self.pick()
        self.assertEqual((t.port,t.rate),(3,13))
        self.assertEqual([s.port for s in opened if not s.closed],[3])
    def test_retest_failure(self):
        self.data[2]=[50,0,50]
        self.assertEqual(self.pick().port,3)
    def test_manual(self):
        self.nodes=self.nodes[:1]
        self.assertEqual(self.pick(manual=True).port,1)
        self.assertEqual(self.data[1],[1])
    def test_cancel(self):
        self.stop.set()
        self.assertIsNone(self.pick())
        self.assertEqual(opened,[])
    def test_slow_residential_outranks_fast_dc(self):
        self.nodes[0]['proxy']['type']='openvpn'
        self.profile['entry1']='home'
        self.data[1]=[2,1,2]
        t=self.pick()
        self.assertEqual(t.port,1)
        self.assertFalse(t.fallback)
        self.assertEqual(self.data[2],[30,1,1])
    def test_fastest_home(self):
        for n in self.nodes[:3]:n['proxy']['type']='openvpn'
        self.profile['entry2']=self.profile['entry3']='home'
        self.assertEqual(self.pick(policy=nw.STRICT).port,3)
    def test_home_only_blocks_dc_including_manual(self):
        self.nodes=self.nodes[:1]
        self.nodes[0]['proxy']['type']='openvpn'
        for manual in (True,False):
            with self.assertRaises(RuntimeError):self.pick(manual=manual,policy=nw.STRICT)
        self.assertTrue(all(t.closed for t in opened))
    def test_home_fallback(self):
        self.assertTrue(self.pick().fallback)
    def test_inconsistent_metadata(self):
        ip='1.2.3.4'
        a={'ip':ip,'isp':{'asn':'AS7922','isp':'Comcast'},'location':{'country_code':'US'},
           'risk':dict.fromkeys(('is_mobile','is_datacenter','is_proxy','is_vpn','is_tor'),False)}
        b={'ip':ip,'asn':'7922','country_code':'US','is_proxy':False}
        self.assertEqual(nw.classify(ip,a,b)['kind'],'home')
        for bad in ({},dict(b,is_proxy=True),dict(b,asn='12345'),dict(b,country_code='CA')):
            self.assertNotEqual(nw.classify(ip,a,bad)['kind'],'home')
        self.assertEqual(nw.classify(ip,a,dict(b,asn='212238'))['kind'],'dc')
if __name__=='__main__':unittest.main()
