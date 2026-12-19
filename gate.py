import base64, ipaddress, json, re, time, urllib.request as url, os
from pathlib import Path
ROOT=Path(__file__).resolve().parent
DATA=ROOT/'data'
EXE=ROOT/'bin'/'mihomo.exe'
CSV=DATA/'gate.csv'
from sources import public,parse_us,extract_us,EXTRA_FEEDS
import networks as nw
US_FILE=DATA/'us.yaml'
VOLUNTEERS=DATA/'volunteers.json'
# Adapted from upstream/worker/worker.js parseVpnGateCsv + parseOvpnConfig.
def parse(raw):
    found={}
    for line in raw.decode('utf8','replace').splitlines():
        parts=line.split(',')
        if len(parts)<15 or not public(parts[1]): continue
        ip=parts[1]
        try:
            cc=parts[6].upper()
            if not re.fullmatch('[A-Z]{2}',cc): continue
            cfg=base64.b64decode(parts[-1].strip(),validate=True).decode('utf8','replace')
            def param(key):
                m=re.search(r'(?im)^'+key+r'[ \t]+([^\r\n]+)',cfg)
                return m[1].strip() if m else ''
            host,port,*_=param('remote').split()
            proto=param('proto').lower().split('-')[0]
            if host!=ip or not 1<=int(port)<=65535 or proto not in ('tcp','udp') or param('dev')=='tap': continue
            p=dict(name='Gate',type='openvpn',server=ip,port=int(port),proto=proto,udp=True)
            for k in ('ca','cert','key','tls-crypt','tls-auth'):
                match=re.search('<'+k+'>(.*?)</'+k+'>',cfg,re.S)
                if match: p[k]=match[1].strip()+'\n'
            if 'ca' not in p: continue
            for k in ('cipher','auth','comp-lzo'):
                if param(k): p[k]=param(k)
            if 'tls-auth' in p and param('key-direction'): p['key-direction']=int(param('key-direction'))
            s=dict(cc=cc,ip=ip,score=int(parts[2]),speed=int(parts[4]),proxy=p)
            if ip not in found or proto=='tcp': found[ip]=s
        except (ValueError,IndexError): pass
    return sorted(found.values(),key=lambda s:-s['score'])

def config(s,port):
    return {'mixed-port':port,'bind-address':'127.0.0.1','allow-lan':False,'mode':'rule','log-level':'info',
            'ipv6':False,'proxies':[s['proxy']],'rules':['MATCH,Gate'],'tun':{'enable':False}}

import concurrent.futures as futures
import contextlib, statistics, random, socket, subprocess, tempfile, threading, hashlib
import socketserver, select, ctypes, shutil

HOST='127.0.0.1'
PORT=17890
SAMPLE=512*1024
HISTORY_AGE=7*86400
WEB_URL='https://example.com/'

IP_URL='https://api.ipify.org'
FEED='https://www.vpngate.net/api/iphone/'
SIGNATURE='ae3ac5ffb692123e0ab06a0a2620a73381d945a5222ed9c3a843038e0c203db0'
HISTORY=DATA/'us-checks.json'
DATA.mkdir(exist_ok=True)

def check_binary():
    if not EXE.is_file():
        raise RuntimeError('缺少 Mihomo 内核。请在项目目录执行 py -3.14 -X utf8 install_core.py。')
    if hashlib.sha256(EXE.read_bytes()).hexdigest()!=SIGNATURE:
        raise RuntimeError('Mihomo 文件校验失败，请检查 bin 目录。')

def read_json(file):
    try: return json.loads(file.read_text('utf-8'))
    except (ValueError,OSError): return {}

def save(file,data):
    tmp=file.with_suffix('.tmp')
    tmp.write_bytes(data if isinstance(data,bytes) else json.dumps(data).encode())
    tmp.replace(file)

# Pinned bootstrap addresses avoid virtual DNS. Normal TLS hostname checks stay on.
def direct(host,path,addresses,limit=1600000):
    # Metadata lookups should not block working connections for tens of seconds.
    timeout=3 if host in ('api.ipquery.io','api.ip2location.io','ipv4.icanhazip.com','ip.3322.net') else 12
    for addr in addresses:
        if not public(addr):continue
        try:
            args=[str(Path(os.environ['SystemRoot'])/'System32'/'curl.exe'),'-q','--proxy','','--noproxy','*',
                  '-4','-fsS','--resolve',f'{host}:443:{addr}','--max-filesize',str(limit),
                  '--connect-timeout','4','--max-time',str(timeout),'https://'+host+path]
            return subprocess.check_output(args,stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW,timeout=timeout+2)
        except (OSError,subprocess.SubprocessError):continue
    raise RuntimeError('直连请求失败')

def download_feed(repo,branch,path):
    try:
        doc=direct('api.github.com',f'/repos/{repo}/contents/{path}?ref={branch}',['20.205.243.168'],2200000)
        raw=base64.b64decode(json.loads(doc)['content'])
        if not raw:raise ValueError()
        return raw
    except (RuntimeError,KeyError,ValueError):
        return direct('cdn.jsdelivr.net',f'/gh/{repo}@{branch}/{path}',['104.16.179.112','104.16.180.112'])

def refresh_us():
    raw=download_feed('Au1rxx/free-vpn-subscriptions','main','output/by-country/clash-US.yaml')
    if not parse_us(raw):raise ValueError('没有可识别的美国节点')
    if US_FILE.exists():save(DATA/'us-previous.yaml',US_FILE.read_bytes())
    save(US_FILE,raw)

def refresh_extra():
    file=DATA/'extra-us.json'
    previous=read_json(file).get('feeds',{})
    def pull(feed):
        try:
            rows=extract_us(download_feed(*feed),feed[2].startswith('region/'))
            if rows:return rows
        except Exception:pass
        return previous.get(feed[0],[])
    with futures.ThreadPoolExecutor(3) as pool:
        feeds=dict(zip((f[0] for f in EXTRA_FEEDS),pool.map(pull,EXTRA_FEEDS)))
    if not any(feeds.values()):raise RuntimeError('附加订阅不可达')
    save(file,{'feeds':feeds,'proxies':sum(feeds.values(),[])})

def merge_volunteers(feeds):
    # Keep CSV records only. Reparse their limited OpenVPN fields on every load.
    now=time.time()
    stored={ip:r for ip,r in read_json(VOLUNTEERS).items() if now-r['ts']<21600}
    for raw,stamp in feeds:
        if not raw or now-stamp>21600:continue
        for line in raw.splitlines():
            if b',US,' not in line or len(line)>64000:continue
            for n in parse(line):
                if n['cc']=='US' and stored.get(n['ip'],{}).get('ts',0)<stamp:
                    stored[n['ip']]={'line':line.decode('utf8','replace'),'ts':stamp}
    if stored:save(VOLUNTEERS,stored)

def refresh_volunteers():
    def fetch(host):
        try:
            if host=='mirror':
                return direct('cdn.jsdelivr.net','/gh/AbolDev/vpngate-mirror@main/vpngate.csv',
                              ['104.16.179.112','104.16.180.112'],4000000)
            if host=='cdn.jsdelivr.net':
                return direct(host,'/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv',
                              ['104.16.179.112','104.16.180.112'],4000000)
            import urllib.request
            path='/api/iphone/' if host=='www.vpngate.net' else '/gh/GeorgeXie2333/vpngate-list-mirror@latest/data/vpngate.csv'
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open('https://'+host+path,timeout=9) as response:
                return response.read(4000000)
        except (OSError,ValueError,RuntimeError):return b''
    with futures.ThreadPoolExecutor(4) as pool:
        data=list(pool.map(fetch,['www.vpngate.net','cdn.jsdelivr.net','fastly.jsdelivr.net','mirror']))
    merge_volunteers([(d,time.time()) for d in data if d.startswith(b'*vpn_servers')])

def volunteer_nodes():
    for entry in read_json(VOLUNTEERS).values():
        if time.time()-entry['ts']<21600:
            yield from parse(entry['line'].encode())

def load_nodes(refresh=False):
    warning=''
    if refresh:
        with futures.ThreadPoolExecutor(3) as pool:
            jobs=[pool.submit(fn) for fn in (refresh_us,refresh_extra,refresh_volunteers)]
            for job in jobs:
                try:job.result()
                except Exception:warning='部分订阅未更新，保留原缓存。'
    found={}
    history=read_json(HISTORY)
    for file in (US_FILE,DATA/'extra-us.json',DATA/'us-previous.yaml'):
        if file.exists():
            try:
                for s in parse_us(file.read_bytes()):
                    if file.name!='us-previous.yaml' or s['ip'] in history:
                        found.setdefault(s['ip'],s)
            except Exception:warning='订阅读取失败，已尝试备用缓存。'
    for s in volunteer_nodes():
        if s['cc']=='US':found.setdefault(s['ip'],s)
    if CSV.exists() and time.time()-CSV.stat().st_mtime<21600:
        for s in parse(CSV.read_bytes()):
            if s['cc']=='US':found.setdefault(s['ip'],s)
    if not found:raise ValueError('没有可用的订阅缓存，请刷新。')
    # Defer network classification until there is an actual egress to check.
    return list(found.values()),warning

def available(s,timeout=2):
    try:
        with socket.create_connection((s['ip'],s['proxy']['port']),timeout): return True
    except OSError: return False

def request(port,site=IP_URL,timeout=11,download=False):
    if not port:raise ValueError('缺少隧道端口')
    args=[str(Path(os.environ['SystemRoot'])/'System32'/'curl.exe'),'-q','-4','-fsS','--max-time',str(timeout),
          '--proxy',f'http://{HOST}:{port}' , '--noproxy','']
    if download: args+=['--max-filesize',str(SAMPLE),'-o','NUL','-w','%{size_download} %{speed_download}']
    else: args+=['--max-filesize','8192']
    return subprocess.check_output(args+[site],stderr=subprocess.DEVNULL,creationflags=subprocess.CREATE_NO_WINDOW,
                                   timeout=timeout+2).decode('utf8','replace').strip()

def get_ip(port=None):
    if port:
        return us_trace(port)
    for host,ips in [('ipv4.icanhazip.com',['104.16.184.241','104.16.185.241']),('ip.3322.net',['118.184.169.46'])]:
        try:
            ip=direct(host,'/',ips,8192).decode().strip()
            if public(ip):return ip
        except (RuntimeError,ValueError):pass
    try:
        trace=direct('1.1.1.1','/cdn-cgi/trace',['1.1.1.1'],8192).decode()
        ip=dict(line.split('=',1) for line in trace.splitlines() if '=' in line).get('ip','')
        if public(ip):return ip
    except (RuntimeError,ValueError):pass
    raise RuntimeError('无法取得直连对照地址，请稍后重试。')

def us_trace(port):
    for site in ('https://1.1.1.1/cdn-cgi/trace','https://www.cloudflare.com/cdn-cgi/trace'):
        try:raw=request(port,site,5)
        except (OSError,subprocess.SubprocessError):continue
        fields=dict(line.split('=',1) for line in raw.splitlines() if '=' in line)
        if fields.get('loc') and fields['loc']!='US':
            raise RuntimeError('当前出口不在美国。')
        if fields.get('loc')=='US' and public(fields.get('ip','')):
            return fields['ip']
    raise RuntimeError('无法通过隧道验证美国出口。')

def web_check(port):
    # Exercise remote DNS + TLS on a separate domain, not only an IP literal.
    for site,marker in ((WEB_URL,'Example Domain'),('https://www.apple.com/library/test/success.html','<title>Success</title>')):
        try:
            if marker in request(port,site,5):return
        except (OSError,subprocess.SubprocessError):pass
    raise RuntimeError('美国出口可达，但实际 HTTPS 网页未通过检查。')

def speed(port):
    data=request(port,f'https://speed.cloudflare.com/__down?bytes={SAMPLE}',7,True)
    length,rate=map(float,data.split())
    if length!=SAMPLE: raise RuntimeError('测速响应不完整')
    return round(rate*8/1e6,2)

def child_job():
    # Closing the GUI (including abnormal process termination) closes this job.
    k=ctypes.WinDLL('kernel32',use_last_error=True)
    k.CreateJobObjectW.restype=ctypes.c_void_p
    h=ctypes.c_void_p(k.CreateJobObjectW(None,None))
    info=ctypes.create_string_buffer(144)
    ctypes.c_uint32.from_buffer(info,16).value=0x2000
    if not h.value or not k.SetInformationJobObject(h,9,info,144): raise ctypes.WinError(ctypes.get_last_error())
    return k,h

JOB=child_job()

class Tunnel:
    def __init__(self,node):
        self.node=node
        self.proc=None
        self.work=Path(tempfile.mkdtemp(dir=DATA,prefix='run-'))
        try:
            with socket.socket() as sock:
                sock.bind((HOST,0))
                self.port=sock.getsockname()[1]
            cfg=config(node,self.port)
            cfg['log-level']='warning'
            cfgfile=self.work/'config.yaml'
            cfgfile.write_text(json.dumps(cfg),'utf8')
            self.proc=subprocess.Popen([EXE,'-d',self.work,'-f',cfgfile],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                                       creationflags=subprocess.CREATE_NO_WINDOW)
            k,h=JOB
            if not k.AssignProcessToJobObject(h,ctypes.c_void_p(int(self.proc._handle))):
                raise ctypes.WinError(ctypes.get_last_error())
            for _ in range(60):
                if self.proc.poll()!=None: raise RuntimeError('内核启动失败')
                try:
                    with socket.create_connection((HOST,self.port),.1): return
                except OSError: time.sleep(.05)
            raise RuntimeError('内核未就绪')
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=3)
        shutil.rmtree(self.work,ignore_errors=True)

    def verify(self,exclude):
        start=time.monotonic()
        ip=us_trace(self.port)
        if not public(ip) or ip in exclude: raise RuntimeError('未验证到不同的公网出口')
        web_check(self.port)
        self.ip=ip
        self.blocked=set(exclude)
        self.ms=round((time.monotonic()-start)*1000)
        return self

class Forward(socketserver.BaseRequestHandler):
    def handle(self):
        tunnel=self.server.active
        if not tunnel or tunnel.proc.poll()!=None: return
        try:
            with socket.create_connection((HOST,tunnel.port),3) as remote:
                remote.settimeout(None)
                ends=(self.request,remote)
                while self.server.active is tunnel:
                    ready,_,_=select.select(ends,[],[],2)
                    for src in ready:
                        buf=src.recv(65536)
                        if not buf: return
                        ends[src is self.request].sendall(buf)
        except OSError: pass

class Bridge(socketserver.ThreadingTCPServer):
    daemon_threads=True
    active=None
    def __init__(self):
        super().__init__((HOST,PORT),Forward)
        threading.Thread(target=self.serve_forever,args=(.1,),daemon=True).start()

    def switch(self,tunnel):
        prev,self.active=self.active,tunnel
        if prev: prev.close()

    def stop(self):
        self.switch(None)
        self.shutdown()
        self.server_close()


def recent_history():
    return {k:v for k,v in read_json(HISTORY).items() if time.time()-v.get('ts',0)<HISTORY_AGE}

def ordered(nodes,history):
    def rank(s):
        h=history.get(s['ip'],{})
        recent=time.time()-h.get('web_ok',0)<86400
        tested=h.get('bytes')==SAMPLE and time.time()-h.get('tested',0)<86400
        return (not recent,not h,not tested,-h.get('speed',0) if tested else 0,h.get('ms',99999))
    return sorted(nodes,key=rank)

def hint(node,history,cache):
    last=history.get(node['ip'],{})
    return cache.get(last.get('exit',node['ip']),{}).get('kind','unknown')

def residential_pool(nodes,history,cache):
    def tier(n):
        k=hint(n,history,cache)
        if k=='home':return 0
        if n['proxy']['type']=='openvpn' and k not in ('dc','flagged'):return 1
        return 2
    return sorted([n for n in ordered(nodes,history) if tier(n)<2],key=tier)

def exit_profile(ip):
    return nw.profile(ip,direct,public)

def check_exit(t,require_home):
    t.profile=exit_profile(t.ip)
    if not require_home:return True
    if t.profile['kind']!='home':return False
    # A second destination must see the same address, not a rotating datacenter pool.
    return request(t.port,IP_URL,9)==t.ip

def find_tunnel(nodes,exclude,cancel,report,history,manual=False,policy=nw.PREFER,quick=False):
    """Prioritize measured US broadband candidates, then the established speed pool."""
    check_binary()
    if policy not in nw.OPTIONS.values():raise ValueError('未知选线策略')
    if not nodes:raise RuntimeError('没有匹配的候选节点。')
    blocked=set(exclude)|{get_ip()}
    ranked=ordered(nodes,history)
    cache=nw.cached()
    if manual:
        phases=[(policy==nw.STRICT,ranked[:1])]
    else:
        homes=residential_pool(ranked,history,cache)
        phases=[] if policy==nw.FAST else [(True,homes[:28])]
        if policy!=nw.STRICT:
            known=[s for s in ranked if s['ip'] in history]
            new=[s for s in ranked if s['ip'] not in history and s not in homes]
            random.shuffle(new)
            rest=known+new if quick else known[:5]+new[:2]+known[5:]+new[2:]
            if policy==nw.FAST:rest+= [s for s in homes if s not in rest]
            phases.append((False,rest))
    for residential,candidates in phases:
        if cancel.is_set():return
        if residential:report(f'核验住宅候选  ·  {len(candidates)} 个入口')
        elif policy==nw.PREFER and not manual:report('未找到合格住宅出口，正在验证备用线路')
        if not candidates:continue
        winner=_race(candidates,blocked,cancel,report,history,manual,residential,quick)
        if winner:
            winner.policy=policy
            winner.manual=manual
            winner.fallback=not manual and policy==nw.PREFER and not residential and winner.profile['kind']!='home'
            return winner
    if not cancel.is_set():
        if policy==nw.STRICT:raise RuntimeError('没有通过复核的美国住宅候选，未连接备用线路。')
        if manual:raise RuntimeError('所选节点未通过美国出口或网页检查，请尝试快速连接。')
        raise RuntimeError('未找到可用美国出口，请刷新或更换节点。')

def _race(candidates,blocked,cancel,report,history,manual,residential,quick=False):
    def attempt(s):
        if cancel.is_set():return
        if s['proxy'].get('proto')!='udp' and not available(s,2.5):return
        if cancel.is_set():return
        t=Tunnel(s)
        try:
            t.verify(blocked)
            if residential and not check_exit(t,True):
                t.close()
                return
            return t
        except (RuntimeError,subprocess.SubprocessError,OSError):
            t.close()

    def measure(t):
        try:
            rate=speed(t.port)
            if rate<=0:return False
            t.samples.append(rate)
            t.rate=round(statistics.median(t.samples),2)
            record(t,t.rate)
            return True
        except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):
            return False

    def retire(f):
        # A quick connection must not wait for unrelated timed-out probes.
        if f.cancelled() or f.exception() is not None:return
        other=f.result()
        if other:other.close()

    pool_size=7
    limit=min(126,len(candidates))
    held=[]
    try:
        for i in range(0,limit,pool_size):
            if cancel.is_set():return
            phase='住宅候选' if residential else '美国线路'
            report(f'核验{phase}  ·  {i+1}–{min(i+pool_size,limit)} / {limit}')
            pool=futures.ThreadPoolExecutor(pool_size)
            tasks=[]
            try:
                tasks=[pool.submit(attempt,s) for s in candidates[i:min(i+pool_size,limit)]]
                for f in futures.as_completed(tasks):
                    try:t=f.result()
                    except (RuntimeError,OSError):continue
                    if t:
                        t.samples=[]
                        held.append(t)
                        if quick:
                            for pending in tasks:
                                if pending is not f:pending.add_done_callback(retire)
                            break
            finally:
                pool.shutdown(wait=not quick,cancel_futures=True)
            if cancel.is_set():return
            if held and (manual or quick):
                best=min(held,key=lambda t:t.ms)
                if not residential:check_exit(best,False)
                if cancel.is_set():return
                held.remove(best)
                return best
            if i+pool_size<limit and (residential or (len(held)<4 and i<15)):continue
            if not held:continue
            # Each candidate has its own kernel. No concurrent bandwidth tests.
            shortlist=[]
            def priority(t):
                h=history.get(t.node['ip'],{})
                measured=h.get('bytes')==SAMPLE and time.time()-h.get('tested',0)<86400
                return (not measured,-h.get('speed',0) if measured else 0,t.ms)
            held.sort(key=priority)
            testing=held if residential else held[:5]
            for j,t in enumerate(testing,1):
                if cancel.is_set():return
                report(f'实测下载  {j}/{len(testing)}  ·  {t.node["ip"]}')
                if measure(t):shortlist.append(t)
            finalists=sorted(shortlist,key=lambda t:-t.rate)[:2]
            for round_id,order in enumerate([finalists,finalists[::-1]],2):
                for t in order:
                    if cancel.is_set():return
                    report(f'第 {round_id}/3 轮  ·  {t.node["ip"]}  ·  上次 {t.samples[-1]:.2f} Mbps')
                    measure(t)
            if cancel.is_set():return
            # A relay failing retests must not win on its first, possibly anomalous sample.
            qualified=[t for t in finalists if len(t.samples)==3]
            fallbacks=[t for t in shortlist if t not in finalists]
            measured=sorted(qualified,key=lambda t:(-t.rate,t.ms))+sorted(fallbacks,key=lambda t:-t.rate)
            # A slow or blocked speed service does not invalidate a working web tunnel.
            for t in measured+sorted((x for x in held if x not in measured),key=lambda x:x.ms):
                if cancel.is_set():return
                try:
                    t.verify(blocked)
                    if not check_exit(t,residential):continue
                except (OSError,RuntimeError,subprocess.SubprocessError):continue
                if t not in measured:
                    t.rate=0
                    t.samples=[]
                    report('下载测速未完成，已重新验证美国出口与 HTTPS 网页。')
                else:report(f'已选择 {t.node["ip"]}  ·  {t.rate:.2f} Mbps')
                try:record(t,t.rate)
                except OSError:pass
                held.remove(t)
                return t
            for t in held:t.close()
            held.clear()
    finally:
        for t in held:t.close()
    return None

def record(t,rate=None):
    h=recent_history()
    key=t.node['ip']
    old=h.get(key,{})
    samples=getattr(t,'samples',None)
    h[key]=dict(ms=t.ms,exit=t.ip,ts=time.time(),web_ok=time.time(),network=getattr(t,'profile',{}),speed=rate or old.get('speed',0),
                samples=list(samples) if samples else old.get('samples',[]),
                tested=time.time() if rate else old.get('tested',0),
                bytes=SAMPLE if rate else old.get('bytes',0))
    save(HISTORY,h)
    return h
