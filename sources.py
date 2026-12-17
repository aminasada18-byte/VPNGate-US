"""Allowlisted import of public US endpoints. No executable config or provider rules."""
from pathlib import Path
import ipaddress, re, json, base64, uuid, itertools, yaml

EXTRA_FEEDS=[
    ('passionsu-su/free-nodes','main','region/clash/us.yaml'),
    ('peasoft/NoMoreWalls','master','list.meta.yml'),
    ('jifeng250/free-nodes','main','clash.yaml'),
]

def extract_us(raw, regional=False):
    # Ignore subscription-level routing, DNS and scripts.
    if len(raw)>1_500_000:raise ValueError('订阅文件过大')
    items=yaml.load(raw,Loader=getattr(yaml,'CSafeLoader',yaml.SafeLoader))['proxies']
    out=[]
    for r in items[:2500]:
        try:
            if not regional and not re.search(r'🇺🇸|美国|美國|\bUSA?\b|United States',str(r.get('name','')),re.I):
                continue
            if safe_node(r):out.append(r)
        except (TypeError,AttributeError,KeyError,ValueError):
            continue
    return out

def public(ip):
    try:
        addr=ipaddress.IPv4Address(ip)
        return addr.is_global and not addr.is_multicast and not str(addr).startswith('44.')
    except (ValueError,TypeError): return False

def safe_node(row):
    kind=row.get('type')
    server=row['server']
    if not isinstance(server,str) or not public(server):return
    port=row['port']
    if type(port)!=int or not 1<=port<=65535: return
    p=dict(server=server,port=port,name='Gate',type=kind)
    if kind=='ss':
        if row.get('cipher') not in ('aes-256-gcm','aes-128-gcm','chacha20-ietf-poly1305','2022-blake3-chacha20-poly1305','2022-blake3-aes-256-gcm','2022-blake3-aes-128-gcm') or row.get('plugin'):return
        password=row['password']
        if not isinstance(password,str) or not 1<=len(password)<=512: return
        p.update(cipher=row['cipher'],password=password)
    elif kind in ('vless','vmess'):
        if row.get('network','tcp') not in ('tcp','raw','ws'):return
        p.update(network='tcp',uuid=str(uuid.UUID(row['uuid'])))
        if kind=='vmess':
            if row.get('cipher')!='auto' or row.get('alterId',0)!=0:return
            p.update(cipher='auto',alterId=0)
        if row.get('tls') is True:
            sni=row['servername']
            if not re.fullmatch(r'[A-Za-z0-9._-]{1,253}',sni):return
            p.update(tls=True,servername=sni)
        if row.get('network')=='ws':
            if not p.get('tls'):return
            opts=row.get('ws-opts',{})
            path=opts.get('path','/')
            host=opts.get('headers',{}).get('Host',p['servername'])
            if not re.fullmatch(r'[A-Za-z0-9._-]{1,253}',host) or not re.fullmatch(r'/[!-~]{0,1024}',path):return
            p['network']='ws'
            p['ws-opts']={'path':path,'headers':{'Host':host}}
        elif kind=='vless':
            if not p.get('tls'):return
            opt=row['reality-opts']
            key=opt['public-key']
            sid=str(opt.get('short-id',''))
            if not re.fullmatch('[0-9a-fA-F]{0,16}',sid) or not re.fullmatch('[A-Za-z0-9_-]{43}',key):return
            p['reality-opts']={'public-key':key,'short-id':sid}
            p['client-fingerprint']='chrome'
            if row.get('flow')=='xtls-rprx-vision': p['flow']=row['flow']
    else:return
    return dict(ip=server,cc='US',score=0,speed=0,proxy=p)

def parse_us(data):
    if len(data)>1500000:raise ValueError('订阅体积超过限制')
    raw=json.loads(data) if data.lstrip().startswith(b'{') else yaml.load(data,Loader=getattr(yaml,'CSafeLoader',yaml.SafeLoader))
    bins={'vless':[],'ss':[],'vmess':[]}
    for r in raw['proxies'][:2500]:
        try:
            s=safe_node(r)
            if s:bins[s['proxy']['type']].append(s)
        except (TypeError,ValueError,KeyError,AttributeError):continue
    found={}
    for chunk in itertools.zip_longest(*bins.values()):
        for s in chunk:
            if s:found.setdefault(s['ip'],s)
    return list(found.values())
