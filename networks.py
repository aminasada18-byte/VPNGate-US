"""Conservative network hints for published relays and their measured US exits."""
import json,re,time,threading
from pathlib import Path

PREFER='home_first'
STRICT='home_only'
FAST='fast'
OPTIONS={'住宅优先':PREFER,'仅住宅候选':STRICT,'速度优先':FAST}
LABEL={'home':'住宅候选','dc':'机房','other':'其他网络','flagged':'代理标记','unknown':'未知'}
CACHE=Path(__file__).resolve().parent/'data'/'us-network.json'
LOCK=threading.Lock()
# Known hosting networks. An ISP registration alone does not establish residential service.
HOSTING={212238,60068,63023,30088,397391,27176,14061,16276,31898,9009,24940,63949,32097,30083,40021}
# Selected US fixed-line networks, with positive evidence required from both databases.
ACCESS={7922,7018,20115,20001,11427,11351,10796,7843,12271,33363,22773,701,5650,6128,
        209,11404,10790,17306,30036,46690,19108,10733,19113,11426,11423,
        7029,14265,5652,33651,33650,33668,33667,33657,33490,11492,20214,22759,46375}
FIXED=re.compile(r'comcast|xfinity|charter|spectrum|time warner cable|cox communications|verizon (?:fios|online)|verizon business|frontier communications|optimum|cablevision|centurylink|at&t services|windstream|breezeline|mediacom|sonic(?:\.net| telecom)|consolidated communications|cable one|google fiber|altafiber|ziply fiber',re.I)
HOST=re.compile(r'hosting|datacent(?:er|re)|data[ -]?camp|gthost|datawagon|hop one networks|amazon|digitalocean|oracle|vultr|ovh|hetzner|akamai|cloudflare|microsoft|leaseweb|colo(?:cation|crossing)|vpn|\bvps\b|server|cloud computing|compute engine',re.I)
def cached():
    try:return {k:v for k,v in json.loads(CACHE.read_text('utf8')).items() if v['until']>time.time()}
    except (ValueError,TypeError,KeyError,OSError):return {}

def classify(ip,a,b):
    a=a if a.get('ip')==ip else {}
    b=b if b.get('ip')==ip else {}
    ia=a.get('isp') or {}
    risk=a.get('risk') or {}
    def num(value):
        value=str(value).removeprefix('AS')
        return int(value) if value.isdecimal() else 0
    aa=num(ia.get('asn'))
    ab=num(b.get('asn'))
    org=str(ia.get('isp') or ia.get('org') or b.get('as') or '')[:60]
    names=' '.join(str(v) for v in (org,ia.get('org'),b.get('as')))
    flags=[risk.get(f) for f in ('is_vpn','is_proxy','is_tor','is_mobile','is_datacenter')]+[b.get('is_proxy')]
    kind='unknown'
    if aa in HOSTING or ab in HOSTING or HOST.search(names) or risk.get('is_datacenter') is True:
        kind='dc'
    elif any(v is True for v in flags[:3]+flags[-1:]):kind='flagged'
    elif aa and aa==ab and (a.get('location') or {}).get('country_code')=='US' and b.get('country_code')=='US' and all(v is False for v in flags):
        if aa in ACCESS and FIXED.search(names) and not (aa==701 and 'verizon business' in names.lower()): kind='home'
        else:kind='other'
    return dict(kind=kind,org=org,asn=aa or ab,until=time.time()+(21600 if kind!='unknown' else 300))

def profile(ip,fetch,public,force=False):
    if not public(ip):return dict(kind='unknown',org='',asn=0,until=0)
    with LOCK:
        rec=cached().get(ip)
        if rec and not force:return rec
    def lookup(host,path,addresses):
        try:
            data=json.loads(fetch(host,path,addresses,24000))
            return data if isinstance(data,dict) else {}
        except Exception:return {}
    a=lookup('api.ipquery.io','/'+ip,['40.160.141.224','40.160.90.201'])
    b=lookup('api.ip2location.io','/?ip='+ip,['172.67.73.142','104.26.6.129','104.26.7.129'])
    rec=classify(ip,a,b)
    with LOCK:
        merged=cached()
        merged[ip]=rec
        tmp=CACHE.with_suffix('.new')
        tmp.write_text(json.dumps(merged),'utf8')
        tmp.replace(CACHE)
    return rec
