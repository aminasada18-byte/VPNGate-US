"""Optional foreground TUN session. No service installation, no system proxy edits."""
from pathlib import Path
import subprocess as sp
import ctypes, json, tempfile, time, threading, sys
import gate as g
import networks as nw

def confirm_home():
    """Check the real TUN egress again after switching from preflight to system routing."""
    def query(site):
        args=[str(Path(g.os.environ['SystemRoot'])/'System32'/'curl.exe'),'-q','-fsS','-4',
              '--proxy','','--noproxy','*','--max-filesize','8192','--max-time','10',site]
        return sp.check_output(args,timeout=12,stderr=sp.DEVNULL).decode().strip()
    trace=query('https://1.1.1.1/cdn-cgi/trace')
    row=dict(x.split('=',1) for x in trace.splitlines() if '=' in x)
    ip=row.get('ip','')
    if row.get('loc')!='US' or not g.public(ip) or ip!=query(g.IP_URL):return False
    return g.exit_profile(ip)['kind']=='home'

def system_config(node):
    # Only use the single sanitized, verified endpoint, never remote rules or scripts.
    cfg=g.config(node,0)
    cfg.pop('mixed-port')
    cfg['log-level']='warning'
    cfg['tun']={'enable':True,'device':'GateUS','stack':'gvisor','auto-route':True,
                'auto-detect-interface':True,'dns-hijack':['any:53','tcp://any:53'],
                'route-exclude-address':['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16',node['ip']+'/32']}
    cfg['dns']={'enable':True,'ipv6':False,'enhanced-mode':'fake-ip','fake-ip-range':'198.18.0.1/16',
                'nameserver':['https://1.1.1.1/dns-query#Gate','https://1.0.0.1/dns-query#Gate']}
    return cfg

def validate(node,work):
    file=Path(work)/'config.yaml'
    file.write_text(json.dumps(system_config(node)),encoding='utf8')
    args=[str(g.EXE),'-d',str(work),'-f',str(file)]
    sp.run(args+['-t'],check=True,timeout=15)
    return args

def main():
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print('全机模式需要管理员权限。请右键此启动文件，选择「以管理员身份运行」。')
        return
    print('此模式会临时创建 GateUS 虚拟网卡并接管公网 IPv4 路由。')
    print('请先退出其他 VPN 和系统代理，避免冲突。公共出口不适合敏感业务。')
    print('不接管 IPv6 或内网，不提供断线锁定。结束后流量可恢复直连。')
    print('US  住宅优先，找不到时使用高速备用线路（可能是机房）')
    print('HOME  仅住宅候选，找不到则停止。FAST  速度优先。住宅类型是估计值。')
    policy={'US':nw.PREFER,'HOME':nw.STRICT,'FAST':nw.FAST}.get(input('输入 US、HOME 或 FAST 启动，直接回车取消：').strip().upper())
    if not policy:return
    g.check_binary()
    print('正在更新候选并按下载速度选线。前两名将复测，完成后自动启动。')
    nodes,warning=g.load_nodes(not g.US_FILE.exists() or time.time()-g.US_FILE.stat().st_mtime>900)
    if warning:print(warning)
    nodes=[s for s in nodes if s['proxy']['type'] in ('ss','openvpn')]
    candidate=g.find_tunnel(nodes,set(),threading.Event(),print,g.recent_history(),policy=policy)
    try:
        g.record(candidate)
        if candidate.fallback:print('本轮未找到合格住宅出口，使用备用线路。')
        print('网络类型',nw.LABEL[candidate.profile['kind']],candidate.profile.get('org',''))
        print('美国出口',candidate.ip,'  HTTPS 网页已验证')
        if candidate.rate:print('下载速度',candidate.rate,'Mbps')
        else:print('测速未完成，已选择能打开网页的线路。')
        node=candidate.node
    finally:
        candidate.close()
    with tempfile.TemporaryDirectory(dir=g.DATA,prefix='session-') as work:
        node['proxy']['udp']=True
        args=validate(node,work)
        print('正在启动虚拟网卡。可在普通浏览器访问 https://1.1.1.1/cdn-cgi/trace 核对 loc=US。')
        print('保持本窗口打开，按 Ctrl+C 结束全机模式。')
        child=sp.Popen(args)
        try:
            if policy==nw.STRICT:
                time.sleep(3)
                while child.poll() is None:
                    try:verified=confirm_home()
                    except Exception:verified=False
                    if not verified:
                        print('全机出口未通过住宅复核，正在停止隧道。系统可能恢复直连。')
                        break
                    print('全机美国住宅候选已通过复核。')
                    try:child.wait(300)
                    except sp.TimeoutExpired:pass
            else:child.wait()
        except KeyboardInterrupt:
            # The console broadcasts Ctrl+C to the foreground child too.
            try:child.wait(timeout=6)
            except sp.TimeoutExpired:
                child.terminate()
                child.wait()
        finally:
            if child.poll() is None:
                child.terminate()
                child.wait(timeout=5)
if __name__=='__main__':
    try:main()
    except KeyboardInterrupt:pass
    except Exception as exc:print('未能启动或运行中断。',type(exc).__name__,str(exc)[:120])
