"""VPN Gate local dashboard for Windows. No system proxy or network changes."""
import tkinter as tk
from tkinter import ttk, messagebox
import ctypes, queue, threading, time, subprocess, os, sys
from pathlib import Path
import gate as g
import networks as nw

# Only signal a panel in the current desktop session for this folder.
KERNEL=ctypes.WinDLL('kernel32',use_last_error=True)
EVENT='Local\\GatePanel_'+g.hashlib.sha256(str(g.ROOT).encode()).hexdigest()[:20]
KERNEL.CreateEventW.restype=ctypes.c_void_p
KERNEL.OpenEventW.restype=ctypes.c_void_p
stop_signal=None

BG='#F0F4F7'
INK='#142B3B'
MID='#53697A'
GREEN='#007C6C'
WHITE='#FFFFFF'
FONT='Microsoft YaHei UI'
COUNTRY={'US':'美国'}
MODES={'全部协议':'','Shadowsocks':'ss','VMess':'vmess','VLESS':'vless','OpenVPN':'openvpn'}
def label(parent,text,size=10,color=INK,bold=False,**kw):
    return tk.Label(parent,text=text,font=(FONT,size,'bold' if bold else 'normal'),bg=parent['bg'],fg=color,anchor='w',**kw)

def button(parent,text,fn,primary=False):
    return tk.Button(parent,text=text,command=fn,font=(FONT,10,'bold'),bg=GREEN if primary else '#E1EBEF',
                     fg=WHITE if primary else INK,relief='flat',borderwidth=0,padx=15,pady=8,cursor='hand2',
                     activebackground='#BCE5DD',disabledforeground='#93A5B3')

class Dashboard:
    def __init__(self,root):
        self.root=root
        root.title('美国直连   /   本地节点管理器')
        root.configure(bg=BG)
        root.geometry('994x700')
        root.minsize(940,650)
        self.nodes=[]
        self.bridge=None
        self.events=queue.Queue()
        self.busy=False
        self.cancel=threading.Event()
        self.history=g.recent_history()
        self.auto_start='--connect' in sys.argv
        self.next_probe=0
        self.probing=None
        self.missed=0
        self.last_attempt=0
        self.status=tk.StringVar(value='正在读取节点')
        self.priority=tk.StringVar(value='住宅优先')
        self.mode=tk.StringVar(value=next(iter(MODES)))
        self.clean=tk.BooleanVar()
        style=ttk.Style(root)
        style.theme_use('clam')
        style.configure('Treeview',font=(FONT,10),rowheight=34,borderwidth=0,background=WHITE,foreground=INK,fieldbackground=WHITE)
        style.map('Treeview',background=[('selected','#C6EDE6')],foreground=[('selected','#104C44')])
        style.configure('Treeview.Heading',font=(FONT,9,'bold'),foreground=MID,background='#E1EBEF',padding=7,relief='flat')
        style.configure('TCombobox',padding=5,arrowsize=14)
        top=tk.Frame(root,bg=INK,padx=26,pady=18)
        top.pack(fill='x')
        left=tk.Frame(top,bg=INK)
        left.pack(side='left',fill='x',expand=True)
        label(left,'美国直连     /     独立连接',10,'#98CFC9',True).pack(fill='x')
        self.state=label(left,'尚未连接',21,WHITE,True)
        self.state.pack(fill='x',pady=(5,1))
        self.detail=label(left,'直接连接美国节点，不使用系统代理',10,'#C3D4DE')
        self.detail.pack(fill='x')
        side=tk.Frame(top,bg=INK)
        side.pack(side='right')
        label(side,'本机代理  ·  HTTP / SOCKS5',9,'#98CFC9').pack(anchor='e')
        label(side,f'{g.HOST}:{g.PORT}',14,WHITE,True).pack(anchor='e',pady=3)
        self.copy=button(side,'复制地址',self.copy_addr)
        self.copy.pack(anchor='e')
        main=tk.Frame(root,bg=BG,padx=24,pady=15)
        main.pack(fill='both',expand=True)
        actions=tk.Frame(main,bg=BG)
        actions.pack(fill='x')
        self.quick=button(actions,'快速连接',lambda:self.start(quick=True),True)
        self.connect=button(actions,'测速选最快',self.start)
        self.change=button(actions,'换 IP',self.start)
        self.stop=button(actions,'断开',self.disconnect)
        self.browse=button(actions,'打开专用浏览器',self.browser)
        self.speed=button(actions,'测速',self.test)
        for btn in (self.quick,self.connect,self.change,self.stop,self.browse,self.speed):
            btn.configure(padx=10)
            btn.pack(side='left',padx=(0,6))
        self.route=ttk.Combobox(actions,textvariable=self.mode,values=list(MODES),state='readonly',font=(FONT,10),width=14)
        self.route.pack(side='right')
        self.route.bind('<<ComboboxSelected>>',lambda _:self.draw())
        note=tk.Frame(main,bg=BG)
        note.pack(fill='x',pady=(11,10))
        label(note,'',10,GREEN,True,textvariable=self.status).pack(side='left')
        self.meter=ttk.Progressbar(note,mode='indeterminate',length=100)
        filters=tk.Frame(main,bg=BG)
        filters.pack(fill='x',pady=(4,9))
        self.count=label(filters,'候选节点',12,INK,True)
        self.count.pack(side='left',padx=(0,16))
        self.combo=ttk.Combobox(filters,textvariable=self.priority,values=list(nw.OPTIONS),state='readonly',width=16,font=(FONT,10))
        self.combo.pack(side='left')
        self.combo.bind('<<ComboboxSelected>>',self.change_policy)
        tk.Checkbutton(filters,text='近 24 小时网页可用',variable=self.clean,command=self.draw,bg=BG,fg=MID,
                       activebackground=BG,font=(FONT,10)).pack(side='left',padx=10)
        self.manual=button(filters,'连接选中节点',lambda:self.start(True))
        self.manual.pack(side='right')
        self.refresh=button(filters,'刷新节点',lambda:self.load(True))
        self.refresh.pack(side='right',padx=(0,8))
        table=tk.Frame(main,bg=WHITE)
        table.pack(fill='both',expand=True)
        columns=['网络类型','入口 IP','协议','出口 IP 样本','网络归属','上次验证','下载 Mbps']
        tree=self.tree=ttk.Treeview(table,columns=columns,show='headings',selectmode='browse',height=4)
        scroll=ttk.Scrollbar(table,orient='vertical',command=tree.yview)
        scroll.pack(side='right',fill='y')
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(fill='both',expand=True)
        for c,w in zip(columns,[105,137,102,138,156,97,102]):
            tree.heading(c,text=c)
            tree.column(c,width=w,anchor='center',minwidth=60)
        tree.tag_configure('alt',background='#F7FAFB')
        tree.tag_configure('live',foreground=GREEN,background='#DFF4EF')
        tree.tag_configure('candidate',foreground='#9B5A14',background='#FFF8E8')
        tree.bind('<<TreeviewSelect>>',self.describe)
        tree.bind('<Double-1>',lambda ev:self.start(True) if tree.identify_row(ev.y) else None)
        self.hint=label(main,'',9,MID)
        self.hint.pack(fill='x',pady=(10,2))
        label(main,'公共节点会记录连接信息。仅专用浏览器或手动配置的应用使用此连接，请勿用于网银、支付或敏感账号。',9,'#885628').pack(fill='x')
        root.protocol('WM_DELETE_WINDOW',self.close)
        self.load(not g.US_FILE.exists())
        if g.US_FILE.exists() and time.time()-g.US_FILE.stat().st_mtime>900:
            # Let the user connect from cache before the scheduled refresh.
            self.last_attempt=time.time()-870
        root.after(100,self.poll)

    @property
    def active(self): return self.bridge.active if self.bridge else None

    def buttons(self):
        live=bool(self.active)
        for b in (self.manual,self.refresh,self.connect,self.quick):
            b.configure(state='disabled' if self.busy else 'normal')
        for b in (self.browse,self.speed,self.change):
            b.configure(state='normal' if live and not self.busy else 'disabled')
        self.stop.configure(state='normal' if live or self.busy else 'disabled',text='取消并断开' if self.busy else '断开')
        self.route.configure(state='disabled' if self.busy else 'readonly')
        self.combo.configure(state='disabled' if self.busy else 'readonly')
        if self.busy:
            self.meter.pack(side='right')
            self.meter.start(12)
        else:
            self.meter.stop()
            self.meter.pack_forget()

    def task(self,fn):
        self.busy=True
        self.cancel.clear()
        self.buttons()
        def work():
            try: self.events.put(fn())
            except Exception as exc: self.events.put(('error',str(exc) if isinstance(exc,(RuntimeError,ValueError)) else '请求失败，请检查网络或重新测速。'))
        threading.Thread(target=work,daemon=True).start()

    def load(self,refresh):
        if self.busy: return
        self.last_attempt=time.time()
        self.status.set('正在直连更新美国候选…' if refresh else '正在读取缓存…')
        def read():
            try:return 'nodes',g.load_nodes(refresh)
            except ValueError:
                if refresh:raise
                self.events.put(('progress','本地缓存不可用，正在重新获取候选节点…'))
                return 'nodes',g.load_nodes(True)
        self.task(read)

    def change_policy(self,event=None):
        if self.priority.get()=='仅住宅候选' and self.active and self.active.policy!=nw.STRICT:
            self.disconnect()
            self.status.set('已断开原连接。仅住宅模式必须重新核验，不回退到机房。')
        self.draw()

    def describe(self,event=None):
        sel=self.tree.selection()
        if not sel:return
        ip=sel[0]
        h=self.history.get(ip,{})
        m=nw.cached().get(h.get('exit',ip),{})
        label='出口' if h else '入口线索'
        self.hint.configure(text=f"{label}  ·  {m.get('org') or '归属待核实'}   ·   AS{m.get('asn') or '—'}   ·   住宅候选是运营商推断，不保证真实家庭线路。")

    def draw(self):
        policy=nw.OPTIONS[self.priority.get()]
        cache=nw.cached()
        self.tree.delete(*self.tree.get_children())
        self.visible=[]
        ordered=g.ordered(self.nodes,self.history)
        homes=g.residential_pool(ordered,self.history,cache)
        home_ips={s['ip'] for s in homes}
        if policy==nw.STRICT:ordered=homes
        if policy==nw.PREFER:ordered=homes+[s for s in ordered if s['ip'] not in home_ips]
        for s in ordered:
            if self.clean.get() and time.time()-self.history.get(s['ip'],{}).get('web_ok',0)>86400:continue
            kind=MODES[self.mode.get()]
            if kind and s['proxy']['type']!=kind:continue
            ip=s['ip']
            h=self.history.get(ip)
            p=s['proxy']
            live=self.active and self.active.node['ip']==ip
            m=cache.get(h['exit'] if h else ip,{})
            network=nw.LABEL.get(m.get('kind'),'未知')
            if not h:network='宽带待验' if network=='住宅候选' else '待核验' if ip in home_ips else network
            org=m.get('org') or '—'
            row=[network,ip,p['type'].upper(),h['exit'] if h else '—',
                 org[:16]+('…' if len(org)>16 else ''),
                 '使用中' if live else time.strftime('%m-%d %H:%M',time.localtime(h['web_ok'])) if h and h.get('web_ok') else '未验证',
                 (h.get('speed') or '—') if h and h.get('bytes')==g.SAMPLE and time.time()-h.get('tested',0)<86400 else '—']
            tag='live' if live else 'candidate' if ip in home_ips else 'alt' if len(self.visible)%2 else 'base'
            self.tree.insert('','end',iid=ip,values=row,tags=(tag,))
            self.visible.append(s)
        verified=sum(time.time()-self.history.get(s['ip'],{}).get('web_ok',0)<86400 for s in self.visible)
        self.count.configure(text=f'候选 {len(self.visible)} · 近期可用 {verified}')
        self.hint.configure(text='宽带待验仅代表入口线索，连接后才核验出口。点击任一行查看归属。仅住宅模式不使用备用机房。')

    def start(self,manual=False,quick=False,failed=None):
        if self.busy: return
        sel=self.tree.selection()
        nodes=[s for s in self.visible if s['ip']!=failed and (s['ip'] in sel if manual else not self.active or s['ip']!=self.active.node['ip'])]
        if not nodes:
            self.status.set('请先在列表选择节点。' if manual else '没有更多候选，请放宽筛选条件或刷新。')
            return
        if not self.bridge:
            try: self.bridge=g.Bridge()
            except OSError:
                self.status.set('端口 17890 已被占用，请检查是否重复启动了面板。')
                return
        exclude={self.active.ip} if self.active else set()
        self.status.set('正在检测当前出口与连接路径…')
        notify=lambda text:self.events.put(('progress',text))
        policy=nw.OPTIONS[self.priority.get()]
        self.task(lambda:('tunnel',g.find_tunnel(nodes,exclude,self.cancel,notify,self.history,manual,policy,quick)))

    def test(self):
        active=self.active
        def measure():
            try:
                active.verify(active.blocked)
                g.web_check(g.PORT)
                if not g.check_exit(active,active.policy==nw.STRICT):return 'lost',None
            except Exception:
                if active.policy==nw.STRICT:return 'lost',None
                raise
            try:
                return 'speed',g.speed(g.PORT)
            except (OSError,subprocess.SubprocessError,ValueError,RuntimeError):
                raise RuntimeError('出口复核通过，但下载测速未完成。可重试或更换节点。')
        self.status.set('正在复核出口、网页并下载 512 KiB 测试数据…')
        self.task(measure)

    def probe(self):
        active=self.active
        self.probing=active
        def verify():
            try:
                ip=g.us_trace(g.PORT)
                if ip in active.blocked:raise RuntimeError()
                g.web_check(g.PORT)
                if active.policy==nw.STRICT:
                    if g.request(g.PORT,g.IP_URL,9)!=ip or g.exit_profile(ip)['kind']!='home':
                        raise RuntimeError()
            except Exception:ip=None
            self.events.put(('probe',(active,ip)))
        threading.Thread(target=verify,daemon=True).start()

    def recover(self):
        previous=self.active
        if not previous:return
        strict=previous.policy==nw.STRICT
        retry=not previous.manual and not strict and previous.policy==nw.OPTIONS[self.priority.get()]
        self.history.get(previous.node['ip'],{}).pop('web_ok',None)
        self.disconnect()
        if retry:
            self.start(quick=True,failed=previous.node['ip'])
            if self.busy:self.status.set('当前节点不可用，正在验证其他美国线路…')
        else:
            self.status.set('住宅出口复核失败，已断开，未使用备用线路。' if strict else '当前连接已失效，请重新选择节点。')

    def poll(self):
        if stop_signal and KERNEL.WaitForSingleObject(stop_signal,0)==0:
            self.close()
            return
        while not self.events.empty():
            kind,val=self.events.get()
            if kind=='probe':
                previous,ip=val
                if previous is self.probing:self.probing=None
                if previous is not self.active or self.busy:continue
                if ip:
                    if self.missed:self.status.set('美国出口和网页访问已恢复。')
                    self.missed=0
                    self.next_probe=time.time()+60
                    previous.ip=ip
                    self.state.configure(text=f'美国   /   {ip}')
                else:
                    self.missed+=1
                    self.next_probe=time.time()+8
                    if previous.policy==nw.STRICT or self.missed>=2:self.recover()
                    else:self.status.set('当前线路未通过检查，8 秒后再次验证…')
                continue
            if kind=='progress':
                if not self.cancel.is_set(): self.status.set(val)
                continue
            self.busy=False
            if self.cancel.is_set():
                if kind=='tunnel' and val: val.close()
                self.status.set('已取消，系统网络设置保持不变。')
            elif kind=='nodes':
                self.nodes,warn=val
                self.status.set(warn or ('列表已更新，现有连接不变。' if self.active else '点击「快速连接」检查美国出口和网页，或点「测速选最快」多轮比较。'))
            elif kind=='tunnel':
                self.bridge.switch(val)
                self.save_result(val)
                self.missed=0
                self.next_probe=time.time()+60
                route=nw.LABEL[val.profile['kind']]+' · '+val.node['proxy']['type'].upper()
                self.state.configure(text=f"{COUNTRY.get(val.node['cc'],val.node['cc'])}   /   {val.ip}")
                speed_label=f'下载 {val.rate:.2f} Mbps' if getattr(val,'rate',0) else f'网页验证 {val.ms} ms'
                self.detail.configure(text=f'美国出口和网页已验证   ·   {route}   ·   {speed_label}')
                note='未找到合格住宅出口，已使用备用线路。' if val.fallback else '连接成功。'
                if getattr(val,'rate',None)==0:note+='测速未完成，网页可用。'
                self.status.set(note+'点击「打开专用浏览器」即可使用。')
            elif kind=='lost':
                self.disconnect()
                self.status.set('住宅出口复核失败，已断开，未使用备用线路。')
            elif kind=='speed':
                self.save_result(self.active,val)
                self.state.configure(text=f'美国   /   {self.active.ip}')
                self.status.set(f'出口复核通过，下载速度约 {val:.2f} Mbps（512 KiB 样本）。')
            else:
                self.status.set(val)
                if self.bridge and not self.active:
                    self.bridge.stop()
                    self.bridge=None
            self.draw()
            self.buttons()
            if kind=='nodes' and self.auto_start:
                self.auto_start=False
                if not self.cancel.is_set():self.start(quick=True)
        if not self.busy and self.active:
            if self.active.proc.poll()!=None:self.recover()
            elif not self.probing and time.time()>=self.next_probe:self.probe()
        if not self.busy and time.time()-self.last_attempt>900: self.load(True)
        self.root.after(120,self.poll)

    def save_result(self,t,rate=None):
        try:self.history=g.record(t,rate)
        except OSError:
            # A locked cache file must not stop the event loop or health checks.
            self.history=g.recent_history()

    def copy_addr(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(f'{g.HOST}:{g.PORT}')
        self.status.set('已复制本机代理地址。请先连接成功再使用。')

    def browser(self):
        edge=Path(os.environ['ProgramFiles(x86)'])/'Microsoft/Edge/Application/msedge.exe'
        if not edge.exists():
            self.status.set('未找到 Edge，请复制地址到支持代理的应用。')
            return
        subprocess.Popen([edge,'--user-data-dir='+str(g.DATA/'EdgeProfile'),'--inprivate','--no-first-run',
                          '--no-default-browser-check','--disable-background-networking','--disable-quic',
                          '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
                          f'--proxy-server=http://{g.HOST}:{g.PORT}','--new-window',g.IP_URL])
        self.status.set('专用 Edge 已启动。网站看到的美国出口可能随请求变化。')

    def disconnect(self):
        self.cancel.set()
        if self.bridge:
            self.bridge.stop()
            self.bridge=None
        self.state.configure(text='尚未连接')
        self.detail.configure(text='直接连接美国节点，不使用系统代理')
        self.status.set('正在取消后台测试…' if self.busy else '已断开。专用浏览器请一并关闭。')
        self.buttons()
        self.draw()

    def close(self):
        self.disconnect()
        self.root.destroy()

if __name__=='__main__':
    if '--stop' in sys.argv:
        handle=ctypes.c_void_p(KERNEL.OpenEventW(2,0,EVENT))
        if handle.value: KERNEL.SetEvent(handle)
        sys.exit(0)
    stop_signal=ctypes.c_void_p(KERNEL.CreateEventW(None,False,False,EVENT))
    if ctypes.get_last_error()==183:
        window=ctypes.windll.user32.FindWindowW(None,'美国直连   /   本地节点管理器')
        if window:
            ctypes.windll.user32.ShowWindow(window,9)
            ctypes.windll.user32.SetForegroundWindow(window)
        sys.exit(0)
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
    root=tk.Tk()
    app=Dashboard(root)
    root.mainloop()
