/* Proxy, Clash, node, subscription, core and diagnostics pages. Agent text is escaped;
 * flags were turned into letters when the records were read.
 * Copyright (c) 2026 ZweiChen. GPL-3.0-or-later. */
static const char *page_title(void) {
  switch (page) {
  case WG: return "WireGuard";
  case PROFILES: return L("Saved profiles","已保存配置");
  case DEVICES: return L("Device routing","设备分流");
  case OVERVIEW: return L("Overview","概览");
  case PROXY: return L("Proxy","代理");
  case CLASH: return "Clash";
  case NODES: return L("Nodes","节点");
  case GROUP: return nodes.name[0]?nodes.name:L("Nodes","节点");
  case SUBS: return L("Subscriptions","订阅");
  case CORE: return L("Core & data","内核与数据");
  case DIAG: return L("Diagnostics","诊断");
  case CFOPT: return L("CF IP optimizer","CF IP 优选");
  case TAILSCALE: return "Tailscale";
  case ESIM: return "eSIM";
  case UPLINK: return L("Wi-Fi relay","无线中继");
  case WIFI_PAGE: return "Wi-Fi";
  case SIGNAL_PAGE: return L("Signal","信号");
  case IMEI_PAGE: return "IMEI / NV550";
  case USB_PAGE: return L("USB & TTL","USB 与 TTL");
  case POWER_PAGE: return L("Battery","电池与充电");
  case BOOSTER_PAGE: return L("Booster","加速清理");
  default: return "OpenUI";
  }
}
static const char *reason_text(const char *code) {
  static const struct { const char *code, *en, *zh; } reasons[] = {
    {"kernel","Kernel support missing","内核不支持"},
    {"tools","WireGuard tools missing","缺少 WireGuard 工具"},
    {"config","Import a config in OpenUI","请在 OpenUI 导入配置"},
    {"invalid","Saved config is invalid","已保存的配置无效"},
    {"core","Clash core missing","缺少 Clash 内核"},
    {"tun","TUN is not supported","不支持 TUN"},
    {"sub","Add a subscription in OpenUI","请在 OpenUI 添加订阅"},
    {"download","Update the subscription first","请先更新订阅"},
  };
  for(size_t i=0;i<sizeof(reasons)/sizeof(reasons[0]);i++)
    if(!strcmp(code,reasons[i].code))return L(reasons[i].en,reasons[i].zh);
  return L("Not ready; see OpenUI","未就绪，请查看 OpenUI");
}
static const char *mode_text(const char *m) {
  return !strcmp(m,"global")?L("Global","全局"):!strcmp(m,"direct")?L("Direct","直连"):L("Rule","规则");
}
static const char *group_type(const char *t) {
  return !strcmp(t,"Selector")?L("Manual","手动选择"):!strcmp(t,"URLTest")?L("Auto (fastest)","自动测速"):
    !strcmp(t,"Fallback")?L("Fallback","故障转移"):!strcmp(t,"LoadBalance")?L("Load balance","负载均衡"):
    !strcmp(t,"Relay")?L("Relay","链式代理"):t;
}
static void delay_text(char *buf, size_t n, long long d) {
  if(d<0)snprintf(buf,n,"--");else if(!d)snprintf(buf,n,"%s",L("Timeout","超时"));else snprintf(buf,n,"%lld ms",d);
}
/* The web page's delay colours: under 200 ms good, under 500 ms fair. */
static const char *delay_class(long long d) { return d<0?"muted":!d?"bad":d<200?"good":d<500?"warn":"bad"; }
static void ago_text(char *buf, size_t n, unsigned long long t) {
  unsigned long long now=(unsigned long long)time(NULL),s=now>t?now-t:0;
  if(!t)snprintf(buf,n,"%s",L("never","从未"));
  else if(s<60)snprintf(buf,n,"%s",L("just now","刚刚"));
  else if(s<3600)snprintf(buf,n,L("%llu min ago","%llu 分钟前"),s/60);
  else if(s<86400)snprintf(buf,n,L("%llu h ago","%llu 小时前"),s/3600);
  else snprintf(buf,n,L("%llu d ago","%llu 天前"),s/86400);
}
/* "used / total · N days left" for a subscription; returns the class of the expiry. */
static const char *usage_text(char *buf, size_t n, const struct sub_info *s) {
  char used[24],total[24],left[48]="";
  const char *cls="muted";
  unsigned long long now=(unsigned long long)time(NULL);
  if(s->expire&&s->expire<=now){snprintf(left,sizeof(left),"%s",L("Expired","已过期"));cls="bad";}
  else if(s->expire){
    unsigned long long days=(s->expire-now)/86400;
    snprintf(left,sizeof(left),L("%llu days left","剩余 %llu 天"),days);
    if(days<7)cls="warn";
  }
  amount(used,sizeof(used),s->up+s->down);amount(total,sizeof(total),s->total);
  if(s->total)snprintf(buf,n,"%s / %s%s%s",used,total,left[0]?" · ":"",left);
  else if(s->up||s->down)snprintf(buf,n,L("%s used%s%s","已用 %s%s%s"),used,left[0]?" · ":"",left);
  else snprintf(buf,n,"%s",left[0]?left:L("No traffic information","无流量信息"));
  return cls;
}
static const struct sub_info *active_sub(void) {
  for(int i=0;i<data.nsubs;i++)if(data.subs[i].active)return &data.subs[i];
  return NULL;
}
static const char *clash_summary(void) {
  const struct clash_info *c=&data.clash;
  return !data.stamp?L("Loading status","正在加载状态"):stale()?L("Status is stale","状态已过期"):
    applying(1)?L("Applying changes","正在应用更改"):!c->has?L("Clash unavailable","Clash 不可用"):
    !c->enabled?L("Off","已关闭"):c->error[0]?L("Error","错误"):!c->running?L("Starting","正在启动"):
    c->connected?L("Connected","已连接"):L("Checking policy","正在检查策略");
}
static const char *clash_class(void) {
  const struct clash_info *c=&data.clash;
  return !data.stamp||applying(1)?"warn":stale()||(c->has&&c->enabled&&c->error[0])?"bad":
    !c->has||!c->enabled?"muted":c->running&&c->connected?"good":"warn";
}
static int ts_blocked(void) {
  const struct tailscale_info *t=&data.tailscale;
  if (status_received_ms > 0)
    return blocked() || !t->has || !t->stamp || data.stamp < t->stamp || data.stamp - t->stamp > 10;
  return blocked() || !t->has || !t->stamp || (unsigned long long)time(NULL)>t->stamp+10;
}
static const char *ts_summary(void) {
  const struct tailscale_info *t=&data.tailscale;
  return !t->has?L("Unavailable","不可用"):ts_blocked()&&!pending&&!data.busy?L("Status stale","状态已过期"):
    pending||data.busy?L("Applying","正在应用"):t->error?L("Error; see OpenUI","错误，请查看 OpenUI"):
    !strcmp(t->state,"NeedsLogin")?L("Enroll separately","请另行注册"):
    !strcmp(t->state,"NeedsMachineAuth")?L("Approval needed","等待管理员批准"):
    !t->enabled?L("Off","已关闭"):!strcmp(t->state,"Running")?L("Running (status only)","运行中（仅状态）"):
    !strcmp(t->state,"Starting")?L("Starting","启动中"):L("Unavailable","不可用");
}
/* Remote SSH: tailnet port 22 forwarded to this router's local SSH. Unknown is a
 * label, never an OFF switch. */
static const char *ts_ssh_detail(void) {
  const struct tailscale_info *t=&data.tailscale;
  return !t->has_ssh?L("Unavailable","不可用"):t->remote_ssh==2?L("Unknown; see OpenUI","未知，请查看 OpenUI"):
    !t->remote_ssh?L("Off; SSH via tailnet","已关闭：经 tailnet SSH"):
    t->ssh_service==0?L("On; SSH service is off","已开启；SSH 服务已关闭"):
    strcmp(t->state,"Running")?L("On; needs Tailscale up","已开启；需 Tailscale 连接"):
    L("On: ssh root@TS IP","已开启：ssh root@TS IP");
}
static void render_tailscale(void) {
  const struct tailscale_info *t=&data.tailscale;
  char tmp[128];
  header("Tailscale");
  int ts_ok=t->has&&t->enabled&&!strcmp(t->state,"Running")&&!t->error;
  sbox(16,60,192,20,"small head muted",ts_summary());
  status_pill(216,58,92,ts_ok?"good":t->error?"bad":t->enabled?"warn":"muted",
      ts_ok?L("Running","运行中"):t->error?L("Error","错误"):t->enabled?L("Starting","启动中"):L("Off","已关闭"));
  add("<div class=\"box %s\" style=\"left:12px;top:86px;width:296px;height:106px\"></div>",ts_ok?"hero-good":"hero-proxy");
  grp_icon_switch_row(88,51,"tstoggle","tstoggle","proxy","globe","Tailscale",
      L("Connect / disconnect","连接 / 断开"),t->enabled,!ts_blocked());
  grp_sep(139);
  grp_icon_switch_row(140,51,"tsssh","tsssh","sys","lock",L("Remote SSH","远程 SSH"),ts_ssh_detail(),
      t->has_ssh&&t->remote_ssh==1,!ts_blocked()&&t->has_ssh&&t->remote_ssh!=2);
  sbox(16,198,288,18,notice[0]?"small warn":"tiny faint",notice[0]?notice:L("Status != forwarding proof; no IPv6","状态不代表转发已验证；不支持 IPv6"));
  snprintf(tmp,sizeof(tmp),L("Exit node · %s","出口节点 · %s"),t->selected[0]&&strcmp(t->selected,"-")?t->selected:L("None","未选择"));
  section(224,tmp);
  if(ts_offset>=t->n)ts_offset=t->n>0?(t->n-1)/2*2:0;
  int shown_ts=t->n-ts_offset;if(shown_ts>2)shown_ts=2;if(shown_ts<0)shown_ts=0;
  int ch=(1+shown_ts)*50+4;
  add("<div class=\"box card\" style=\"left:12px;top:246px;width:296px;height:%dpx\"></div>",ch);
  int can_clr=!ts_blocked()&&strcmp(t->selected,"-");
  add("<a id=\"tsclear\" href=\"act:%s\" class=\"box grp%s\" style=\"left:12px;top:248px;width:296px;height:49px;line-height:49px;text-align:center;font-weight:bold\">%s</a>",
      can_clr?"tsclear":"none",can_clr?"":" off",L("Clear exit","清除出口"));
  for(int i=0;i<shown_ts;i++) {
    const struct tailscale_row *row=&t->rows[ts_offset+i];char id[12];snprintf(id,sizeof(id),"ts%d",i);
    int y=298+50*i;
    grp_sep(y);
    if(row->selected)add("<div class=\"box grp-hi\" style=\"left:16px;top:%dpx;width:288px;height:42px\"></div>",y+4);
    add("<a id=\"%s\" href=\"act:%s\" class=\"box grp%s\" style=\"left:12px;top:%dpx;width:296px;height:49px;line-height:49px;text-align:center;font-weight:bold\">",
        id,!ts_blocked()&&!row->selected?id:"none",row->selected?" accent":ts_blocked()?" off":"",y);
    shortened(row->name,264,16);add("</a>");
  }
  if(!t->n)sbox(16,308,288,36,"wrap small muted center",L("No online eligible exits","没有在线可用出口"));
  linkbox(12,418,140,48,"tsprev",L("Previous","上一页"),ts_offset>0,PLAIN);
  linkbox(168,418,140,48,"tsnext",L("Next","下一页"),ts_offset+2<t->n,PLAIN);
}
static const char *proxy_summary(void) {
  const struct backend_info *b=&data.backend;
  if(b->has&&b->active==BK_TS)return ts_summary();
  if(b->has&&b->active==BK_WG)return summary();
  if(b->has&&b->active==BK_CLASH)return clash_summary();
  return !data.stamp||!b->has?L("Loading status","正在加载状态"):stale()?L("Status is stale","状态已过期"):
    applying(0)||applying(1)?L("Applying changes","正在应用更改"):L("Proxy off","代理已关闭");
}
static const char *proxy_class(void) {
  const struct backend_info *b=&data.backend;
  if(b->has&&b->active==BK_TS)return ts_blocked()||data.tailscale.error?"bad":"warn";
  if(b->has&&b->active==BK_WG)return summary_class();
  if(b->has&&b->active==BK_CLASH)return clash_class();
  return !data.stamp||!b->has||applying(0)||applying(1)?"warn":stale()?"bad":"muted";
}
static const char *verdict_text(const char *v, const char **cls) {
  *cls="bad";
  if(!strcmp(v,"ok")){*cls="good";return L("All checks passed","全部检查通过");}
  if(!strcmp(v,"clash_off")){*cls="muted";return L("Clash is off","Clash 未开启");}
  if(!strcmp(v,"core_down"))return L("The Clash core does not answer","Clash 内核无响应");
  if(!strcmp(v,"not_routed"))return L("Device traffic does not reach Clash","设备流量未进入 Clash");
  if(!strcmp(v,"nodes"))return L("Nodes or the internet fail","节点或外网不可用");
  if(!strcmp(v,"no_devices")){*cls="warn";return L("No device uses Clash","没有设备走 Clash");}
  *cls="warn";return v;
}
static int cfopt_can_run(void) {
  const struct cfopt_info *c=&data.cfopt;
  return c->has&&c->enabled&&!c->running&&data.clash.running&&!blocked();
}
static const char *cfopt_phase(const char *p) {
  return !strcmp(p,"probing")?L("Testing edge addresses...","正在测试边缘地址..."):
    !strcmp(p,"verifying")?L("Checking the fastest...","正在复测最快地址..."):
    !strcmp(p,"speed")?L("Speed-testing the best...","正在测速..."):
    !strcmp(p,"applying")?L("Applying to Clash...","正在应用到 Clash..."):L("Finding Cloudflare nodes...","正在查找 Cloudflare 节点...");
}
/* One line for the Clash page row and the page's own summary. */
static const char *cfopt_summary(const char **cls) {
  static char line[96];
  const struct cfopt_info *c=&data.cfopt;
  *cls="muted";
  if(!c->has)return data.stamp?L("Unavailable","不可用"):L("Loading status","正在加载状态");
  if(!c->enabled)return L("Off","已关闭");
  if(c->running||(pending&&pending_kind==JOB_CFOPT)){*cls="warn";return c->running?cfopt_phase(c->phase):L("Starting...","正在开始...");}
  if(!strcmp(c->problem,"nonode"))return L("No node runs through Cloudflare","没有经过 Cloudflare 的节点");
  if(!strcmp(c->problem,"offline")){*cls="bad";return L("No address answered","没有地址响应");}
  if(!strcmp(c->problem,"failed")){*cls="bad";return L("Last run failed; see OpenUI","上次运行失败，请在 OpenUI 查看");}
  if(!data.clash.running||!strcmp(c->problem,"clash"))return L("Runs while Clash is on","Clash 开启时运行");
  if(c->ip[0]){*cls="good";snprintf(line,sizeof(line),"%s · %s",c->ip,c->colo);return line;}
  return L("Waiting for the first run","等待首次运行");
}
/* diag_summary for a half-width row. */
static const char *diag_short(const char **cls) {
  const struct diag_info *d=&data.diag;
  const char *v=d->verdict;
  *cls="muted";
  if(!d->has)return "--";
  if(d->running){*cls="warn";return L("Running...","诊断中...");}
  if(!v[0])return L("Find issues","排查问题");
  verdict_text(v,cls);
  return !strcmp(v,"ok")?L("All passed","全部通过"):!strcmp(v,"clash_off")?L("Clash off","Clash 未开"):
    !strcmp(v,"core_down")?L("Core down","内核无响应"):!strcmp(v,"not_routed")?L("Not routed","未进 Clash"):
    !strcmp(v,"nodes")?L("Nodes fail","节点不可用"):!strcmp(v,"no_devices")?L("No devices","无设备"):v;
}
static const char *diag_summary(const char **cls) {
  const struct diag_info *d=&data.diag;
  *cls="muted";
  if(!d->has)return data.stamp?L("Unavailable","不可用"):L("Loading status","正在加载状态");
  if(d->running){*cls="warn";return L("Running...","正在诊断...");}
  if(!d->verdict[0])return L("Find out why devices cannot connect","查找设备无法上网的原因");
  return verdict_text(d->verdict,cls);
}
/* A card or, with an id, a tappable row; children are placed relative to it. */
static void card_open_cls(int x, int y, int w, int h, const char *id, const char *cls) {
  if(id)add("<a id=\"%s\" href=\"act:%s\" class=\"box %s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx\">",id,id,cls,x,y,w,h);
  else add("<div class=\"box %s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx\">",cls,x,y,w,h);
}
static void card_close(const char *id, int h) {
  if(id){chevron(h);add("</a>");}else add("</div>");
}
/* The footer line: stale status, a notice, or a hint. */
static void footer(int y, int h, const char *hint, const char *hint_cls) {
  const char *cls=h>20?"wrap ":"";
  char c[32];
  if(stale()){snprintf(c,sizeof(c),"%sbad",cls);box(16,y,292,h,c,L("Status is stale. Controls are disabled.","状态已过期，控制已停用。"));}
  else if(notice[0]){snprintf(c,sizeof(c),"%sbad",cls);box(16,y,292,h,c,notice);}
  else if(hint&&hint[0]){snprintf(c,sizeof(c),"%s%s",cls,hint_cls);box(16,y,292,h,c,hint);}
}
static void render_proxy(void) {
  const struct backend_info *b=&data.backend;
  char tmp[256],rx[32],tx[32];
  header(L("Proxy","代理"));
  section(60,L("How devices reach the internet","设备的上网方式"));
  const char *labels[3]={L("Off","关闭"),"WireGuard","Clash"};
  seg_track(82,56);
  /* With both saved as on, every choice resolves the conflict, so none is shown as chosen. */
  for(int i=0;i<3;i++) {
    char id[8];snprintf(id,sizeof(id),"bk%d",i);
    int on=b->has&&b->active==i&&!b->conflict;
    seg_btn(16+96*i,86,96,48,id,labels[i],b->has&&!blocked()&&(i==BK_OFF||b->ready[i-1]),on);
  }
  int lines=0;
  for(int i=0;i<2&&b->has;i++) if(!b->ready[i]&&b->active!=i+1) {
    snprintf(tmp,sizeof(tmp),"%s: %s",i?"Clash":"WireGuard",reason_text(b->reason[i]));
    sbox(16,146+20*lines++,288,18,"small warn",tmp);
  }
  if(!lines)box(16,146,288,18,"small muted",L("Switching asks for confirmation.","切换前会请求确认。"));
  int target=b->active==BK_WG?WG:b->active==BK_CLASH?CLASH:b->active==BK_TS?TAILSCALE:-1;
  const char *link=b->has&&target>=0&&reachable(target)?"active":NULL;
  const char *cls=proxy_class();
  int card_y=lines>1?190:174,card_h=112;
  card_open_cls(12,card_y,296,card_h,link,hero_cls_for(cls,b->has&&b->active!=BK_OFF?"hero-proxy":"card"));
  const char *bicon=b->has&&b->active==BK_WG?"shield":b->has&&b->active==BK_CLASH?"bolt":b->has&&b->active==BK_TS?"globe":"hub";
  mini_chip(14,14,34,!strcmp(cls,"good")?"power":b->has&&b->active!=BK_OFF?"proxy":"sys",bicon);
  const char *bname=b->has&&b->active==BK_WG?"WireGuard":b->has&&b->active==BK_CLASH?"Clash":b->has&&b->active==BK_TS?"Tailscale":L("Proxy","代理");
  sbox(58,12,118,20,"head",bname);
  status_pill(180,11,88,cls,proxy_summary());
  if(b->has&&b->active==BK_WG) {
    if(data.enabled&&data.handshake)snprintf(tmp,sizeof(tmp),L("Last handshake: %llu s ago","上次握手：%llu 秒前"),(unsigned long long)time(NULL)>data.handshake?(unsigned long long)time(NULL)-data.handshake:0);
    else snprintf(tmp,sizeof(tmp),"%s",L("Waiting for the server","正在等待服务器响应"));
    sbox(58,36,208,18,"small muted",tmp);
    amount(rx,sizeof(rx),data.rx);amount(tx,sizeof(tx),data.tx);
    snprintf(tmp,sizeof(tmp),"↓ %s · ↑ %s · %s",rx,tx,active_profile());sbox(14,64,254,18,"small muted",tmp);
  } else if(b->has&&b->active==BK_CLASH) {
    const struct sub_info *s=active_sub();
    snprintf(tmp,sizeof(tmp),L("Mode: %s · %s","模式：%s · %s"),mode_text(data.clash.mode),s?s->name:L("no subscription","未选择订阅"));
    sbox(58,36,208,18,"small muted",tmp);
    amount(rx,sizeof(rx),data.clash.memory_kib*1024);
    snprintf(tmp,sizeof(tmp),"%s · %s",data.clash.version[0]?data.clash.version:"Clash",rx);
    sbox(14,64,254,18,"small muted",tmp);
    if(data.clash.error[0])sbox(14,84,254,18,"small bad",data.clash.error);
  } else if(b->has&&b->active==BK_TS) {
    sbox(58,36,208,18,"small muted",data.tailscale.selected);
    box(14,62,254,38,"wrap small warn",L("Status is not forwarding proof. IPv6 unsupported.","状态不代表转发已验证；不支持 IPv6。"));
  } else if(b->has) {
    box(58,36,208,18,"small muted",L("Devices use the normal network.","设备使用普通网络。"));
    box(14,64,254,18,"small faint",L("Choose WireGuard or Clash above.","可在上方选择 WireGuard 或 Clash。"));
  }
  if(b->has&&b->conflict)sbox(14,88,254,18,"small warn",L("Backend conflict; choose a mode.","后端冲突，请重新选择模式。"));
  else if(b->has&&b->alongside)sbox(14,88,254,18,"small muted",L("Tailscale also on (no exit node)","Tailscale 同时在线（无出口）"));
  card_close(link,card_h);
  const char *dcls;const char *detail=diag_summary(&dcls);
  int gy=card_y+card_h+14;
  add("<div class=\"box card\" style=\"left:12px;top:%dpx;width:296px;height:108px\"></div>",gy);
  grp_icon_row(12,gy+2,296,51,"tailscale","proxy","globe","Tailscale",ts_summary(),"warn",reachable(TAILSCALE));
  grp_sep(gy+54);
  grp_icon_row(12,gy+55,296,51,"diag","teal","speed",L("Diagnostics","诊断"),detail,dcls,reachable(DIAG));
  footer(gy+122,20,L("One active backend at a time","同一时间仅一个后端"),"small faint");
}
static void render_clash(void) {
  const struct clash_info *c=&data.clash;
  const struct backend_info *b=&data.backend;
  char tmp[256],mem[32];
  header("Clash");
  /* Luminous Hero status card -> pill CTA -> stadium segmented mode bar -> iconic grouped card. */
  const char *cls=clash_class();
  add("<div class=\"box %s\" style=\"left:12px;top:60px;width:296px;height:68px\"></div>",hero_cls_for(cls,"hero-proxy"));
  mini_chip(24,74,36,!strcmp(cls,"good")?"power":"proxy","bolt");
  const struct sub_info *s=active_sub();
  if(c->has&&!c->installed)snprintf(tmp,sizeof(tmp),"%s",L("Clash core missing","缺少 Clash 内核"));
  else if(s)snprintf(tmp,sizeof(tmp),"%s",s->name);
  else snprintf(tmp,sizeof(tmp),"%s",L("No subscription","未选择订阅"));
  sbox(70,69,132,20,"head",tmp);
  status_pill(206,68,90,cls,clash_summary());
  const char *line_cls="small muted";
  if(c->error[0]){snprintf(tmp,sizeof(tmp),"%s",c->error);line_cls="small bad";}
  else if(c->running){amount(mem,sizeof(mem),c->memory_kib*1024);snprintf(tmp,sizeof(tmp),"%s · %s",c->version[0]?c->version:"Clash",mem);}
  else if(s){const char *uc=usage_text(tmp,sizeof(tmp),s);line_cls=!strcmp(uc,"bad")?"small bad":!strcmp(uc,"warn")?"small warn":"small muted";}
  else tmp[0]=0;
  sbox(70,95,226,18,line_cls,tmp);
  int can=b->has&&c->has&&!blocked()&&(c->enabled?b->active==BK_CLASH:b->ready[1]);
  const char *label=pending&&pending_kind==JOB_BACKEND?L("Switching...","正在切换..."):c->enabled?L("Turn off Clash","关闭 Clash"):
    b->active==BK_WG?L("Switch to Clash","切换到 Clash"):L("Turn on Clash","开启 Clash");
  linkbox(12,135,296,48,"ctoggle",label,can,c->enabled?DANGER:PRIMARY);
  seg_track(191,56);
  static const char *modes[]={"rule","global","direct"};
  for(int i=0;i<3;i++) {
    char id[8];snprintf(id,sizeof(id),"m%d",i);
    int on=c->has&&!strcmp(c->mode,modes[i]);
    seg_btn(16+96*i,195,96,48,id,mode_text(modes[i]),c->has&&!blocked(),on);
  }
  add("<div class=\"box card\" style=\"left:12px;top:254px;width:296px;height:198px\"></div>");
  grp_icon_row(12,256,296,48,"nodes","proxy","globe",L("Nodes","节点"),c->running?L("Groups, nodes and delay tests","分组、节点与测速"):
          L("Available while Clash runs","Clash 运行时可用"),"",c->running&&reachable(NODES));
  grp_sep(304);
  if(data.nsubs)snprintf(tmp,sizeof(tmp),L("%d saved · switch or update","已保存 %d 个 · 切换或更新"),data.nsubs);
  else snprintf(tmp,sizeof(tmp),"%s",L("Add subscriptions in OpenUI","请在 OpenUI 添加订阅"));
  grp_icon_row(12,305,296,48,"subs","net","layers",L("Subscriptions","订阅"),tmp,"",reachable(SUBS));
  grp_sep(353);
  const struct core_info *k=&data.core;
  if(k->available&&k->newer&&k->latest[0])snprintf(tmp,sizeof(tmp),"%s",L("Update ready","可更新"));
  else snprintf(tmp,sizeof(tmp),"%s",k->available&&k->version[0]?k->version:L("Geo data","GEO 数据"));
  const char *ccls;const char *cdetail=cfopt_summary(&ccls);
  grp_icon_row(12,354,296,48,"cfopt","tool","speed",L("CF IP optimizer","CF IP 优选"),cdetail,ccls,reachable(CFOPT));
  grp_sep(402);
  grp_nav_row(12,403,147,48,"core",L("Core","内核"),tmp,k->newer?"accent":"",reachable(CORE));
  rect(160,411,1,32,"kpi-sep",NULL);
  const char *dcls;const char *detail=diag_short(&dcls);
  grp_nav_row(161,403,147,48,"diag",L("Diagnostics","诊断"),detail,dcls,reachable(DIAG));
  footer(456,20,b->has&&!b->ready[1]&&!c->enabled?reason_text(b->reason[1]):"",
         b->has&&!b->ready[1]&&!c->enabled?"small warn":"small muted");
}
static const char *mode_hint(void) {
  const char *m=data.clash.mode;
  return !strcmp(m,"global")?L("Global mode: only GLOBAL decides.","全局模式：仅 GLOBAL 分组生效。"):
    !strcmp(m,"direct")?L("Direct mode: node choices are kept but unused.","直连模式：节点选择保留但不生效。"):
    L("Rule mode: sites follow the profile's rules.","规则模式：按配置规则分流。");
}
static void render_nodes(void) {
  char tmp[512];
  header(L("Nodes","节点"));
  const char *cls="small muted";
  if(groups.state==1)snprintf(tmp,sizeof(tmp),L("%d groups · mode: %s","%d 个分组 · 模式：%s"),groups.total,mode_text(data.clash.mode));
  else if(groups.state==0)snprintf(tmp,sizeof(tmp),"%s",L("Loading groups...","正在加载分组..."));
  else {cls="small bad";snprintf(tmp,sizeof(tmp),"%s",groups.state==2?L("Clash is not running.","Clash 未运行。"):L("The node list is unavailable.","无法读取节点列表。"));}
  box(16,62,288,20,cls,tmp);
  if(groups.state==1&&groups.n>0) {
    add("<div class=\"box card\" style=\"left:12px;top:88px;width:296px;height:%dpx\"></div>",groups.n*58+4);
    for(int i=0;i<groups.n;i++) {
      const struct group_row *r=&groups.rows[i];
      char id[8];snprintf(id,sizeof(id),"g%d",i);
      snprintf(tmp,sizeof(tmp),"%s · %s",group_type(r->type),r->now_name[0]?r->now_name:"--");
      int y=90+58*i;
      if(i>0)grp_sep(y);
      grp_nav_row(12,y,296,57,id,r->name[0]?r->name:"?",tmp,"",1);
    }
  } else if(groups.state==1&&!groups.total) box(28,180,264,40,"wrap muted center",L("No proxy groups","没有代理分组"));
  linkbox(12,340,100,48,"prev",L("‹ Prev","‹ 上页"),groups.state==1&&group_offset>0,PLAIN);
  linkbox(208,340,100,48,"next",L("Next ›","下页 ›"),groups.state==1&&group_offset+4<groups.total,PLAIN);
  snprintf(tmp,sizeof(tmp),"%d / %d",group_offset/4+1,groups.total?(groups.total+3)/4:1);box(112,354,96,20,"muted center",tmp);
  footer(404,40,mode_hint(),"small muted");
}
static void render_group(void) {
  char tmp[512],d[24];
  header(page_title());
  if(!nodes.ok)box(16,62,288,20,"small muted",L("Loading nodes...","正在加载节点..."));
  else {
    snprintf(tmp,sizeof(tmp),nodes.selectable?L("%s · %d nodes · tap to use","%s · %d 个节点，点击使用"):
             L("%s · %d nodes · automatic","%s · %d 个节点，自动选择"),group_type(nodes.type),nodes.total);
    sbox(16,62,288,20,"small muted",tmp);
  }
  if(nodes.ok&&nodes.n>0) {
    add("<div class=\"box card\" style=\"left:12px;top:88px;width:296px;height:%dpx\"></div>",nodes.n*58+4);
    for(int i=0;i<nodes.n;i++) {
      const struct node_row *r=&nodes.rows[i];
      int current=r->index==nodes.now, tappable=nodes.selectable&&!current&&!blocked();
      char id[8];snprintf(id,sizeof(id),"n%d",i);
      int y=90+58*i;
      if(i>0)grp_sep(y);
      if(current)add("<div class=\"box grp-hi\" style=\"left:16px;top:%dpx;width:288px;height:50px\"></div>",y+4);
      add("<a id=\"%s\" href=\"act:%s\" class=\"box grp\" style=\"left:12px;top:%dpx;width:296px;height:57px\">",id,tappable?id:"none",y);
      snprintf(tmp,sizeof(tmp),"%s%s",current?"✓ ":"",r->name[0]?r->name:"?");
      add("<div class=\"box head\" style=\"left:16px;top:8px;width:180px;height:20px\">");shortened(tmp,180,16);
      add("</div><div class=\"box small muted\" style=\"left:16px;top:31px;width:180px;height:18px\">");escaped(r->type);add("</div>");
      delay_text(d,sizeof(d),r->delay);
      add("<div class=\"box head right %s\" style=\"left:198px;top:18px;width:84px;height:20px\">",delay_class(r->delay));escaped(d);add("</div></a>");
    }
  }
  linkbox(12,342,92,48,"prev",L("‹ Prev","‹ 上页"),nodes.ok&&node_offset>0,PLAIN);
  linkbox(112,342,96,48,"test",pending&&pending_kind==JOB_DELAY?L("Testing","测速中"):L("Test","测速"),nodes.ok&&!blocked(),PRIMARY);
  linkbox(216,342,92,48,"next",L("Next ›","下页 ›"),nodes.ok&&node_offset+4<nodes.total,PLAIN);
  snprintf(tmp,sizeof(tmp),"%d / %d",node_offset/4+1,nodes.total?(nodes.total+3)/4:1);box(112,400,96,20,"muted center",tmp);
  const char *hint=pending&&pending_kind==JOB_DELAY?L("Testing every node, up to 20 s.","正在测试全部节点，最多 20 秒。"):
    pending&&pending_kind==JOB_SELECT?L("Switching node...","正在切换节点..."):
    nodes.ok&&!nodes.selectable?L("This group picks its node itself.","此分组自动选择节点。"):"";
  footer(430,40,hint,pending?"small warn":"small muted");
}
static void render_subs(void) {
  char tmp[256];
  header(L("Subscriptions","订阅"));
  snprintf(tmp,sizeof(tmp),L("%d / 5 saved · tap for actions","已保存 %d / 5 个，点击操作"),data.nsubs);
  box(16,62,288,20,"small muted",tmp);
  if(data.nsubs>0) {
    add("<div class=\"box card\" style=\"left:12px;top:88px;width:296px;height:%dpx\"></div>",data.nsubs*60+4);
    for(int i=0;i<data.nsubs;i++) {
      const struct sub_info *s=&data.subs[i];
      char id[8];snprintf(id,sizeof(id),"s%d",i);
      int y=90+60*i;
      if(i>0)grp_sep(y);
      if(s->active)add("<div class=\"box grp-hi\" style=\"left:16px;top:%dpx;width:288px;height:52px\"></div>",y+4);
      add("<a id=\"%s\" href=\"act:%s\" class=\"box grp%s\" style=\"left:12px;top:%dpx;width:296px;height:59px\">",
          id,!stale()?id:"none",!stale()?"":" off",y);
      add("<div class=\"box head\" style=\"left:16px;top:9px;width:%dpx;height:20px\">",s->active?196:234);shortened(s->name[0]?s->name:"?",s->active?196:234,16);add("</div>");
      if(s->active)add("<div class=\"box badge\" style=\"right:14px;top:9px;width:54px;height:22px;line-height:22px\">%s</div>",L("Active","当前"));
      else chevron(59);
      const char *cls="muted";
      if(!s->downloaded){snprintf(tmp,sizeof(tmp),"%s",L("Not downloaded yet","尚未下载"));cls="warn";}
      else if(s->failed){snprintf(tmp,sizeof(tmp),"%s",L("Last update failed","上次更新失败"));cls="bad";}
      else cls=usage_text(tmp,sizeof(tmp),s);
      add("<div class=\"box small %s\" style=\"left:16px;top:32px;width:236px;height:18px\">",stale()?"":cls);shortened(tmp,236,15);add("</div></a>");
    }
  } else box(28,150,264,60,"wrap muted center",L("Add subscriptions in the OpenUI webpage first.","请先在 OpenUI 网页中添加订阅。"));
  footer(412,40,pending&&pending_kind==JOB_REFRESH?L("Updating the subscription...","正在更新订阅..."):
         L("Adding and editing stay in OpenUI.","添加与编辑请在 OpenUI 中进行。"),pending?"small warn":"small muted");
}
static void render_sub_dialog(void) {
  const struct sub_info *s=NULL;
  char tmp[256],ago[48];
  for(int i=0;i<data.nsubs;i++)if(data.subs[i].id==chosen_sub)s=&data.subs[i];
  dialog_card(80,368);
  if(!s) {
    box(28,96,264,32,"title",L("Subscription removed","订阅已删除"));
    linkbox(24,356,272,52,"dismiss",L("Close","关闭"),1,PLAIN);
    return;
  }
  add("<div class=\"box title\" style=\"left:28px;top:94px;width:264px;height:32px\">");shortened(s->name[0]?s->name:"?",264,24);add("</div>");
  const char *cls=usage_text(tmp,sizeof(tmp),s);
  sbox(28,134,264,20,cls,tmp);
  ago_text(ago,sizeof(ago),s->updated);
  snprintf(tmp,sizeof(tmp),L("Updated %s · %d nodes","%s更新 · %d 个节点"),ago,s->proxies);
  sbox(28,156,264,20,"muted",tmp);
  if(!s->downloaded)box(28,178,264,20,"warn",L("Not downloaded yet","尚未下载"));
  else if(s->failed)box(28,178,264,20,"bad",L("Last update failed","上次更新失败"));
  else if(s->active)box(28,178,264,20,"good",L("In use","正在使用"));
  linkbox(24,212,272,52,"activate",s->active?L("Current subscription","当前订阅"):L("Use this subscription","设为当前"),!blocked()&&!s->active,PRIMARY);
  linkbox(24,272,272,52,"srefresh",pending&&pending_kind==JOB_REFRESH?L("Updating...","正在更新..."):L("Update now","立即更新"),!blocked(),PLAIN);
  linkbox(24,332,272,52,"dismiss",L("Cancel","取消"),1,PLAIN);
  if(data.clash.enabled)box(28,394,264,40,"wrap muted",L("Switching reloads Clash; traffic pauses briefly.","切换时 Clash 会重新加载，流量短暂中断。"));
}
static const char *source_text(const char *s) {
  return !strcmp(s,"pinned")?L("Bundled","内置"):!strcmp(s,"official")?L("Official release","官方发布"):
    !strcmp(s,"uploaded")?L("Uploaded","手动上传"):s[0]?L("Unknown","未知"):"--";
}
static const char *job_kind_text(const char *k) {
  return !strcmp(k,"check")?L("Update check","检查更新"):!strcmp(k,"update")?L("Core update","内核更新"):
    !strcmp(k,"rollback")?L("Rollback","回滚"):!strcmp(k,"geodata")?L("Geo data","GEO 数据"):
    !strcmp(k,"upload")?L("Upload","上传"):k;
}
static const char *job_step_text(const char *s) {
  static const struct { const char *step, *en, *zh; } steps[] = {
    {"checking","checking","检查中"},{"downloading","downloading","下载中"},{"extracting","extracting","解压中"},
    {"verifying","verifying","校验中"},{"testing","test-running","试运行中"},{"installing","installing","安装中"},
    {"restarting","restarting","重启中"},{"receiving","receiving","接收中"},
  };
  for(size_t i=0;i<sizeof(steps)/sizeof(steps[0]);i++)if(!strcmp(s,steps[i].step))return L(steps[i].en,steps[i].zh);
  return s;
}
/* A release tag goes back to the agent only if it is a plain version word. */
static int tag_ok(const char *t) {
  size_t n=strlen(t);
  if(!n||n>40)return 0;
  for(;*t;t++)if(!((*t>='0'&&*t<='9')||(*t>='a'&&*t<='z')||(*t>='A'&&*t<='Z')||strchr("._-",*t)))return 0;
  return 1;
}
/* Core actions need the updater, no other job and no running core job; "Update core"
 * also a newer release whose tag can go back. The page and its taps share these. */
static int core_idle(void) {
  const struct core_info *c=&data.core;
  return c->available&&!blocked()&&strcmp(c->state,"running");
}
static int core_update_ok(void) { return core_idle()&&data.core.newer&&tag_ok(data.core.latest); }
static void kv_row(int y, const char *label, const char *value, const char *cls) {
  box(28,y,118,20,"muted",label);
  char c[32];snprintf(c,sizeof(c),"head right %s",cls);
  sbox(146,y,148,20,c,value);
}
static void render_core(void) {
  const struct core_info *c=&data.core;
  char tmp[256],a[32],b[32];
  header(L("Core & data","内核与数据"));
  add("<div class=\"box %s\" style=\"left:12px;top:62px;width:296px;height:126px\"></div>",c->newer?"hero-net":"hero-proxy");
  mini_chip(24,74,34,"proxy","layers");
  sbox(68,72,140,22,"head",c->version[0]?c->version:"--");
  snprintf(tmp,sizeof(tmp),L("Prev: %s","上一版：%s"),c->previous[0]?c->previous:L("None","无"));
  sbox(68,94,154,18,"small muted",tmp);
  if(c->latest[0])status_pill(216,74,80,c->newer?"accent":"good",c->newer?L("New","可更新"):L("Latest ✓","最新 ✓"));
  else status_pill(216,74,80,"muted",L("Unchecked","未检查"));
  rect(24,120,272,1,"sep",NULL);
  box(16,129,94,16,"tiny muted center",L("Source","来源"));
  sbox(16,149,94,20,"head center",source_text(c->source));
  rect(112,134,1,34,"kpi-sep",NULL);
  box(114,129,92,16,"tiny muted center",L("Latest","最新"));
  sbox(114,149,92,20,c->newer?"head accent center":"head center",c->latest[0]?c->latest:"--");
  rect(208,134,1,34,"kpi-sep",NULL);
  box(210,129,94,16,"tiny muted center",L("Free","可用空间"));
  amount(a,sizeof(a),c->free);
  sbox(210,149,94,20,"head center",c->available?a:"--");
  int running=!strcmp(c->state,"running");
  const char *cls="small muted";
  if(!c->has)snprintf(tmp,sizeof(tmp),"%s",L("Loading status","正在加载状态"));
  else if(!c->available){snprintf(tmp,sizeof(tmp),"%s",L("Core updates are not available.","不支持内核更新。"));cls="small warn";}
  else if(!c->kind[0])snprintf(tmp,sizeof(tmp),"%s",L("No core job yet.","尚无内核任务。"));
  else {
    snprintf(tmp,sizeof(tmp),"%s: %s",job_kind_text(c->kind),running?job_step_text(c->step):
             !strcmp(c->state,"done")?L("done","完成"):L("failed","失败"));
    cls=running?"small warn":!strcmp(c->state,"done")?"small good":"small bad";
  }
  sbox(16,198,288,20,cls,tmp);
  tmp[0]=0;cls="small muted";
  if(running&&c->total){
    amount(a,sizeof(a),c->bytes);amount(b,sizeof(b),c->total);snprintf(tmp,sizeof(tmp),"%s / %s",a,b);
    sbox(16,218,160,18,"small muted",tmp);
    int pct=(int)(c->bytes*100/c->total);if(pct>100)pct=100;
    rect(16,240,288,6,"bar-track",NULL);
    if(pct>0)rect(16,240,pct*288/100,6,"fill-blue",NULL);
  } else {
    if(!running&&c->error[0]){snprintf(tmp,sizeof(tmp),"%s",c->error);cls="small bad";}
    else if(c->latest[0]&&c->published[0])snprintf(tmp,sizeof(tmp),L("Latest release: %s","最新发布：%s"),c->published);
    sbox(16,220,288,18,cls,tmp);
  }
  int idle=core_idle();
  linkbox(12,258,142,52,"ccheck",running&&!strcmp(c->kind,"check")?L("Checking","检查中"):L("Check update","检查更新"),idle,PLAIN);
  linkbox(166,258,142,52,"cupdate",L("Update core","更新内核"),core_update_ok(),PRIMARY);
  linkbox(12,320,142,52,"crollback",L("Roll back","回滚"),idle&&c->previous[0],DANGER);
  linkbox(166,320,142,52,"cgeo",L("Update GEO","更新 GEO"),idle,PLAIN);
  footer(390,60,L("New files are verified and test-run first; a running core restarts.","新文件会先校验并试运行；运行中的内核会重启。"),"small muted");
}
static const char *check_name(const char *id) {
  static const struct { const char *id, *en, *zh; } names[] = {
    {"clock","Clock","时钟"},{"core","Core","内核"},{"dns","DNS","DNS"},{"nodes","Nodes","节点"},
    {"fetch","Web access","外网访问"},{"devices","Devices","设备"},{"route","Routing","路由"},{"firewall","Firewall","防火墙"},
  };
  for(size_t i=0;i<sizeof(names)/sizeof(names[0]);i++)if(!strcmp(id,names[i].id))return L(names[i].en,names[i].zh);
  return id;
}
static const char *check_status(const char *s, const char **cls) {
  if(!strcmp(s,"pass")){*cls="good";return L("✓ Pass","✓ 通过");}
  if(!strcmp(s,"warn")){*cls="warn";return L("! Warning","! 注意");}
  if(!strcmp(s,"fail")){*cls="bad";return L("× Fail","× 失败");}
  *cls="muted";return L("- Skipped","- 跳过");
}
static const char *yes_no(long long v) { return v==NO_FIGURE?"?":v?"✓":"×"; }
/* The check's figures in words; the agent sends numbers, not English sentences. */
static void check_detail(char *buf, size_t n, const struct check_info *c) {
  const long long *v=c->v;
  const char *id=c->id;
  buf[0]=0;
  if(!strcmp(c->status,"skip")){snprintf(buf,n,"%s",L("Not run","未运行"));return;}
  if(!strcmp(id,"clock")) {
    if(v[0]==NO_FIGURE)snprintf(buf,n,"%s",L("No time source reached","无法获取网络时间"));
    /* B31 keeps Beijing time in the system clock; the core corrects its own. */
    else if(v[2]==1)snprintf(buf,n,"%s",L("Beijing time +8 h; core uses NTP","北京时间，快 8 小时，内核已校正"));
    else snprintf(buf,n,L("Off by %lld s","偏差 %lld 秒"),v[0]<0?-v[0]:v[0]);
  } else if(!strcmp(id,"core"))snprintf(buf,n,"%s",v[0]==1?L("Controller answers","控制接口正常"):L("Core does not answer","内核无响应"));
  else if(!strcmp(id,"dns")||!strcmp(id,"fetch")) {
    if(!strcmp(id,"dns"))snprintf(buf,n,L("China %s · abroad %s","国内 %s · 国外 %s"),yes_no(v[0]),yes_no(v[1]));
    else {
      /* HTTP status codes; none means the request failed. */
      char code[2][24];
      for(int i=0;i<2;i++){if(v[i]==NO_FIGURE)snprintf(code[i],sizeof(code[i]),"×");else snprintf(code[i],sizeof(code[i]),"%lld",v[i]);}
      snprintf(buf,n,L("China %s · abroad %s","国内 %s · 国外 %s"),code[0],code[1]);
    }
  } else if(!strcmp(id,"nodes")) {
    if(v[0]!=NO_FIGURE)snprintf(buf,n,L("HTTPS %lld ms","HTTPS %lld 毫秒"),v[0]);
    else if(v[1]!=NO_FIGURE)snprintf(buf,n,L("Only HTTP: %lld ms","仅 HTTP：%lld 毫秒"),v[1]);
    else snprintf(buf,n,"%s",L("The chosen node fails","所选节点不可用"));
    if(v[2]!=NO_FIGURE&&v[3]!=NO_FIGURE){size_t k=strlen(buf);snprintf(buf+k,n-k,L(" · %lld/%lld answer"," · %lld/%lld 可用"),v[2],v[3]);}
  } else if(!strcmp(id,"devices"))snprintf(buf,n,L("%lld of %lld devices use Clash","%lld / %lld 台设备走 Clash"),v[0]==NO_FIGURE?0:v[0],v[1]==NO_FIGURE?0:v[1]);
  else if(!strcmp(id,"route"))snprintf(buf,n,"%s",v[0]==1&&v[1]==1?L("Traffic and DNS enter the TUN","流量与 DNS 进入 TUN"):L("Not routed into the TUN","未进入 TUN"));
  else if(!strcmp(id,"firewall")) {
    if(v[2]==1)snprintf(buf,n,"%s",L("Transition guard still held","切换保护仍未解除"));
    else if(v[0]>0&&v[0]!=NO_FIGURE)snprintf(buf,n,L("Hooks missing: %lld","缺少挂载点：%lld 个"),v[0]);
    else if(v[1]>0&&v[1]!=NO_FIGURE)snprintf(buf,n,L("Hooks not first: %lld","挂载点未排在最前：%lld 个"),v[1]);
    else if(v[3]>0&&v[3]!=NO_FIGURE)snprintf(buf,n,L("Rejected packets: %lld","已拒绝数据包：%lld 个"),v[3]);
    else snprintf(buf,n,"%s",L("Rules in place","规则完整"));
  }
}
static void render_cfopt(void) {
  const struct cfopt_info *c=&data.cfopt;
  char tmp[128],ago[48];
  header(L("CF IP optimizer","CF IP 优选"));
  const char *cls,*s=cfopt_summary(&cls);
  add("<div class=\"box %s\" style=\"left:12px;top:62px;width:296px;height:88px\"></div>",hero_cls_for(cls,"hero-tool"));
  mini_chip(24,74,34,!strcmp(cls,"good")?"power":"tool","speed");
  if(c->has&&c->ip[0]&&!c->running&&!(pending&&pending_kind==JOB_CFOPT)) {
    snprintf(tmp,sizeof(tmp),"head %s",strcmp(cls,"muted")?cls:"");
    sbox(68,71,226,20,tmp,s);
    int n=snprintf(tmp,sizeof(tmp),"TLS %u ms",c->tls_ms);
    if(c->speed_kbps)snprintf(tmp+n,sizeof(tmp)-n," · %.1f Mbps",c->speed_kbps/1000.0);
    sbox(68,94,226,18,"small muted",tmp);
    if(c->last_run){ago_text(ago,sizeof(ago),c->last_run);snprintf(tmp,sizeof(tmp),L("Last run %s","上次运行 %s"),ago);}
    else snprintf(tmp,sizeof(tmp),"%s",L("Not run yet","尚未运行"));
    sbox(24,124,272,18,"tiny faint",tmp);
  } else {
    box(68,78,136,20,"head",L("CF IP optimizer","CF IP 优选"));
    status_pill(208,77,86,cls,c->running?L("Running","运行中"):!c->enabled?L("Off","已关闭"):L("Standby","待命"));
    snprintf(tmp,sizeof(tmp),"small %s",strcmp(cls,"muted")?cls:"muted");
    sbox(24,118,272,20,tmp,s);
  }
  if(c->interval)snprintf(tmp,sizeof(tmp),L("Every %d h while Clash runs","Clash 运行时每 %d 小时"),c->interval);
  else snprintf(tmp,sizeof(tmp),"%s",L("Only when started here or in OpenUI","仅在此处或 OpenUI 手动运行"));
  add("<div class=\"box card\" style=\"left:12px;top:160px;width:296px;height:58px\"></div>");
  grp_icon_switch_row(162,54,"cfauto","cfauto","tool","bolt",L("Auto optimize","自动优选"),tmp,c->has&&c->enabled,c->has&&!blocked());
  linkbox(12,228,296,52,"cfrun",c->running||(pending&&pending_kind==JOB_CFOPT)?L("Optimizing, about 1 min","正在优选，约 1 分钟"):
          L("Optimize now","立即优选"),cfopt_can_run(),PRIMARY);
  box(20,292,280,118,"wrap small muted",L("Shortlists Cloudflare addresses, then measures the best ones through the node itself and uses the fastest. The runner-up and the domain stay as fallbacks. A full run at most once a day.",
      "先粗筛 Cloudflare 地址，再让最好的几个真实经过节点测量，使用最快的一个；第二名和原域名保留为备用。完整测试每天最多一次。"));
  footer(418,40,notice[0]?"":L("Interval and speed test: OpenUI → Proxy → Clash","间隔与测速设置：OpenUI → 代理 → Clash"),"small faint");
}
static void render_diag(void) {
  const struct diag_info *d=&data.diag;
  char tmp[256],ago[48];
  header(L("Diagnostics","诊断"));
  linkbox(12,60,296,50,"drun",d->running||(pending&&pending_kind==JOB_DIAG)?L("Running, up to 30 s","正在诊断，最多 30 秒"):L("Run diagnostics","运行诊断"),
          d->has&&!d->running&&!blocked(),PRIMARY);
  const char *cls,*v=diag_summary(&cls);
  snprintf(tmp,sizeof(tmp),"head %s",strcmp(cls,"muted")?cls:"");
  sbox(16,122,288,20,tmp,v);
  if(notice[0]||stale())footer(144,18,"","small muted");
  else if(d->finished&&!d->running){ago_text(ago,sizeof(ago),d->finished);snprintf(tmp,sizeof(tmp),L("Finished %s","%s完成"),ago);box(16,144,288,18,"small muted",tmp);}
  int shown_c=d->n-diag_offset;if(shown_c>4)shown_c=4;if(shown_c<0)shown_c=0;
  if(shown_c>0) {
    add("<div class=\"box card\" style=\"left:12px;top:170px;width:296px;height:%dpx\"></div>",shown_c*54+4);
    for(int i=0;i<shown_c;i++) {
      const struct check_info *c=&d->checks[diag_offset+i];
      int y=172+54*i;
      if(i>0)grp_sep(y);
      box(26,y+7,172,20,"head",check_name(c->id));
      const char *scls,*st=check_status(c->status,&scls);
      status_pill(216,y+6,78,scls,st);
      check_detail(tmp,sizeof(tmp),c);sbox(26,y+29,268,18,"small muted",tmp);
    }
  } else if(d->has&&!d->n&&!d->running) box(28,240,264,60,"wrap muted center",L("Checks clock, core, DNS, nodes, web access, devices, routing and firewall.","检查时钟、内核、DNS、节点、外网访问、设备、路由与防火墙。"));
  linkbox(12,404,100,48,"prev",L("‹ Prev","‹ 上页"),diag_offset>0,PLAIN);
  linkbox(208,404,100,48,"next",L("Next ›","下页 ›"),diag_offset+4<d->n,PLAIN);
  snprintf(tmp,sizeof(tmp),"%d / %d",diag_offset/4+1,d->n?(d->n+3)/4:1);box(112,418,96,20,"muted center",tmp);
}
/* eSIM actions need lpac on the device and no eSIM job running. */
static int esim_idle(void) {
  const struct esim_info *e=&data.esim;
  return e->has&&e->installed&&!blocked()&&strcmp(e->state,"running");
}
static const char *esim_kind_text(const char *k) {
  return !strcmp(k,"scan")?L("Reading","读卡"):!strcmp(k,"enable")?L("Switching","切换"):!strcmp(k,"disable")?L("Disabling","停用"):
    !strcmp(k,"nickname")?L("Renaming","改名"):!strcmp(k,"delete")?L("Deleting","删除"):!strcmp(k,"download")?L("Downloading","下载"):
    !strcmp(k,"notifications")?L("Notifications","通知"):k;
}
static const char *esim_step_text(const char *s) {
  static const struct { const char *step, *en, *zh; } steps[] = {
    {"reading","reading the card","读取卡片"},{"es10c_enable_profile","switching on the card","卡上切换"},
    {"es10c_disable_profile","disabling on the card","卡上停用"},{"radio_offline","radio off","关闭无线电"},
    {"sim_power_cycle","restarting the SIM","重启 SIM 卡"},{"radio_online","radio on","打开无线电"},
    {"sim_reading","modem reads the card","基带读卡"},{"firmware","waiting for the firmware","等待固件"},
    {"es10c_delete_profile","deleting","删除中"},{"es10c_set_nickname","saving","保存中"},
    {"es9p_handle_notification","sending notifications","发送通知"},
  };
  for(size_t i=0;i<sizeof(steps)/sizeof(steps[0]);i++)if(!strcmp(s,steps[i].step))return L(steps[i].en,steps[i].zh);
  return !strncmp(s,"es9p_",5)||!strncmp(s,"es10b_",6)||!strncmp(s,"es8p_",5)?L("downloading","下载中"):s;
}
static const char *esim_card_text(const struct esim_info *e, const char **cls) {
  *cls="";
  if(!e->has)return data.stamp?L("Unavailable","不可用"):L("Loading status","正在加载状态");
  if(!e->installed){*cls="warn";return L("lpac is not installed","设备上没有安装 lpac");}
  if(!strcmp(e->card,"euicc"))return L("eUICC card","eUICC 卡");
  if(!strcmp(e->card,"sim")){*cls="warn";return L("An ordinary SIM card","普通 SIM 卡");}
  if(!strcmp(e->card,"absent")){*cls="warn";return L("No card in the tray","卡槽中没有卡");}
  if(!strcmp(e->card,"error")){*cls="bad";return L("The card could not be read","无法读取卡片");}
  return L("Not read yet","尚未读取");
}
/* The agent's message, in a few words for the known ones; others as sent (English). */
static const char *esim_error_text(const char *e) {
  static const struct { const char *needle, *en, *zh; } known[] = {
    {"catBusy","Card busy: restart or reinsert it","卡片忙：请重启设备或重新插卡"},
    {"did not answer in time","The modem did not answer","基带没有响应"},
    {"SIM service is not reachable","The modem's SIM service is unavailable","无法连接基带的 SIM 服务"},
    {"still reads the previous profile","The modem still reads the old profile","基带仍读到原来的配置文件"},
    {"radio did not","The radio did not switch; restart","无线电未能切换，请重启设备"},
    {"not an eUICC","Not an eUICC card","不是 eUICC 卡"},
  };
  for(size_t i=0;i<sizeof(known)/sizeof(known[0]);i++)if(strstr(e,known[i].needle))return L(known[i].en,known[i].zh);
  return e;
}
/* Menu detail: the enabled profile, or what is in the tray. */
static const char *esim_summary(void) {
  const struct esim_info *e=&data.esim;
  if(e->has&&!strcmp(e->card,"euicc")) {
    for(int i=0;i<e->n;i++)if(e->rows[i].enabled)return e->rows[i].name[0]?e->rows[i].name:L("Enabled profile","已启用配置");
    return L("No profile enabled","没有启用的配置文件");
  }
  const char *cls;
  return e->has&&e->card[0]?esim_card_text(e,&cls):L("Profiles on a removable eUICC","可插拔 eUICC 配置文件");
}
static void render_esim(void) {
  const struct esim_info *e=&data.esim;
  char tmp[256];
  header("eSIM");
  const char *cls,*card=esim_card_text(e,&cls);
  add("<div class=\"box %s\" style=\"left:12px;top:60px;width:296px;height:64px\"></div>",!strcmp(cls,"bad")?"hero-bad":!strcmp(cls,"warn")?"hero-tool":"hero-net");
  mini_chip(24,74,34,!strcmp(cls,"bad")?"bad":!strcmp(cls,"warn")?"tool":"net","sim");
  char c[24];snprintf(c,sizeof(c),"head %s",cls);
  sbox(68,70,136,20,c,card);
  if(!strcmp(e->card,"euicc")){snprintf(tmp,sizeof(tmp),L("%d profiles","%d 个配置"),e->total);status_pill(212,69,84,"accent",tmp);}
  int running=!strcmp(e->state,"running");
  const char *line_cls="small muted";
  if(running){snprintf(tmp,sizeof(tmp),"%s: %s",esim_kind_text(e->kind),esim_step_text(e->step));line_cls="small warn";}
  else if(e->reboot){snprintf(tmp,sizeof(tmp),"%s",L("Restart the device to finish switching.","请重启设备以完成切换。"));line_cls="small warn";}
  else if(!strcmp(e->state,"failed")&&e->error[0]){snprintf(tmp,sizeof(tmp),"%s",esim_error_text(e->error));line_cls="small bad";}
  else if(!strcmp(e->card,"error")&&e->error[0]){snprintf(tmp,sizeof(tmp),"%s",esim_error_text(e->error));line_cls="small bad";}
  else if(!strcmp(e->state,"done")&&!strcmp(e->kind,"enable")&&e->firmware_ready==1){snprintf(tmp,sizeof(tmp),"%s",L("Switched. Mobile data reconnects shortly.","已切换，移动数据稍后恢复。"));line_cls="small good";}
  else if(!strcmp(e->card,"euicc"))snprintf(tmp,sizeof(tmp),"%s",e->n?L("Tap a profile to switch to it.","点击配置文件即可切换。"):L("Add profiles in OpenUI.","请在 OpenUI 中添加配置文件。"));
  else if(!strcmp(e->card,"sim"))snprintf(tmp,sizeof(tmp),"%s",L("Profiles need an eUICC card.","配置文件需要 eUICC 卡。"));
  else tmp[0]=0;
  sbox(68,94,228,18,line_cls,tmp);
  int shown_e=e->n-esim_offset;if(shown_e>4)shown_e=4;if(shown_e<0)shown_e=0;
  if(shown_e>0) {
    add("<div class=\"box card\" style=\"left:12px;top:134px;width:296px;height:%dpx\"></div>",shown_e*52+4);
    for(int i=0;i<shown_e;i++) {
      const struct esim_row *r=&e->rows[esim_offset+i];
      char id[8];snprintf(id,sizeof(id),"e%d",i);
      int on=r->enabled,y=136+52*i;
      if(i>0)grp_sep(y);
      if(on)add("<div class=\"box grp-hi\" style=\"left:16px;top:%dpx;width:288px;height:44px\"></div>",y+4);
      add("<a id=\"%s\" href=\"act:%s\" class=\"box grp%s\" style=\"left:12px;top:%dpx;width:296px;height:51px\">",
          id,!on&&esim_idle()?id:"none",on?"":!esim_idle()?" off":"",y);
      add("<div class=\"box head\" style=\"left:16px;top:6px;width:%dpx;height:20px\">",on?196:234);shortened(r->name[0]?r->name:"?",on?196:234,16);add("</div>");
      if(on)add("<div class=\"box badge\" style=\"right:14px;top:14px;width:54px;height:22px;line-height:22px\">%s</div>",L("Active","当前"));
      else chevron(51);
      snprintf(tmp,sizeof(tmp),"ICCID …%s%s%s",r->tail,!strcmp(r->cls,"test")?L(" · test"," · 测试"):"",!strcmp(r->cls,"provisioning")?L(" · provisioning"," · 预置"):"");
      add("<div class=\"box small muted\" style=\"left:16px;top:27px;width:236px;height:18px\">");shortened(tmp,236,15);add("</div></a>");
    }
  }
  if(e->n>4) {
    linkbox(12,354,100,48,"prev",L("‹ Prev","‹ 上页"),esim_offset>0,PLAIN);
    linkbox(208,354,100,48,"next",L("Next ›","下页 ›"),esim_offset+4<e->n,PLAIN);
    snprintf(tmp,sizeof(tmp),"%d / %d",esim_offset/4+1,(e->n+3)/4);box(112,368,96,20,"muted center",tmp);
  } else footer(366,20,L("Download, rename and delete in OpenUI.","下载、改名和删除请在 OpenUI 中进行。"),"small muted");
  linkbox(12,414,142,50,"escan",running&&!strcmp(e->kind,"scan")?L("Reading","读取中"):L("Read again","重新读取"),esim_idle(),PLAIN);
  linkbox(166,414,142,50,"ereboot",L("Restart device","重启设备"),e->reboot&&!blocked(),DANGER);
}
/* The Wi-Fi uplink switch needs fresh status, no job, and a saved network to turn on. */
static int uplink_switch_ok(void) {
  const struct uplink_info *u=&data.uplink;
  return u->has&&!blocked()&&(u->enabled||u->saved>0);
}
/* Login mode: for a joined network with an address that wants a login (or has no internet). */
static int uplink_login_ok(void) {
  const struct uplink_info *u=&data.uplink;
  return u->has&&u->enabled&&!blocked()&&u->ip[0]&&(u->state=='p'||u->state=='i');
}
/* A confirmation must still match the fresh uplink snapshot it was opened for. */
static int uplink_confirm_ok(void) {
  return confirm_rev==data.uplink.rev&&(confirm_target==2?uplink_login_ok():
    uplink_switch_ok()&&confirm_target==!data.uplink.enabled);
}
static const char *uplink_reason_text(const char *code) {
  static const struct { const char *code, *en, *zh; } reasons[] = {
    {"paused","Paused; turn off and on to retry","已暂停，关闭再打开可重试"},
    {"booting","Waiting for the device to start","正在等待设备启动完成"},
    {"radio","Wi-Fi is off; turn the hotspot on","Wi-Fi 已关闭，请先打开热点"},
    {"settle","Waiting for the Wi-Fi radio","正在等待 Wi-Fi 射频就绪"},
    {"supplicant","wpa_supplicant is missing","设备缺少 wpa_supplicant"},
    {"dhcp","udhcpc is missing","设备缺少 udhcpc"},
    {"iface","The radio refused a client link","射频拒绝建立客户端连接"},
    {"password","Wrong Wi-Fi password","Wi-Fi 密码错误"},
    {"rejected","The network refused the connection","上游网络拒绝连接"},
    {"range","No saved network in range","附近没有已保存的网络"},
    {"overlap","Its addresses clash with the LAN","上游网段与局域网冲突"},
    {"internet","The network has no internet","上游网络无法上网"},
    {"portal","It needs a web login first","需要先在网页上登录"},
    {"nologin","Join a network before login","需要先连上网络才能认证"},
  };
  for(size_t i=0;i<sizeof(reasons)/sizeof(reasons[0]);i++)
    if(!strcmp(code,reasons[i].code))return L(reasons[i].en,reasons[i].zh);
  return code[0]?L("See OpenUI for details","详情请查看 OpenUI"):"";
}
static const char *uplink_state_text(char state) {
  switch(state) {
  case 'o': return L("Off","已关闭");
  case 'u': return L("Unavailable","不可用");
  case 'c': return L("Connecting","正在连接");
  case 'd': return L("Getting an address","正在获取地址");
  case 'k': return L("Checking internet","正在检查网络");
  case 'n': return L("On Wi-Fi","正在使用 Wi-Fi");
  case 'i': return L("No internet","无法上网");
  case 'p': return L("Needs web login","需要网页认证");
  case 'g': return L("Login mode","认证模式中");
  default: return L("Unavailable","不可用");
  }
}
static int uplink_applying(void) { return pending&&pending_kind==JOB_UPLINK; }
static const char *uplink_class(void) {
  const struct uplink_info *u=&data.uplink;
  return !data.stamp||uplink_applying()?"warn":stale()?"bad":!u->has||u->state=='o'?"muted":
    u->state=='n'?"good":u->state=='u'||u->state=='i'?"bad":"warn";
}
/* Menu and Overview detail: the state, with the network's name when on it. */
static const char *uplink_summary(void) {
  static char text[128];
  const struct uplink_info *u=&data.uplink;
  if(!data.stamp)return L("Loading status","正在加载状态");
  if(stale())return L("Status is stale","状态已过期");
  if(uplink_applying())return L("Applying changes","正在应用更改");
  if(!u->has)return L("Join a Wi-Fi for internet","连接上游 Wi-Fi 上网");
  if(u->state=='n'){snprintf(text,sizeof(text),"%s · %s",uplink_state_text('n'),u->ssid);return text;}
  if(u->state=='o')return u->saved?L("Wi-Fi upstream off","Wi-Fi 上游已关闭"):data.relay.has?L("Add or scan a Wi-Fi network","添加或扫描 Wi-Fi 网络"):L("Add networks in OpenUI","请在 OpenUI 中添加网络");
  return uplink_state_text(u->state);
}
#include "relay_keyboard.h"
#include "relay_pages.h"
static void render_uplink(void) {
  if(render_relay_full())return;
  const struct uplink_info *u=&data.uplink;
  char tmp[256],rx[32],tx[32];
  header(L("Wi-Fi relay","无线中继"));
  const char *cls=uplink_class();
  add("<div class=\"box %s\" style=\"left:12px;top:60px;width:296px;height:86px\"></div>",hero_cls_for(cls,"hero-teal"));
  mini_chip(24,74,34,!strcmp(cls,"good")?"power":"teal","wifi_tether");
  const char *st=!data.stamp||stale()||uplink_applying()?uplink_summary():u->has&&u->state=='n'?L("Connected","已连接"):uplink_state_text(u->has?u->state:'u');
  sbox(68,70,136,20,"head",u->ssid[0]?u->ssid:L("Wi-Fi relay","无线中继"));
  status_pill(208,69,88,cls,st);
  /* Report uplink status, not proxy or per-device routing policy. */
  const char *line=uplink_reason_text(u->reason),*line_cls="small muted";
  if(!u->has)line=L("This agent has no Wi-Fi relay.","此 Agent 不支持 无线中继。");
  else if(u->state=='o')line=u->saved?L("Wi-Fi upstream is off.","Wi-Fi 上游已关闭。"):data.relay.has?L("Add a manual SSID or scan nearby.","可手动添加 SSID 或扫描附近网络。"):L("Add networks in OpenUI first.","请先在 OpenUI 中添加网络。");
  else if(u->state=='n')line=L("Wi-Fi upstream connected.","Wi-Fi 上游已连接。");
  else if(u->state=='g')line=L("Sign in on a connected device.","请在已连接的设备上登录。");
  else if(line[0])line_cls=u->state=='u'||u->state=='i'||!strcmp(u->reason,"password")?"small bad":"small warn";
  else line=L("Looking for saved networks.","正在寻找已保存的网络。");
  sbox(68,94,226,18,line_cls,line);
  sbox(24,122,272,18,"tiny faint",L("Routing policy: see OpenUI","分流策略请查看 OpenUI"));
  add("<div class=\"box card\" style=\"left:12px;top:154px;width:296px;height:104px\"></div>");
  kv_row(164,L("Network","网络"),u->ssid[0]?u->ssid:"--","");
  if(u->has_signal&&u->band[0])snprintf(tmp,sizeof(tmp),"%d dBm · %s GHz",u->signal,u->band);
  else if(u->has_signal)snprintf(tmp,sizeof(tmp),"%d dBm",u->signal);
  else snprintf(tmp,sizeof(tmp),"--");
  kv_row(186,L("Signal","信号"),tmp,!u->has_signal?"":u->signal>=-65?"good":u->signal>=-75?"warn":"bad");
  kv_row(208,L("Address","地址"),u->ip[0]?u->ip:"--","");
  unsigned long long now=(unsigned long long)time(NULL),s=u->since&&now>u->since?now-u->since:0;
  if(!u->since||u->state!='n')snprintf(tmp,sizeof(tmp),"--");
  else if(s>=86400)snprintf(tmp,sizeof(tmp),L("%llud %lluh","%llu 天 %llu 时"),s/86400,s/3600%24);
  else if(s>=3600)snprintf(tmp,sizeof(tmp),L("%lluh %llum","%llu 时 %llu 分"),s/3600,s/60%60);
  else snprintf(tmp,sizeof(tmp),L("%llu min","%llu 分钟"),s/60);
  kv_row(230,L("Online for","已连接"),tmp,"");
  if(data.relay.has) {
    linkbox(12,268,142,46,"rsaved",L("Saved networks","已保存网络"),1,PLAIN);
    linkbox(166,268,142,46,"rmanual",L("Manual SSID","手动添加"),relay_ready(),PLAIN);
    linkbox(12,322,142,46,"rdisconnect",L("Disconnect","断开连接"),relay_ready()&&u->enabled,DANGER);
    linkbox(166,322,142,46,"rreconnect",L("Reconnect…","重新连接…"),relay_ready()&&u->saved>0,PRIMARY);
    linkbox(12,376,142,46,"rnearby",L("Nearby / scan","附近 / 扫描"),1,PRIMARY);
    linkbox(166,376,142,46,"ulogin",L("Start login","开始认证"),uplink_login_ok(),PLAIN);
    relay_warning(430);return;
  }
  amount(rx,sizeof(rx),u->rx);amount(tx,sizeof(tx),u->tx);
  traffic_duo(268,rx,tx);
  /* A network that wants a web login: login mode next to the switch. */
  if(uplink_login_ok()||u->state=='g') {
    linkbox(12,346,142,54,"ulogin",u->state=='g'?L("Logging in","认证中"):L("Start login","开始认证"),uplink_login_ok(),PRIMARY);
    linkbox(166,346,142,54,"utoggle",uplink_applying()?L("Applying","正在应用"):L("Turn off","关闭中继"),uplink_switch_ok(),DANGER);
    footer(414,40,L("Then open the login page on a phone or computer on this hotspot.","然后用连着本热点的手机或电脑打开登录页。"),"small muted");
    return;
  }
  linkbox(12,346,296,54,"utoggle",uplink_applying()?L("Applying","正在应用"):u->enabled?L("Turn off Wi-Fi relay","关闭 无线中继"):L("Turn on Wi-Fi relay","开启 无线中继"),
          uplink_switch_ok(),u->enabled?DANGER:PRIMARY);
  footer(414,40,L("Manage networks in OpenUI. Shared radio may interrupt connections.","网络与密码请在 OpenUI 中管理；共享射频可能中断连接。"),"small muted");
}
static void format_rate(char *buf, size_t n, unsigned long long kbps) {
  if(kbps>=100000)snprintf(buf,n,"%.0fM",(double)kbps/1000.0);
  else if(kbps>=1000)snprintf(buf,n,"%.1fM",(double)kbps/1000.0);
  else snprintf(buf,n,"%lluK",kbps);
}
/* A name or address the agent sent, not its "-" for none. */
static int named(const char *s) { return s[0]&&strcmp(s,"-"); }
/* "5 min", "2 h 10 min" for how long a station has been connected. */
static void connected_for(char *buf, size_t n, unsigned long long s) {
  if(s>=3600)snprintf(buf,n,L("%lluh %llum","%llu 时 %llu 分"),s/3600,s/60%60);
  else snprintf(buf,n,L("%llu min","%llu 分"),s/60);
}
/* One device row inside a grouped card, with its action button on the right (Kick / Unblock). */
static void device_row(int y, const char *title, const char *detail, const char *id, const char *label, int enabled, int tone) {
  add("<div class=\"box grp\" style=\"left:12px;top:%dpx;width:296px;height:61px\">",y);
  add("<div class=\"name\" style=\"top:9px;right:96px\">");shortened(title,188,16);
  add("</div><div class=\"sub\" style=\"top:33px;right:96px\">");shortened(detail,188,15);add("</div></div>");
  linkbox(220,y+7,80,48,id,label,enabled,tone);
}
static void render_wifi_devices(void) {
  char title[64],detail[96],age[32],id[8];
  int can=!blocked();
  header(L("Connected devices","已连接设备"));
  int shown_w=data.nwsta-wifi_offset;if(shown_w>4)shown_w=4;if(shown_w<0)shown_w=0;
  if(!data.nwsta)box(28,150,264,40,"wrap muted center",L("No Wi-Fi devices connected","暂无连接 Wi-Fi 的设备"));
  else if(shown_w>0) {
    add("<div class=\"box card\" style=\"left:12px;top:64px;width:296px;height:%dpx\"></div>",shown_w*62+4);
    for(int k=0;k<shown_w;k++) {
      const struct wifi_sta *w=&data.wsta[wifi_offset+k];
      snprintf(title,sizeof(title),"%s",named(w->name)?w->name:w->mac);
      connected_for(age,sizeof(age),w->secs);
      /* About 20 characters fit: the address and band; without an address, signal and age. */
      if(named(w->ip))snprintf(detail,sizeof(detail),"%s · %s",w->ip,w->band==5?"5G":"2.4G");
      else if(w->signal)snprintf(detail,sizeof(detail),"%s · %lld dBm · %s",w->band==5?"5G":"2.4G",w->signal,age);
      else snprintf(detail,sizeof(detail),"%s · %s",w->band==5?"5G":"2.4G",age);
      snprintf(id,sizeof(id),"kick%d",k);
      int y=66+k*62;
      if(k>0)grp_sep(y);
      device_row(y,title,detail,id,L("Kick","踢出"),can,DANGER);
    }
  }
  linkbox(12,328,100,48,"wprev",L("‹ Prev","‹ 上页"),wifi_offset>0,PLAIN);
  linkbox(208,328,100,48,"wnext",L("Next ›","下页 ›"),wifi_offset+4<data.nwsta,PLAIN);
  snprintf(detail,sizeof(detail),"%d / %d",wifi_offset/4+1,data.nwsta?(data.nwsta+3)/4:1);box(112,342,96,20,"muted center",detail);
  snprintf(detail,sizeof(detail),L("%d blocked","%d 台"),data.nwblk);
  add("<div class=\"box card\" style=\"left:12px;top:388px;width:296px;height:52px\"></div>");
  grp_icon_row(12,389,296,50,"wblocked","tool","shield",L("Blocked devices","已拉黑设备"),detail,"muted",1);
  footer(448,22,pending&&pending_kind==JOB_TOOL?L("Applying…","正在应用…"):L("Kick = block, even under a new MAC","踢出即拉黑，换 MAC（同名）也会被拦"),pending?"small warn":"small faint");
}
static void render_wifi_blocked(void) {
  char title[64],id[8],tmp[32];
  int can=!blocked();
  header(L("Blocked devices","已拉黑设备"));
  int shown_b=data.nwblk-wifi_offset;if(shown_b>4)shown_b=4;if(shown_b<0)shown_b=0;
  if(!data.nwblk)box(28,150,264,40,"wrap muted center",L("No blocked devices","没有被拉黑的设备"));
  else if(shown_b>0) {
    add("<div class=\"box card\" style=\"left:12px;top:64px;width:296px;height:%dpx\"></div>",shown_b*62+4);
    for(int k=0;k<shown_b;k++) {
      const struct wifi_blocked *b=&data.wblk[wifi_offset+k];
      snprintf(title,sizeof(title),"%s",named(b->name)?b->name:L("Unknown device","未知设备"));
      snprintf(id,sizeof(id),"unb%d",k);
      int y=66+k*62;
      if(k>0)grp_sep(y);
      device_row(y,title,b->mac,id,L("Unblock","解除"),can,PLAIN);
    }
  }
  linkbox(12,328,100,48,"wprev",L("‹ Prev","‹ 上页"),wifi_offset>0,PLAIN);
  linkbox(208,328,100,48,"wnext",L("Next ›","下页 ›"),wifi_offset+4<data.nwblk,PLAIN);
  snprintf(tmp,sizeof(tmp),"%d / %d",wifi_offset/4+1,data.nwblk?(data.nwblk+3)/4:1);box(112,342,96,20,"muted center",tmp);
  footer(392,48,pending&&pending_kind==JOB_TOOL?L("Applying…","正在应用…"):
         L("Unblock also clears entries with the same name; the device can join again.","解除会一并解除同名的记录，设备可重新连接 Wi-Fi。"),pending?"small warn":"small muted");
}
static void render_wifi(void) {
  if(wifi_view==1){render_wifi_devices();return;}
  if(wifi_view==2){render_wifi_blocked();return;}
  const struct toolbox_info *h=&data.toolbox;
  char tmp[128];
  int can=!blocked()&&h->has;
  header(L("Wi-Fi","Wi-Fi"));
  add("<div class=\"box hero-net\" style=\"left:12px;top:60px;width:296px;height:104px\"></div>");
  mini_chip(24,71,32,"net","wifi");
  box(66,68,140,16,"tiny muted",L("Hotspot SSID","热点名称"));
  sbox(66,85,154,20,"head",h->wifi_ssid[0]?h->wifi_ssid:"--");
  status_pill(224,74,72,(h->wifi_2g_on||h->wifi_5g_on)?"good":"muted",
      (h->wifi_2g_on&&h->wifi_5g_on)?"2.4 · 5G":h->wifi_5g_on?"5 GHz":h->wifi_2g_on?"2.4 GHz":L("Off","已关闭"));
  grp_sep(110);
  if(data.nwblk)snprintf(tmp,sizeof(tmp),L("%d online · %d blocked","%d 台在线 · %d 台已拉黑"),data.nwsta,data.nwblk);
  else snprintf(tmp,sizeof(tmp),L("%d online · tap to kick","%d 台在线 · 点击查看与踢出"),data.nwsta);
  grp_icon_row(12,112,296,50,"wclients","teal","users",L("Connected devices","已连接设备"),tmp,data.nwsta?"good":"muted",1);
  section(174,L("Bands","频段"));
  add("<div class=\"box card\" style=\"left:12px;top:196px;width:296px;height:118px\"></div>");
  grp_icon_switch_row(198,57,"w2",h->wifi_2g_on?"w2off":"w2on","net","wifi","2.4 GHz",h->wifi_2g_on?L("On · wider range","已开启 · 覆盖更远"):L("Off","已关闭"),h->wifi_2g_on,can);
  grp_sep(255);
  grp_icon_switch_row(256,56,"w5",h->wifi_5g_on?"w5off":"w5on","teal","wifi","5 GHz",h->wifi_5g_on?L("On · faster nearby","已开启 · 近距离更快"):L("Off","已关闭"),h->wifi_5g_on,can);
  static const int levels[]={100,80,50,20};
  const char *names[]={L("Max","最大"),L("High","高"),L("Mid","中"),L("Low","低")};
  if(!h->has_wifi_power)snprintf(tmp,sizeof(tmp),"%s",L("Power · unknown","发射功率 · 未知"));
  else snprintf(tmp,sizeof(tmp),L("Power · 2.4G %llu · 5G %llu dBm","发射功率 · 2.4G %llu dBm · 5G %llu dBm"),h->wifi_dbm_2g,h->wifi_dbm_5g);
  section(326,tmp);
  seg_track(348,56);
  for(int i=0;i<4;i++) {
    char id[8];snprintf(id,sizeof(id),"wpw%d",i);
    int now=h->has_wifi_power&&h->wifi_pct_2g==(unsigned long long)levels[i]&&h->wifi_pct_5g==(unsigned long long)levels[i];
    seg_btn(16+i*72,352,72,48,id,names[i],can&&h->has_wifi_power,now);
  }
  footer(414,48,pending&&pending_kind==JOB_TOOL?L("Applying Wi-Fi changes...","正在应用 Wi-Fi 设置..."):
         L("Lower = less range and interference. No disconnects.","降低功率覆盖变小、干扰更少；设置时设备不会断开。"),pending?"small warn":"small muted");
}
/* The chart's full height: the smallest 1/2/5 step at or above the peak, at least 1 Mbit/s. */
static unsigned long long chart_scale(const struct speed_chart *c) {
  unsigned long long peak=0,base=1000;
  for(int i=0;i<c->n;i++){if(c->down[i]>peak)peak=c->down[i];if(c->up[i]>peak)peak=c->up[i];}
  for(;;base*=10) {
    if(base>=peak)return base;
    if(base*2>=peak)return base*2;
    if(base*5>=peak)return base*5;
  }
}
/* Recent speed as bars: download green, upload a blue tick at its level; newest on the
 * right, one column per point. Plain boxes, so it costs a page redraw and nothing else. */
static void draw_speed_chart(int x, int y, int w, int h) {
  const struct speed_chart *c=&data.chart;
  unsigned long long scale=chart_scale(c);
  char tmp[24];
  rect(x,y+h,w,1,"line",NULL);
  for(int i=0;i<c->n;i++) {
    int col=CHART_POINTS-c->n+i,x0=x+col*w/CHART_POINTS,cw=x+(col+1)*w/CHART_POINTS-x0-1;
    int dh=(int)((unsigned long long)c->down[i]*h/scale),uh=(int)((unsigned long long)c->up[i]*h/scale);
    if(dh>0)rect(x0,y+h-dh,cw,dh,"",c->down[i]*2>scale?"#4cc97a":"#2f8a55");
    if(uh>0)rect(x0,y+h-(uh<2?2:uh),cw,2,"","#4c9eeb");
  }
  snprintf(tmp,sizeof(tmp),"%lluM",scale/1000);
  box(x,y-2,w,20,"faint right",tmp);
}
static void render_signal(void) {
  const struct toolbox_info *h=&data.toolbox;
  const struct speed_chart *c=&data.chart;
  char tmp[128],d_rate[24],u_rate[24];
  int can=!blocked()&&h->has;
  header(L("Signal","信号"));
  /* Luminous Deep-Blue RF Hero Card + 3-column RF KPI strip */
  add("<div class=\"box hero-net\" style=\"left:12px;top:60px;width:296px;height:110px\"></div>");
  if(h->sim==0)status_pill(24,69,92,"warn",L("No SIM","无 SIM 卡"));
  else {
    snprintf(tmp,sizeof(tmp),"%s · %s",h->radio[0]?h->radio:"--",h->band[0]?h->band:"--");
    status_pill(24,69,112,"accent",tmp);
  }
  if(h->rsrp==NO_FIGURE)snprintf(tmp,sizeof(tmp),"--");
  else snprintf(tmp,sizeof(tmp),"%lld dBm",h->rsrp);
  box(144,68,150,24,h->rsrp==NO_FIGURE?"head right muted":h->rsrp>-95?"head right good":h->rsrp>-110?"head right warn":"head right bad",tmp);
  /* 3-column RF KPI strip */
  box(16,97,94,15,"tiny muted center","SINR");
  if(h->sinr==NO_FIGURE)snprintf(tmp,sizeof(tmp),"--");else snprintf(tmp,sizeof(tmp),"%lld dB",h->sinr);
  sbox(16,113,94,18,h->sinr==NO_FIGURE?"head center muted":h->sinr>=15?"head center good":"head center",tmp);
  rect(112,100,1,28,"kpi-sep",NULL);
  box(114,97,92,15,"tiny muted center","RSRQ");
  if(h->rsrq==NO_FIGURE)snprintf(tmp,sizeof(tmp),"--");else snprintf(tmp,sizeof(tmp),"%lld dB",h->rsrq);
  sbox(114,113,92,18,"head center",tmp);
  rect(208,100,1,28,"kpi-sep",NULL);
  box(210,97,94,15,"tiny muted center","PCI");
  sbox(210,113,94,18,"head center",h->pci[0]?h->pci:"-");
  rect(24,137,272,1,"sep",NULL);
  snprintf(tmp,sizeof(tmp),"LTE %s · NR %s",h->lte_bands[0]?h->lte_bands:"-",h->nr_bands[0]?h->nr_bands:"-");
  box(24,144,58,18,"tiny muted",L("Carriers","载波"));
  sbox(82,143,214,18,"small head right",tmp);
  /* Live Sparkline card with HOME_DASH circular Material speed badges */
  add("<div class=\"box card\" style=\"left:12px;top:178px;width:296px;height:104px\"></div>");
  format_rate(d_rate,sizeof(d_rate),c->n?c->down[c->n-1]:h->kbps_down);
  format_rate(u_rate,sizeof(u_rate),c->n?c->up[c->n-1]:h->kbps_up);
  add("<div class=\"box arrow-dl\" style=\"left:24px;top:188px;width:20px;height:20px\">");
  ico("down","4da6ff",3,3,14);add("</div>");
  sbox(48,189,76,20,"head",d_rate);
  add("<div class=\"box arrow-ul\" style=\"left:128px;top:188px;width:20px;height:20px\">");
  ico("up","30d158",3,3,14);add("</div>");
  sbox(152,189,76,20,"head good",u_rate);
  if(c->n>=2){snprintf(tmp,sizeof(tmp),"%lluM",chart_scale(c)/1000);box(232,190,64,18,"tiny faint right",tmp);}
  else if(c->n==1)draw_speed_chart(24,214,272,58);
  else box(28,232,264,20,"faint center",L("Collecting speed...","正在收集速率..."));
  section(290,L("Network mode","网络制式"));
  int is_sa=!strcmp(h->net_select,"Only_5G");
  int is_nsa=!strcmp(h->net_select,"LTE_AND_5G");
  int is_4g=!strcmp(h->net_select,"Only_LTE");
  int is_auto=!is_sa&&!is_nsa&&!is_4g;
  seg_track(310,56);
  seg_btn(16,314,72,48,"net0",L("Auto","自动"),can,is_auto);
  seg_btn(88,314,72,48,"net1","SA",can,is_sa);
  seg_btn(160,314,72,48,"net2","NSA",can,is_nsa);
  seg_btn(232,314,72,48,"net3","4G",can,is_4g);
  add("<div class=\"box card\" style=\"left:12px;top:376px;width:296px;height:52px\"></div>");
  grp_icon_row(12,377,296,50,"imei","tool","shield","IMEI / NV550",L("Guarded · explicit check","受保护 · 需手动检查"),"warn",1);
  footer(438,36,pending&&pending_kind==JOB_TOOL?L("Switching the network mode...","正在切换网络制式..."):
         L("Band and cell locking are in OpenUI.","锁频段与锁小区请在 OpenUI 中操作。"),pending?"small warn":"small muted");
}
/* One USB mode to pick inside a grouped card. */
static void usb_mode_row(int i, int y, int cur, int pick, int can) {
  static const char *const names[]={"RNDIS","ECM"};
  const char *about[]={L("Windows built-in · boot default","Windows 免驱 · 开机默认"),
                       L("Mac / Linux / Win10+ built-in","Mac / Linux / Win10+ 免驱")};
  char id[8],title[48];snprintf(id,sizeof(id),"usb%d",i);
  snprintf(title,sizeof(title),"%s%s",names[i],i==cur?L(" · now"," · 当前"):"");
  if(i==pick)add("<div class=\"box grp-hi\" style=\"left:16px;top:%dpx;width:288px;height:46px\"></div>",y+4);
  add("<a id=\"%s\" href=\"act:%s\" class=\"box grp%s\" style=\"left:12px;top:%dpx;width:296px;height:54px\">",id,can?id:"none",!can?" off":"",y);
  mini_chip(14,13,28,i==pick?"tool":"sys","usb");
  add("<div class=\"name\" style=\"left:52px;top:6px;right:44px\">");escaped(title);
  add("</div><div class=\"sub\" style=\"left:52px;top:28px;right:44px\">");shortened(about[i],202,15);add("</div>");
  add("<div class=\"box\" style=\"left:262px;top:17px;width:18px;height:18px;border-radius:99px;border:2px solid %s\"></div>",i==pick?"#30d158":"#5a6270");
  if(i==pick)add("<div class=\"box\" style=\"left:269px;top:24px;width:8px;height:8px;border-radius:99px;background:#30d158\"></div>");
  add("</a>");
}
static void render_usb(void) {
  const struct toolbox_info *h=&data.toolbox;
  char tmp[128];
  int can=!blocked()&&h->has,switching=usb_switching();
  int cur=usb_mode_index(h->usb_mode),pick=switching?usb_target:usb_draft>=0?usb_draft:cur;
  header(L("USB & TTL","USB 与 TTL"));
  snprintf(tmp,sizeof(tmp),L("USB mode · now %s","USB 模式 · 当前 %s"),h->usb_mode[0]?h->usb_mode:"--");
  section(60,tmp);
  add("<div class=\"box card\" style=\"left:12px;top:82px;width:296px;height:112px\"></div>");
  usb_mode_row(0,84,cur,pick,can&&!switching);
  grp_sep(138);
  usb_mode_row(1,139,cur,pick,can&&!switching);
  linkbox(12,204,296,48,"usbapply",switching?L("Switching, about 10 s","正在切换，约 10 秒"):
          pending&&pending_kind==JOB_TOOL?L("Applying","正在应用"):L("Apply","应用"),
          can&&!switching&&pick>=0&&pick!=cur,PRIMARY);
  if(h->ttl_val)snprintf(tmp,sizeof(tmp),L("TTL for shared devices · %llu","共享设备的 TTL · %llu"),h->ttl_val);
  else snprintf(tmp,sizeof(tmp),"%s",L("TTL for shared devices · off","共享设备的 TTL · 关"));
  section(264,tmp);
  int sel=ttl_draft<0?(int)h->ttl_val:-1;
  seg_track(282,56);
  seg_btn(16,286,56,48,"ttl0",L("Off","关"),can,sel==0);
  seg_btn(74,286,56,48,"ttl64","64",can,sel==64);
  seg_btn(132,286,56,48,"ttl65","65",can,sel==65);
  seg_btn(190,286,56,48,"ttl117","117",can,sel==117);
  seg_btn(248,286,56,48,"ttl128","128",can,sel==128);
  int shown=ttl_draft>0?ttl_draft:(int)h->ttl_val;
  char num[12];
  if(shown>0)snprintf(num,sizeof(num),"%d",shown);
  else snprintf(num,sizeof(num),"%s",L("Off","关"));
  linkbox(12,348,52,48,"ttlm","−",can,PLAIN);
  linkbox(72,348,78,48,"ttlval",num,can,CHOSEN);
  linkbox(158,348,52,48,"ttlp","+",can,PLAIN);
  linkbox(218,348,90,48,"ttlset",pending&&pending_kind==JOB_TOOL?L("Setting","应用中"):L("Set","设定"),
          can&&ttl_draft>0&&(unsigned long long)ttl_draft!=h->ttl_val,PRIMARY);
  footer(404,70,switching?L("Switching the USB mode… USB drops for a few seconds, then reconnects with ADB.","正在切换 USB 模式… USB 会断开几秒，随后连同 ADB 一起恢复。"):
         pending&&pending_kind==JOB_TOOL?L("Applying… USB drops for a few seconds, then reconnects with ADB.","正在应用… USB 会断开几秒，随后连同 ADB 一起恢复。"):
         pick>=0&&pick!=cur?L("Apply switches the USB mode: USB drops for a few seconds and comes back with ADB. A reboot returns to RNDIS.","点「应用」切换：USB 断开几秒后恢复，ADB 保持可用。重启后回到 RNDIS。"):
         L("Tap a preset, or dial a custom TTL with − / + and Set. A fixed TTL makes shared devices look like the router.","点预设，或用 − / + 调自定义 TTL 后点设定。固定 TTL 可让共享设备与本机一致。"),pending||switching?"small warn":"small muted");
}
static void render_power(void) {
  const struct toolbox_info *h=&data.toolbox;
  char tmp[128];
  int can=!blocked()&&h->has;
  header(L("Battery","电池与充电"));
  int low=data.battery>=0&&data.battery<=20&&data.charging!=1;
  add("<div class=\"box %s\" style=\"left:12px;top:60px;width:296px;height:126px\"></div>",low?"hero-bad":"hero-good");
  mini_chip(24,72,36,low?"bad":"power","battery");
  if(data.battery>=0)snprintf(tmp,sizeof(tmp),"%d%%",data.battery);else snprintf(tmp,sizeof(tmp),"--%%");
  box(70,71,114,36,"big",tmp);
  status_pill(196,70,98,!strcmp(h->batt_health,"Good")?"good":"muted",h->batt_health[0]?h->batt_health:"--");
  if(data.temperature>-900)snprintf(tmp,sizeof(tmp),"%.1f °C",data.temperature/10.0);else snprintf(tmp,sizeof(tmp),"-- °C");
  box(196,95,98,18,"small muted right",tmp);
  rect(24,119,272,1,"sep",NULL);
  box(16,128,94,16,"tiny muted center",L("Voltage","电压"));
  snprintf(tmp,sizeof(tmp),"%llu mV",h->batt_mv);
  sbox(16,148,94,20,"head center",tmp);
  rect(112,133,1,34,"kpi-sep",NULL);
  box(114,128,92,16,"tiny muted center",L("Current","电流"));
  snprintf(tmp,sizeof(tmp),"%lld mA",h->batt_ma);
  sbox(114,148,92,20,"head center",tmp);
  rect(208,133,1,34,"kpi-sep",NULL);
  int is_direct = data.extra.has && !strcmp(data.extra.charge_mode, "direct");
  int is_limit = data.extra.has ? !strcmp(data.extra.charge_mode, "limit") : h->chg_limit_on;
  int is_normal = !is_direct && !is_limit;
  box(210,128,94,16,"tiny muted center",is_direct?L("Mode","供电模式"):L("Limit","停充上限"));
  if(is_direct)snprintf(tmp,sizeof(tmp),"%s",L("Direct","直供电"));
  else if(is_limit)snprintf(tmp,sizeof(tmp),"%llu%%",h->chg_stop);
  else snprintf(tmp,sizeof(tmp),"100%%");
  sbox(210,148,94,20,"head accent center",tmp);
  add("<div class=\"box card\" style=\"left:12px;top:192px;width:296px;height:54px\"></div>");
  grp_icon_switch_row(194,50,"chg",h->chg_enabled?"chgoff":"chgon","power","bolt",L("Charging","充电"),
             h->chg_enabled?L("Allowed","允许充电"):L("Direct power · battery idle","直供电中 · 不充电池"),h->chg_enabled,can);
  int lim = is_limit ? (int)h->chg_stop : 100;
  int disp_lim = (h->chg_stop >= 50 && h->chg_stop <= 100) ? (int)h->chg_stop : 80;
  char lim_lbl[24];
  snprintf(lim_lbl, sizeof(lim_lbl), L("%d%% Direct", "%d%% 直供"), disp_lim);
  section(252,L("Power mode","供电模式"));
  seg_track(272,56);
  seg_btn(16,276,96,48,"cmnormal",L("Normal","标准"),can,is_normal);
  seg_btn(112,276,96,48,"cmlimit",lim_lbl,can,is_limit);
  seg_btn(208,276,96,48,"cmdirect",L("Direct","纯直供电"),can,is_direct);
  section(334,L("Charge limit","停充上限"));
  seg_track(354,56);
  seg_btn(16,358,72,48,"lim70","70%",can,is_limit&&lim==70);
  seg_btn(88,358,72,48,"lim80","80%",can,is_limit&&lim==80);
  seg_btn(160,358,72,48,"lim90","90%",can,is_limit&&lim==90);
  seg_btn(232,358,72,48,"lim100","100%",can,is_normal);
  footer(416,52,pending&&pending_kind==JOB_TOOL?L("Updating power mode...","正在更新供电模式..."):
         is_direct?L("USB powers system directly; auto switches to battery when unplugged.","USB 直接供电不充电池；拔电 0ms 自动切电池，低于保护电量自动补电。"):
         L("80% Direct charges to 80% then runs directly from USB-C.","充至 80% 自动转直供电，长期插电不伤电池。"),pending?"small warn":"small muted");
}
static void render_booster(void) {
  const struct toolbox_info *h=&data.toolbox;
  char tmp[128];
  header(L("Booster","加速清理"));
  add("<div class=\"box hero-net\" style=\"left:12px;top:62px;width:296px;height:148px\"></div>");
  snprintf(tmp,sizeof(tmp),"%.1f%%",data.cpu);
  stat_row(74,"CPU",tmp,data.cpu);
  if(data.memory>=0)snprintf(tmp,sizeof(tmp),"%.1f%%",data.memory);else strcpy(tmp,"--");
  stat_row(118,L("Memory","内存"),tmp,data.memory);
  rect(24,164,272,1,"sep",NULL);
  box(26,176,154,20,"muted",L("Optional services","可选服务"));
  snprintf(tmp,sizeof(tmp),L("%llu running","%llu 个运行"),h->bloat_cnt);
  status_pill(200,175,94,h->bloat_cnt?"warn":"good",tmp);
  linkbox(12,224,296,52,"killbloat",L("Stop optional services","停止可选服务"),!blocked(),PRIMARY);
  linkbox(12,288,296,52,"dropcache",L("Free cached memory","释放内存缓存"),!blocked(),PLAIN);
  linkbox(12,352,296,52,"stock",L("Return to the stock UI","返回原厂界面"),1,PLAIN);
  footer(418,40,pending&&pending_kind==JOB_TOOL?L("Freeing resources...","正在清理..."):
         L("Stops vendor services the router does not need.","停止路由器用不到的厂商服务。"),pending?"small warn":"small muted");
}
static void render_confirm(void) {
  if(confirm_what==CF_KICK) {
    char line[96];
    dialog_card(100,300);
    sbox(28,116,264,32,"head",L("Kick and block?","踢出并拉黑？"));
    sbox(28,156,264,22,"",named(kick_sta.name)?kick_sta.name:kick_sta.mac);
    snprintf(line,sizeof(line),"%s · %s",kick_sta.mac,kick_sta.band==5?"5G":"2.4G");
    sbox(28,180,264,20,"muted",line);
    box(28,210,264,96,"wrap warn",L("It disconnects now and cannot join this Wi-Fi again, even with a new random MAC under the same name, until you unblock it.",
                                    "该设备会立即断开；之后即使换随机 MAC（同名）也连不上，直到在「已拉黑设备」中解除。"));
    linkbox(24,326,128,56,"dismiss",L("Cancel","取消"),1,PLAIN);
    linkbox(168,326,128,56,"confirm",L("Kick","踢出"),!blocked(),DANGER);
    return;
  }
  if(confirm_what==CF_ADMIN) {
    int row=confirm_target&3,enabled=(confirm_target>>2)&1,boot=row&1;
    int other=row<2?data.admin.ssh_running:(data.admin.adb_running&&data.admin.adb_exposed);
    const char *title=row==0?L("ADB runtime","ADB 即时开关"):row==1?L("ADB at boot","ADB 开机自启"):
                      row==2?L("SSH runtime","SSH 即时开关"):L("SSH at boot","SSH 开机自启");
    const char *warning=boot?(enabled?L("Enables privileged access after future boots. Only enable on a trusted device.","以后的开机将启用高权限访问。仅在可信设备上开启。"):
      L("Future boots will not start this access service. Keep web or physical DevUI access available.","以后开机不再启动此访问服务。请保留网页或实体 DevUI 访问方式。")):
      enabled?L("Enables privileged access now. Use only on trusted networks and USB hosts.","立即开启高权限访问。仅用于可信网络及 USB 主机。"):
      other?L("May disconnect current sessions immediately. Boot policy is unchanged.","可能立即断开当前会话。不会更改开机自启策略。"):
      L("May disconnect current sessions and turn off the last ADB/SSH channel. Keep web or physical DevUI access available.","可能断开当前会话，并关闭最后一个 ADB/SSH 通道。请保留网页或实体 DevUI 访问方式。");
    dialog_card(86,332);
    sbox(28,102,264,32,"head",title);
    box(28,148,264,124,"wrap warn",warning);
    box(28,280,264,52,admin_confirm_valid()?"wrap muted":"wrap bad",
        !admin_confirm_valid()?L("Status changed / stale. Cancel and reload.","状态已改变或过期。请取消并刷新。"):
        boot?L("Next boot only; does not start or stop it now.","仅影响下次开机，不会立即启动或停止。"):
             L("Runtime only; boot policy is unchanged.","仅本次运行，不会更改开机自启策略。"));
    linkbox(24,346,128,56,"dismiss",L("Cancel","取消"),1,PLAIN);
    linkbox(168,346,128,56,"confirm",enabled?L("Enable","开启"):L("Disable","关闭"),admin_confirm_valid(),enabled?PRIMARY:DANGER);
    return;
  }
  if(confirm_what==CF_RELAY) {
    dialog_card(90,316);
    const char *title=confirm_target==RA_SCAN?L("Scan nearby Wi-Fi?","扫描附近 Wi-Fi？"):confirm_target==RA_SAVE?L("Save network?","保存网络？"):confirm_target==RA_CONNECT?L("Connect / switch network?","连接 / 切换网络？"):confirm_target==RA_RECONNECT?L("Reconnect Wi-Fi?","重新连接 Wi-Fi？"):confirm_target==RA_DELETE?L("Delete network?","删除网络？"):L("Disconnect Wi-Fi?","断开 Wi-Fi？");
    sbox(28,108,264,32,"head",title);
    box(28,152,264,72,"wrap warn",L("Shared radio: hotspot / AP clients may disconnect. No AP stop is sent.","共享射频：热点 / AP 客户端可能断开。不发送关闭 AP 命令。"));
    sbox(28,232,264,24,"head",relay_edit.ssid);
    box(28,266,264,48,"wrap muted",confirm_target==RA_SAVE?L("Save only. An active network may reconfigure.","仅保存。活动网络可能重新配置连接。"):L("Fresh status, revision and scan list checked again.","发送前再次检查最新状态、版本和扫描列表。"));
    linkbox(24,334,128,56,"dismiss",L("Cancel","取消"),1,PLAIN);
    linkbox(168,334,128,56,"confirm",L("Confirm","确认"),relay_confirm_valid(),confirm_target==RA_DELETE?DANGER:PRIMARY);
    return;
  }
  const struct backend_info *b=&data.backend;
  const char *title,*text,*button=L("Switch","切换");
  char detail[200]="";
  int tone=PRIMARY;
  /* Without an exit node Tailscale stays connected beside the backend switched to. */
  const char *ts_off=b->ts_exclusive?L("Tailscale turns off; traffic pauses.","Tailscale 将关闭，流量会中断。"):
    L("Tailscale has no exit node and stays on.","Tailscale 未用出口节点，将保持连接。");
  if(confirm_what==CF_BACKEND&&confirm_target==BK_OFF) {
    title=L("Turn off the proxy?","关闭代理？");
    text=L("Devices will use the normal network.","设备将恢复为普通网络。");
    button=L("Turn off","关闭");tone=DANGER;
  } else if(confirm_what==CF_BACKEND&&confirm_target==BK_WG) {
    title=L("Switch to WireGuard?","切换到 WireGuard？");
    text=b->active==BK_TS?ts_off:b->active==BK_CLASH?L("Clash turns off and traffic pauses briefly.","Clash 将关闭，流量会短暂中断。"):
      L("Selected devices will use WireGuard.","所选设备将通过 WireGuard 上网。");
  } else if(confirm_what==CF_BACKEND) {
    title=L("Switch to Clash?","切换到 Clash？");
    text=b->active==BK_TS?ts_off:b->active==BK_WG?L("WireGuard turns off. Starting Clash can take a minute.","WireGuard 将关闭，启动 Clash 可能需要一分钟。"):
      L("Selected devices will use Clash. Starting can take a minute.","所选设备将通过 Clash 上网，启动可能需要一分钟。");
  } else if(confirm_what==CF_TS&&confirm_target==1) {
    title=L("Change remote SSH?","更改远程 SSH？");
    text=L("Tailnet devices reach this router's SSH at its Tailscale address. Root still needs its password.","tailnet 中的设备可通过 Tailscale 地址访问本路由器的 SSH，root 仍需密码。");
    snprintf(detail,sizeof(detail),"%s",chosen_name);
    button=L("Apply","应用");
  } else if(confirm_what==CF_TS) {
    title=L("Apply Tailscale change?","应用 Tailscale 更改？");
    text=L("Traffic may pause. An exit node turns other proxy modes off. Enrollment is separate.","流量可能中断；使用出口节点时会关闭其他代理模式。请另行完成注册。");
    snprintf(detail,sizeof(detail),"%s",chosen_name);
    button=L("Apply","应用");
  } else if(confirm_what==CF_UPDATE) {
    title=L("Update the core?","更新内核？");
    text=L("It is downloaded, verified and test-run first. A running core restarts.","会先下载、校验并试运行；运行中的内核会重启。");
    snprintf(detail,sizeof(detail),"%s → %s",data.core.version[0]?data.core.version:"--",data.core.latest);
    button=L("Update","更新");
  } else if(confirm_what==CF_ROLLBACK) {
    title=L("Roll back the core?","回滚内核？");
    text=L("Restores the previous core. A running core restarts.","恢复上一版本内核；运行中的内核会重启。");
    snprintf(detail,sizeof(detail),"→ %s",data.core.previous[0]?data.core.previous:"--");
    button=L("Roll back","回滚");tone=DANGER;
  } else if(confirm_what==CF_ESIM) {
    title=L("Switch profile?","切换配置文件？");
    text=L("Mobile data stops for 10-30 s while the modem reads the card again.","基带重新读卡期间，移动数据中断约 10-30 秒。");
    snprintf(detail,sizeof(detail),"%s",chosen_name);
  } else if(confirm_what==CF_CFOPT) {
    title=confirm_target?L("Turn on auto optimize?","开启自动优选？"):L("Turn off auto optimize?","关闭自动优选？");
    text=confirm_target?L("Runs now and then on its interval while Clash runs. About 6 MB of data per run.","将立即运行，之后在 Clash 运行时按间隔运行。每次约 6 MB 流量。"):
      L("Nodes go back to their domain's own address; Clash reloads, so connections restart.","节点恢复使用域名解析的地址；Clash 会重新加载，连接会重新建立。");
    button=confirm_target?L("Turn on","开启"):L("Turn off","关闭");
  } else if(confirm_what==CF_UPLINK&&confirm_target==2) {
    title=L("Start login mode?","开始认证模式？");
    text=L("Changes routing; connections may pause. Sign in from a connected device.","将更改路由，连接可能中断。请在已连接的设备上登录。");
    button=L("Start login","开始认证");
  } else if(confirm_what==CF_UPLINK&&confirm_target==1) {
    title=L("Turn on Wi-Fi relay?","开启 无线中继？");
    text=L("Joins saved Wi-Fi. Shared radio may drop connections; hotspot coexistence unverified.","连接已保存 Wi-Fi。共享射频可能中断连接；热点共存未经验证。");
    button=L("Turn on","开启");
  } else if(confirm_what==CF_UPLINK) {
    title=L("Turn off Wi-Fi relay?","关闭 无线中继？");
    text=L("Stops the Wi-Fi upstream. Mobile data may be used.","断开 Wi-Fi 上游，可能改用移动网络。");
    if(data.uplink.ssid[0])snprintf(detail,sizeof(detail),"%s",data.uplink.ssid);
    button=L("Turn off","关闭");tone=DANGER;
  } else if(confirm_what==CF_REBOOT) {
    title=L("Restart the device?","重启设备？");
    text=L("The firmware still uses the previous profile. The device restarts now.","固件仍在使用原来的配置文件，设备将立即重启。");
    button=L("Restart","重启");tone=DANGER;
  } else {
    title=L("Update geo data?","更新 GEO 数据？");
    text=L("Downloads the latest geo databases. A running core restarts.","下载最新的 GEO 数据库；运行中的内核会重启。");
    button=L("Update","更新");
  }
  dialog_card(112,244);
  box(28,128,264,32,"title",title);
  box(28,170,264,60,"wrap",text);
  if(detail[0])sbox(28,236,264,20,"head accent",detail);
  linkbox(24,284,128,56,"dismiss",L("Cancel","取消"),1,PLAIN);
  linkbox(168,284,128,56,"confirm",button,confirm_what==CF_TS?!ts_blocked():confirm_what==CF_UPLINK?uplink_confirm_ok():!blocked(),tone);
}
/* The long-press power menu, its confirmation and the wait after it, over the whole screen. */
static void render_power_dialog(void) {
  rect(0,0,W,H,"shade",NULL);
  int off=power_choice==2;
  if(dialog==DLG_POWER) {
    add("<div class=\"box card\" style=\"left:12px;top:64px;width:296px;height:366px\"></div>");
    box(28,82,264,30,"title",L("Power","电源"));
    if(power_error[0])box(28,118,264,40,"wrap small bad",power_error);
    else box(28,118,264,40,"wrap small muted",L("Shutting down or restarting goes through the stock UI.","关机和重启会先回到原厂界面。"));
    linkbox(24,168,272,52,"poff",L("Shut down","关机"),1,DANGER);
    linkbox(24,232,272,52,"preboot",L("Restart","重启"),1,DANGER);
    linkbox(24,296,272,50,"stock",L("Return to the stock UI","返回原厂界面"),1,PLAIN);
    linkbox(24,358,272,50,"dismiss",L("Cancel","取消"),1,PLAIN);
  } else if(dialog==DLG_POWER_CONFIRM) {
    add("<div class=\"box card\" style=\"left:12px;top:112px;width:296px;height:244px\"></div>");
    box(28,128,264,32,"title",off?L("Shut down?","关机？"):L("Restart the device?","重启设备？"));
    box(28,170,264,80,"wrap",off?L("All connections drop. The stock screen shows first, then the device turns off.","所有连接都会断开。屏幕先回到原厂界面，然后关机。"):
        L("All connections drop for about a minute. The stock screen shows first.","所有连接会断开约一分钟。屏幕会先回到原厂界面。"));
    linkbox(24,284,128,56,"dismiss",L("Cancel","取消"),1,PLAIN);
    linkbox(168,284,128,56,"confirm",off?L("Shut down","关机"):L("Restart","重启"),1,DANGER);
  } else {
    add("<div class=\"box card\" style=\"left:12px;top:168px;width:296px;height:132px\"></div>");
    box(28,184,264,32,"title",off?L("Shutting down...","正在关机..."):L("Restarting...","正在重启..."));
    box(28,226,264,60,"wrap muted",L("The stock screen comes back in a few seconds.","几秒后屏幕会回到原厂界面。"));
  }
}
