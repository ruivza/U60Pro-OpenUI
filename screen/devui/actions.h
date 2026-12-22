/* Whitelisted DevUI actions. Credential editing is local and uses typed hex IPC.
 * Copyright (c) 2026 ZweiChen. GPL-3.0-or-later. */
/* Node pages read a page of the agent's cached view; indices are only valid with the
 * generation they came with. */
static void fetch_groups(void) {
  char req[48],reply[4096];
  snprintf(req,sizeof(req),"groups %d\n",group_offset);
  if(exchange(req,reply,sizeof(reply))!=0||!parse_groups(reply,&groups))groups.state=-1;
  else group_offset=groups.offset;
  page_fetch_at=monotonic_ms()+(groups.state==0?700:2000);
  need_draw=1;
}
static void fetch_nodes(void) {
  char req[96],reply[4096];
  snprintf(req,sizeof(req),"nodes %llu %d %d\n",open_gen,open_group,node_offset);
  page_fetch_at=monotonic_ms()+2000;
  need_draw=1;
  if(exchange(req,reply,sizeof(reply))!=0){nodes.ok=0;return;}
  if(!strncmp(reply,"ERR Stale",9)) {
    /* An open dialog keeps its message and the page under it; the next fetch reloads. */
    if(dialog)return;
    snprintf(notice,sizeof(notice),"%s",L("The node list changed. Reloaded.","节点列表已变化，已重新加载。"));
    if(page==GROUP)page=NODES;
    fetch_groups();
    return;
  }
  char name[193];snprintf(name,sizeof(name),"%s",nodes.name);
  if(parse_nodes(reply,&nodes)&&nodes.gen==open_gen&&nodes.group==open_group)node_offset=nodes.offset;
  else{nodes.ok=0;snprintf(nodes.name,sizeof(nodes.name),"%s",name);}
}
static void refresh_page(void) {
  if(page==NODES)fetch_groups();
  else if(page==GROUP)fetch_nodes();
}
static void go(int p) {
  if(p!=UPLINK){relay_editor_clear();relay_view=RV_STATUS;}
  if(p!=IMEI_PAGE) {imei_clear();if(page==IMEI_PAGE){relay_wipe(html,sizeof(html));relay_wipe(drawn_html,sizeof(drawn_html));drawn_valid=0;}}
  page=p;notice[0]=0;need_draw=1;
  if(p==USB_PAGE){usb_draft=-1;ttl_draft=-1;}
  if(p==WIFI_PAGE){wifi_view=0;wifi_offset=0;}
  if(p==NODES)fetch_groups();
  /* Reading the card changes nothing: done on entry until the card has been read once. */
  if(p==ESIM){esim_offset=0;if(!data.esim.card[0]&&esim_idle())send_job("esim scan\n",JOB_ESIM,0);}
}
static int parent(int p) {
  switch(p) {
  case IMEI_PAGE: return SIGNAL_PAGE;
  case PROFILES: case DEVICES: return visible_page(WG)?WG:MENU;
  case NODES: case SUBS: case CORE: case CFOPT: return CLASH;
  case GROUP: return NODES;
  case DIAG: return (diag_from==PROXY||diag_from==CLASH)&&reachable(diag_from)?diag_from:MENU;
  case TAILSCALE: return ts_from==PROXY&&reachable(PROXY)?PROXY:MENU;
  case UPLINK: return uplink_from==OVERVIEW&&reachable(OVERVIEW)?OVERVIEW:MENU;
  default: return MENU;
  }
}
static void back(void) {
  if(dirty&&!pending)dialog=2;
  else { int to=parent(page);dirty=0;dialog=0;go(to); }
  need_draw=1;
}
static void enter_devices(void) {
  draft=data;
  for(int i=0;i<draft.n;i++)original_selection[i]=draft.rows[i].selected;
  offset=0;dirty=0;page=DEVICES;
}
static void ask(int what, int target, int job, unsigned long long rev, const char *req) {
  snprintf(confirm_req,sizeof(confirm_req),"%s",req);
  confirm_what=what;confirm_target=target;confirm_job=job;confirm_rev=rev;dialog=5;
}
/* Switching on names the revision of the backend being turned on; off, the revision of
 * the one shown as on and that backend, which the agent checks is still the one on. */
static void confirm_backend(int target) {
  const struct backend_info *b=&data.backend;
  unsigned long long rev=b->rev[target==BK_OFF?(b->active?b->active-1:0):target-1];
  const char *to=target==BK_WG?"wireguard":target==BK_CLASH?"clash":b->active==BK_TS?"off tailscale":b->active==BK_CLASH?"off clash":"off wireguard";
  char req[64];
  snprintf(req,sizeof(req),"backend %llu %s\n",rev,to);
  ask(CF_BACKEND,target,JOB_BACKEND,rev,req);
}
static int digit_id(const char *a, char c, char max) { return a[0]==c&&a[1]>='0'&&a[1]<=max&&!a[2]?a[1]-'0':-1; }
#include "relay_actions.h"
/* The power menu: a long press opens it over any page or dialog, but never twice while
 * the device is already going down. */
static void power_menu(void) {
  if(pin_locked||dialog==DLG_POWERING)return;
  relay_editor_clear();relay_view=RV_STATUS;imei_clear();
  dialog=DLG_POWER;power_error[0]=0;need_draw=1;
}
/* The agent restores the stock UI and then restarts or shuts the device down; this panel
 * ends when the stock UI takes the display back. */
static void power_send(void) {
  char reply[128]="";
  if(exchange(power_choice==2?"power off\n":"power reboot\n",reply,sizeof(reply))==0&&!strncmp(reply,"OK",2)) {
    dialog=DLG_POWERING;power_deadline=monotonic_ms()+30000;power_error[0]=0;
    return;
  }
  dialog=DLG_POWER;
  snprintf(power_error,sizeof(power_error),"%s",!strncmp(reply,"ERR Busy",8)?L("Already restarting or shutting down.","已在重启或关机。"):
           L("The agent did not answer. Try the stock UI's menu.","Agent 没有响应，请返回原厂界面再试。"));
}
/* Still running long after the agent accepted: the menu comes back with the reason. */
static void power_tick(void) {
  if(dialog!=DLG_POWERING||monotonic_ms()<power_deadline)return;
  dialog=DLG_POWER;need_draw=1;
  snprintf(power_error,sizeof(power_error),"%s",power_choice==2?L("The device did not shut down.","设备没有关机。"):L("The device did not restart.","设备没有重启。"));
}
static void power_tap(const char *a) {
  if(dialog==DLG_POWERING)return;
  if(!strcmp(a,"dismiss")){dialog=0;power_error[0]=0;}
  else if(dialog==DLG_POWER&&!strcmp(a,"poff")){power_choice=2;dialog=DLG_POWER_CONFIRM;}
  else if(dialog==DLG_POWER&&!strcmp(a,"preboot")){power_choice=1;dialog=DLG_POWER_CONFIRM;}
  else if(dialog==DLG_POWER&&!strcmp(a,"stock"))quitting=1;
  else if(dialog==DLG_POWER_CONFIRM&&!strcmp(a,"confirm"))power_send();
}
static void dialog_tap(const char *a) {
  if(dialog>=DLG_POWER){power_tap(a);return;}
  if(dialog==5&&confirm_what==CF_RELAY) {
    if(!strcmp(a,"dismiss")||!strcmp(a,"back")){relay_editor_clear();relay_view=RV_STATUS;dialog=0;}
    else if(!strcmp(a,"confirm"))relay_confirm_send();
    return;
  }
  if(!strcmp(a,"dismiss"))dialog=0;
  else if(!strcmp(a,"confirm")&&!blocked()) {
    if(dialog==1)submit(1,0);
    else if(dialog==4)submit(2,0);
    else if(dialog==5&&(confirm_what!=CF_TS||!ts_blocked())&&
            (confirm_what!=CF_ADMIN||admin_confirm_valid())&&
             (confirm_what!=CF_UPLINK||uplink_confirm_ok()))send_job(confirm_req,confirm_job,confirm_what==CF_UPLINK&&confirm_target==2?0:confirm_rev);
  } else if(!strcmp(a,"saveback")&&dialog==2&&!blocked()) {
    return_after_save=1;submit(0,0);
  } else if(!strcmp(a,"discard")&&dialog==2) {
    dirty=0;page=parent(DEVICES);dialog=0;
  } else if(!strcmp(a,"refresh")&&dialog==3) {
    relay_editor_clear();relay_view=RV_STATUS;
    dialog=0;notice[0]=0;failure_text[0]=0;
    /* Profiles and devices go back to WireGuard, or to the menu without it. */
    if(page==WG||page==PROFILES||page==DEVICES){dirty=0;if(page!=WG)page=parent(page);}
    else refresh_page();
  } else if(dialog==6&&!blocked()&&!strcmp(a,"activate")) {
    char req[64];snprintf(req,sizeof(req),"csub %llu %llu\n",chosen_sub_rev,chosen_sub);
    send_job(req,JOB_SUB,chosen_sub_rev);
  } else if(dialog==6&&!blocked()&&!strcmp(a,"srefresh")) {
    char req[64];snprintf(req,sizeof(req),"crefresh %llu\n",chosen_sub);
    send_job(req,JOB_REFRESH,0);
  } else if(!strcmp(a,"back"))dialog=0;
}
#include "imei_actions.h"
static void swipe_horiz(int dir) {
  if (pin_locked || dialog || dirty) return;
  if (dir < 0) {
    if (page == HOME_DASH) { menu_slide = 0; go(MENU); }
    else if (page == MENU && menu_slide == 0 && menu_total_tiles() > 8) { menu_slide = 1; need_draw = 1; }
  } else if (dir > 0) {
    if (page == MENU && menu_slide > 0) { menu_slide = 0; need_draw = 1; }
    else if (page == MENU) { go(HOME_DASH); }
  }
}
static void pin_tap(const char *a) {
  if (pin_lockout_remaining_s() > 0) return;
  if (!strcmp(a, "pkclr")) {
    pin_len = 0; relay_wipe(pin_buf, sizeof(pin_buf)); pin_msg[0] = 0; return;
  }
  if (!strcmp(a, "pkdel")) {
    if (pin_len > 0) pin_buf[--pin_len] = 0;
    pin_msg[0] = 0;
    return;
  }
  if (!strncmp(a, "pk", 2) && a[2] >= '0' && a[2] <= '9' && !a[3]) {
    if (pin_len >= 4) return;
    pin_buf[pin_len++] = a[2];
    pin_buf[pin_len] = 0;
    pin_msg[0] = 0;
    if (pin_len == 4) {
      char req[32], reply[128] = "";
      snprintf(req, sizeof(req), "pin verify %s\n", pin_buf);
      int rc = exchange(req, reply, sizeof(reply));
      relay_wipe(req, sizeof(req));
      relay_wipe(pin_buf, sizeof(pin_buf));
      pin_len = 0;
      if (rc == 0 && !strncmp(reply, "OK", 2)) {
        pin_locked = 0;
        pin_msg[0] = 0;
        pin_lockout_until_ms = 0;
      } else if (rc == 0 && !strncmp(reply, "ERR Wrong ", 10)) {
        int rem = atoi(reply + 10);
        snprintf(pin_msg, sizeof(pin_msg), L("Wrong PIN (%d left)", "PIN 错误，还可尝试 %d 次"), rem > 0 ? rem : 1);
      } else if (rc == 0 && !strncmp(reply, "ERR Locked ", 11)) {
        unsigned long long secs = strtoull(reply + 11, NULL, 10);
        if (secs < 1) secs = 300;
        pin_lockout_until_ms = monotonic_ms() + (long long)secs * 1000;
        pin_msg[0] = 0;
      } else {
        snprintf(pin_msg, sizeof(pin_msg), "%s", L("Agent did not answer", "验证失败，请重试"));
      }
    }
  }
}
static void tap(int x,int y) {
  char action[96];
  snprintf(action,sizeof(action),"%s",html_view_click((float)x,(float)y));
  if(strncmp(action,"act:",4))return;
  const char *a=action+4;
  if(!strcmp(a,"none"))return;
  need_draw=1;
  if(pin_locked){pin_tap(a);return;}
  if(dialog){dialog_tap(a);return;}
  if(!strcmp(a,"lockbtn")) {
    if(data.pin_lock.has && data.pin_lock.enabled) {
      char reply[64]="";
      if(exchange("pin lock\n",reply,sizeof(reply))==0 && !strncmp(reply,"OK",2)) {
        pin_locked=1; pin_len=0; relay_wipe(pin_buf,sizeof(pin_buf)); pin_msg[0]=0;
        enter_pin_lock_cleanup();
      }
    }
    return;
  }
  if(!strcmp(a,"gopage")){menu_slide=0;go(MENU);return;}
  if(!strcmp(a,"gohome")){go(HOME_DASH);return;}
  if(!strcmp(a,"mslide")){menu_slide=(menu_slide==0&&menu_total_tiles()>8)?1:0;return;}
  if(!strcmp(a,"dashproxy")) {
    int to=reachable(PROXY)?PROXY:reachable(CLASH)?CLASH:reachable(WG)?WG:-1;
    if(to>=0)go(to);
    return;
  }
  if(!strcmp(a,"dashwifi")) {
    int to=reachable(WIFI_PAGE)?WIFI_PAGE:reachable(OVERVIEW)?OVERVIEW:-1;
    if(to>=0)go(to);
    return;
  }
  if(!strcmp(a,"stock")) { imei_clear();relay_editor_clear();quitting=1;return; }
  if(imei_tap(a))return;
  if(!strcmp(a,"imei")&&page==SIGNAL_PAGE){go(IMEI_PAGE);return;}
  if(relay_tap(a))return;
  /* The Wi-Fi page's device lists step back to the list above them, not the menu. */
  if(page==WIFI_PAGE&&wifi_view&&!strcmp(a,"back")) { wifi_view=wifi_view==2?1:0;wifi_offset=0;return; }
  if(!strcmp(a,"back")) { back();return; }
  static const struct { const char *id; int page; } links[]={
    {"wireguard",WG},{"overview",OVERVIEW},{"profiles",PROFILES},{"proxy",PROXY},
    {"clash",CLASH},{"nodes",NODES},{"subs",SUBS},{"core",CORE},{"cfopt",CFOPT},{"esim",ESIM},
    {"wifi",WIFI_PAGE},{"signal",SIGNAL_PAGE},{"usb",USB_PAGE},{"power",POWER_PAGE},{"booster",BOOSTER_PAGE}};
  for(size_t i=0;i<sizeof(links)/sizeof(links[0]);i++)
    if(!strcmp(a,links[i].id)) { if(reachable(links[i].page)){group_offset=0;go(links[i].page);} return; }
  if(!strcmp(a,"devices")) { if(reachable(DEVICES))enter_devices();return; }
  if(!strcmp(a,"diag")) { if(reachable(DIAG)){diag_from=page;diag_offset=0;go(DIAG);} return; }
  if(!strcmp(a,"tailscale")) { if(reachable(TAILSCALE)){ts_from=page;ts_offset=0;go(TAILSCALE);} return; }
  if(!strcmp(a,"uplink")) { if(reachable(UPLINK)){uplink_from=page;go(UPLINK);} return; }
  if(!strcmp(a,"active")&&page==PROXY) {
    int to=data.backend.active==BK_WG?WG:data.backend.active==BK_CLASH?CLASH:data.backend.active==BK_TS?TAILSCALE:-1;
    if(to>=0&&reachable(to)){if(to==TAILSCALE)ts_from=PROXY;go(to);}
    return;
  }
  int i;
  if(page==OVERVIEW&&!strncmp(a,"ulan",4)) {
    if(usb_lan_can()&&!strcmp(a,data.toolbox.usb_lan_on?"ulan0":"ulan1"))
      send_job(data.toolbox.usb_lan_on?"tool usb_lan 0\n":"tool usb_lan 1\n",JOB_TOOL,0);
    return;
  }
  if(page==OVERVIEW&&!strncmp(a,"admin",5)) {
    i=digit_id(a+4,'n','3');
    if(i>=0&&admin_can(i)) {
      char req[96];int enabled=!admin_value(i);
      snprintf(req,sizeof(req),"admin %llu %s %s %d\n",data.admin.rev,i<2?"adb":"ssh",(i&1)?"boot":"runtime",enabled);
      ask(CF_ADMIN,i|(enabled<<2),JOB_ADMIN,data.admin.rev,req);
    }
    return;
  }
  if(page==TAILSCALE) {
    const struct tailscale_info *t=&data.tailscale;
    char req[96];
    if(!strcmp(a,"tsprev")&&ts_offset>0)ts_offset-=2;
    else if(!strcmp(a,"tsnext")&&ts_offset+2<t->n)ts_offset+=2;
    else if(!ts_blocked()) {
      if(!strcmp(a,"tsssh")) {
        if(!t->has_ssh||t->remote_ssh==2)return;
        snprintf(req,sizeof(req),"ts %llu ssh %s\n",t->rev,t->remote_ssh?"off":"on");
        snprintf(chosen_name,sizeof(chosen_name),"%s",t->remote_ssh?L("Turn off remote SSH","关闭远程 SSH"):L("Turn on remote SSH","开启远程 SSH"));
        ask(CF_TS,1,JOB_TS,t->rev,req);
        return;
      }
      if(!strcmp(a,"tstoggle")) {
        snprintf(req,sizeof(req),"ts %llu %s\n",t->rev,t->enabled?"disconnect":"connect");
        snprintf(chosen_name,sizeof(chosen_name),"%s",t->enabled?L("Disconnect","断开"):L("Connect","连接"));
      } else if(!strcmp(a,"tsclear")&&strcmp(t->selected,"-")) {
        snprintf(req,sizeof(req),"ts %llu clear\n",t->rev);
        snprintf(chosen_name,sizeof(chosen_name),"%s",L("Clear exit","清除出口"));
      } else if(!strncmp(a,"ts",2)&&(i=digit_id(a+1,'s','1'))>=0&&ts_offset+i<t->n&&!t->rows[ts_offset+i].selected) {
        const struct tailscale_row *row=&t->rows[ts_offset+i];
        snprintf(req,sizeof(req),"ts %llu exit %llu %d\n",t->rev,t->gen,row->index);
        snprintf(chosen_name,sizeof(chosen_name),"%s",row->name);
      } else return;
      ask(CF_TS,0,JOB_TS,t->rev,req);
    }
    return;
  }
  if(!strcmp(a,"toggle")&&page==WG&&!blocked()&&data.has) {
    if(data.enabled)dialog=1;
    else if(data.backend.has&&(data.backend.active==BK_CLASH||data.backend.active==BK_TS))confirm_backend(BK_WG);
    else submit(1,1);
  } else if(page==PROFILES&&(i=digit_id(a,'p','4'))>=0&&!blocked()) {
    if(i<data.np&&!data.profiles[i].active) {
      chosen_profile=data.profiles[i].id;chosen_revision=data.rev;
      snprintf(chosen_name,sizeof(chosen_name),"%s",data.profiles[i].name);
      dialog=4;
    }
  } else if(page==DEVICES) {
    if(!strcmp(a,"prev")&&offset>0)offset-=4;
    else if(!strcmp(a,"next")&&offset+4<draft.n)offset+=4;
    else if(!strcmp(a,"save")&&dirty&&!blocked()) {
      return_after_save=0;submit(0,0);
    } else if((i=digit_id(a,'d','3'))>=0&&!blocked()) {
      i+=offset;
      if(i<draft.n) {
        draft.rows[i].selected=!draft.rows[i].selected;
        dirty=0;
        for(int j=0;j<draft.n;j++)if(draft.rows[j].selected!=original_selection[j])dirty=1;
      }
    }
  } else if(page==PROXY&&!strncmp(a,"bk",2)&&a[2]>='0'&&a[2]<='2'&&!a[3]) {
    const struct backend_info *b=&data.backend;
    int t=a[2]-'0';
    if(b->has&&!blocked()&&(b->active!=t||b->conflict)&&(t==BK_OFF||b->ready[t-1]))confirm_backend(t);
  } else if(page==CLASH) {
    const struct clash_info *c=&data.clash;
    const struct backend_info *b=&data.backend;
    if(!strcmp(a,"ctoggle")&&!blocked()&&c->has&&b->has) {
      if(c->enabled){if(b->active==BK_CLASH)confirm_backend(BK_OFF);}
      else if(b->ready[1]&&(b->active==BK_WG||b->active==BK_TS))confirm_backend(BK_CLASH);
      else if(b->ready[1]) {
        char req[64];snprintf(req,sizeof(req),"backend %llu clash\n",b->rev[1]);
        send_job(req,JOB_BACKEND,b->rev[1]);
      }
    } else if((i=digit_id(a,'m','2'))>=0&&!blocked()&&c->has) {
      static const char *modes[]={"rule","global","direct"};
      if(strcmp(c->mode,modes[i])) {
        char req[64];snprintf(req,sizeof(req),"cmode %llu %s\n",c->rev,modes[i]);
        send_job(req,JOB_MODE,c->rev);
      }
    }
  } else if(page==NODES) {
    if(!strcmp(a,"prev")&&group_offset>0){group_offset-=4;fetch_groups();}
    else if(!strcmp(a,"next")&&group_offset+4<groups.total){group_offset+=4;fetch_groups();}
    else if((i=digit_id(a,'g','3'))>=0&&groups.state==1&&i<groups.n) {
      const struct group_row *r=&groups.rows[i];
      open_group=r->index;open_gen=groups.gen;node_offset=r->now>0?r->now/4*4:0;
      memset(&nodes,0,sizeof(nodes));
      snprintf(nodes.name,sizeof(nodes.name),"%s",r->name);
      go(GROUP);fetch_nodes();
    }
  } else if(page==GROUP) {
    if(!strcmp(a,"prev")&&node_offset>0){node_offset-=4;fetch_nodes();}
    else if(!strcmp(a,"next")&&node_offset+4<nodes.total){node_offset+=4;fetch_nodes();}
    else if(!strcmp(a,"test")&&nodes.ok&&!blocked()) {
      char req[96];snprintf(req,sizeof(req),"delay %llu %d\n",open_gen,open_group);
      send_job(req,JOB_DELAY,0);
    } else if((i=digit_id(a,'n','3'))>=0&&nodes.ok&&nodes.selectable&&!blocked()&&i<nodes.n&&nodes.rows[i].index!=nodes.now) {
      char req[96];snprintf(req,sizeof(req),"select %llu %d %d\n",open_gen,open_group,nodes.rows[i].index);
      send_job(req,JOB_SELECT,0);
    }
  } else if(page==SUBS) {
    if((i=digit_id(a,'s','4'))>=0&&!stale()&&i<data.nsubs) {
      chosen_sub=data.subs[i].id;chosen_sub_rev=data.clash.rev;dialog=6;
    }
  } else if(page==CORE) {
    const struct core_info *c=&data.core;
    int idle=core_idle();
    if(!strcmp(a,"ccheck")&&idle)send_job("core check\n",JOB_CORE,0);
    else if(!strcmp(a,"cupdate")&&core_update_ok()) {
      char req[64];snprintf(req,sizeof(req),"core update %s\n",c->latest);
      ask(CF_UPDATE,0,JOB_CORE,0,req);
    } else if(!strcmp(a,"crollback")&&idle&&c->previous[0])ask(CF_ROLLBACK,0,JOB_CORE,0,"core rollback\n");
    else if(!strcmp(a,"cgeo")&&idle)ask(CF_GEO,0,JOB_CORE,0,"core geodata\n");
  } else if(page==ESIM) {
    const struct esim_info *e=&data.esim;
    if(!strcmp(a,"escan")&&esim_idle())send_job("esim scan\n",JOB_ESIM,0);
    else if(!strcmp(a,"ereboot")&&e->reboot&&!blocked())ask(CF_REBOOT,0,JOB_ESIM,0,"esim reboot\n");
    else if(!strcmp(a,"prev")&&esim_offset>0)esim_offset-=4;
    else if(!strcmp(a,"next")&&esim_offset+4<e->n)esim_offset+=4;
    else if((i=digit_id(a,'e','3'))>=0&&esim_idle()&&esim_offset+i<e->n&&!e->rows[esim_offset+i].enabled) {
      const struct esim_row *r=&e->rows[esim_offset+i];
      char req[64];snprintf(req,sizeof(req),"esim enable %llu %d\n",e->gen,r->index);
      snprintf(chosen_name,sizeof(chosen_name),"%s",r->name[0]?r->name:r->tail);
      ask(CF_ESIM,r->index,JOB_ESIM,e->gen,req);
    }
  } else if(page==UPLINK) {
    const struct uplink_info *u=&data.uplink;
    if(!strcmp(a,"utoggle")&&uplink_switch_ok()) {
      char req[64];snprintf(req,sizeof(req),"uplink %llu %s\n",u->rev,u->enabled?"off":"on");
      ask(CF_UPLINK,!u->enabled,JOB_UPLINK,u->rev,req);
    } else if(!strcmp(a,"ulogin")&&uplink_login_ok()) ask(CF_UPLINK,2,JOB_UPLINK,u->rev,"uplink login\n");
  } else if(page==CFOPT) {
    const struct cfopt_info *c=&data.cfopt;
    if(!strcmp(a,"cfrun")&&cfopt_can_run())send_job("cfopt run\n",JOB_CFOPT,0);
    else if(!strcmp(a,"cfauto")&&c->has&&!blocked()) {
      char req[64];snprintf(req,sizeof(req),"cfopt %llu %s\n",c->rev,c->enabled?"off":"on");
      ask(CF_CFOPT,!c->enabled,JOB_CFOPT,c->rev,req);
    }
  } else if(page==DIAG) {
    if(!strcmp(a,"drun")&&!blocked()&&data.diag.has&&!data.diag.running)send_job("diag\n",JOB_DIAG,0);
    else if(!strcmp(a,"prev")&&diag_offset>0)diag_offset-=4;
    else if(!strcmp(a,"next")&&diag_offset+4<data.diag.n)diag_offset+=4;
  } else if(page==WIFI_PAGE&&wifi_view) {
    int n=wifi_view==1?data.nwsta:data.nwblk,i;
    if(!strcmp(a,"wprev")&&wifi_offset>0)wifi_offset-=4;
    else if(!strcmp(a,"wnext")&&wifi_offset+4<n)wifi_offset+=4;
    else if(!strcmp(a,"wblocked")&&wifi_view==1){wifi_view=2;wifi_offset=0;}
    else if(blocked()) return;
    else if(wifi_view==1&&(i=digit_id(a+3,'k','3'))>=0&&!strncmp(a,"kic",3)&&wifi_offset+i<n) {
      char req[64];kick_sta=data.wsta[wifi_offset+i];
      snprintf(req,sizeof(req),"tool wifi_block %s\n",kick_sta.mac);
      ask(CF_KICK,wifi_offset+i,JOB_TOOL,0,req);
    } else if(wifi_view==2&&(i=digit_id(a+2,'b','3'))>=0&&!strncmp(a,"un",2)&&wifi_offset+i<n) {
      char req[64];snprintf(req,sizeof(req),"tool wifi_unblock %s\n",data.wblk[wifi_offset+i].mac);
      send_job(req,JOB_TOOL,0);
    }
  } else if(page==WIFI_PAGE&&!strcmp(a,"wclients")) {
    wifi_view=1;wifi_offset=0;
  } else if(page==WIFI_PAGE&&!blocked()&&data.toolbox.has) {
    if(!strcmp(a,"w2on")&&!data.toolbox.wifi_2g_on)send_job("tool wifi_toggle 2g 1\n",JOB_TOOL,0);
    else if(!strcmp(a,"w2off")&&data.toolbox.wifi_2g_on)send_job("tool wifi_toggle 2g 0\n",JOB_TOOL,0);
    else if(!strcmp(a,"w5on")&&!data.toolbox.wifi_5g_on)send_job("tool wifi_toggle 5g 1\n",JOB_TOOL,0);
    else if(!strcmp(a,"w5off")&&data.toolbox.wifi_5g_on)send_job("tool wifi_toggle 5g 0\n",JOB_TOOL,0);
    else if(!strncmp(a,"wpw",3)&&a[3]>='0'&&a[3]<='3'&&!a[4]&&data.toolbox.has_wifi_power) {
      static const char *const pct[]={"100","80","50","20"};
      char req[48];snprintf(req,sizeof(req),"tool wifi_power %s\n",pct[a[3]-'0']);
      send_job(req,JOB_TOOL,0);
    }
  } else if(page==SIGNAL_PAGE&&!blocked()&&data.toolbox.has) {
    /* The firmware's net_select values: auto, 5G SA only, 5G NSA, 4G only. */
    static const char *modes[]={"WL_AND_5G","Only_5G","LTE_AND_5G","Only_LTE"};
    if((i=digit_id(a,'n','3'))==-1&&!strncmp(a,"net",3)&&a[3]>='0'&&a[3]<='3'&&!a[4]) {
      char req[64];snprintf(req,sizeof(req),"tool net_mode %s\n",modes[a[3]-'0']);
      send_job(req,JOB_TOOL,0);
    }
  } else if(page==USB_PAGE&&!blocked()&&data.toolbox.has) {
    int cur=usb_mode_index(data.toolbox.usb_mode),pick=usb_draft>=0?usb_draft:cur;
    if(!strncmp(a,"usb",3)&&usb_switching()) {
      /* Nothing on the mode rows until the switch shows; TTL stays usable. */
    } else if(!strncmp(a,"usb",3)&&a[3]>='0'&&a[3]<='1'&&!a[4]) {
      usb_draft=a[3]-'0';need_draw=1;
    } else if(!strcmp(a,"usbapply")&&pick>=0&&pick!=cur) {
      char req[64];snprintf(req,sizeof(req),"tool usb_mode %s\n",usb_modes[pick]);
      usb_draft=-1;usb_target=pick;usb_target_until=(unsigned long long)(monotonic_ms()/1000)+USB_SWITCH_WAIT_S;
      send_job(req,JOB_TOOL,0);
    } else if(!strcmp(a,"ttl0")){ttl_draft=-1;send_job("tool ttl 0\n",JOB_TOOL,0);}
    else if(!strcmp(a,"ttl64")){ttl_draft=-1;send_job("tool ttl 64\n",JOB_TOOL,0);}
    else if(!strcmp(a,"ttl65")){ttl_draft=-1;send_job("tool ttl 65\n",JOB_TOOL,0);}
    else if(!strcmp(a,"ttl117")){ttl_draft=-1;send_job("tool ttl 117\n",JOB_TOOL,0);}
    else if(!strcmp(a,"ttl128")){ttl_draft=-1;send_job("tool ttl 128\n",JOB_TOOL,0);}
    /* Custom TTL: -/+ build a draft from the live value, Set applies it (1..255). */
    else if(!strcmp(a,"ttlm")||!strcmp(a,"ttlp")) {
      int base=(ttl_draft>0?ttl_draft:(data.toolbox.ttl_val?(int)data.toolbox.ttl_val:64))+(a[3]=='p'?1:-1);
      if(base<1)base=1;else if(base>255)base=255;
      ttl_draft=base;need_draw=1;
    } else if(!strcmp(a,"ttlset")&&ttl_draft>0&&(unsigned long long)ttl_draft!=data.toolbox.ttl_val) {
      char req[32];snprintf(req,sizeof(req),"tool ttl %d\n",ttl_draft);
      ttl_draft=-1;send_job(req,JOB_TOOL,0);
    }
  } else if(page==POWER_PAGE&&!blocked()&&data.toolbox.has) {
    if(!strcmp(a,"chgon"))send_job("tool charge_switch 1\n",JOB_TOOL,0);
    else if(!strcmp(a,"chgoff"))send_job("tool charge_switch 0\n",JOB_TOOL,0);
    else if(!strcmp(a,"cmnormal"))send_job("tool charge_mode normal\n",JOB_TOOL,0);
    else if(!strcmp(a,"cmlimit"))send_job("tool charge_mode limit\n",JOB_TOOL,0);
    else if(!strcmp(a,"cmdirect"))send_job("tool charge_mode direct\n",JOB_TOOL,0);
    else if(!strcmp(a,"lim70"))send_job("tool charge_limit 70\n",JOB_TOOL,0);
    else if(!strcmp(a,"lim80"))send_job("tool charge_limit 80\n",JOB_TOOL,0);
    else if(!strcmp(a,"lim90"))send_job("tool charge_limit 90\n",JOB_TOOL,0);
    else if(!strcmp(a,"lim100"))send_job("tool charge_limit 100\n",JOB_TOOL,0);
  } else if(page==BOOSTER_PAGE&&!blocked()) {
    if(!strcmp(a,"killbloat"))send_job("tool kill_bloat\n",JOB_TOOL,0);
    else if(!strcmp(a,"dropcache"))send_job("tool drop_caches\n",JOB_TOOL,0);
  }
}
