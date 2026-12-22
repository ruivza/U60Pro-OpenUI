/* DevUI HTML/CSS pages rendered by the upstream litehtml host.
 * Every string is bilingual through L(en, zh); the language follows the web panel.
 * Copyright (c) 2026 ZweiChen. GPL-3.0-or-later. */
static char html[32768];
static size_t html_used;
static void add(const char *fmt, ...) {
  if (html_used >= sizeof(html) - 1) return;
  va_list args;
  va_start(args, fmt);
  int n = vsnprintf(html + html_used, sizeof(html) - html_used, fmt, args);
  va_end(args);
  if (n > 0) html_used += (size_t)n < sizeof(html) - html_used ? (size_t)n : sizeof(html) - html_used - 1;
}
static void escaped(const char *s) {
  for (; *s; s++) {
    switch (*s) {
      case '&': add("&amp;"); break;
      case '<': add("&lt;"); break;
      case '>': add("&gt;"); break;
      case '"': add("&quot;"); break;
      case '\'': add("&#39;"); break;
      default: add("%c", *s);
    }
  }
}
/* Escaped text cut on a UTF-8 boundary with "..." to fit `width` pixels at `size`.
 * Glyph advances add up (Unifont has no kerning), so each character is measured once. */
static void shortened(const char *text, int width, int size) {
  char label[512];snprintf(label,sizeof(label),"%s",text);
  if(html_view_text_width_px(label,size)>width) {
    int room=width-html_view_text_width_px("...",size),used=0;
    size_t n=0;
    while(label[n]) {
      size_t k=n+1;
      while(label[k]&&((unsigned char)label[k]&0xc0)==0x80)k++;
      char glyph[8];size_t len=k-n<sizeof(glyph)-1?k-n:sizeof(glyph)-1;
      memcpy(glyph,label+n,len);glyph[len]=0;
      int w=html_view_text_width_px(glyph,size);
      if(used+w>room)break;
      used+=w;n=k;
    }
    if(n>sizeof(label)-4)n=sizeof(label)-4;
    while(n>0&&((unsigned char)label[n]&0xc0)==0x80)n--;
    strcpy(label+n,"...");
  }
  escaped(label);relay_wipe(label,sizeof(label));
}
static void box(int x, int y, int w, int h, const char *cls, const char *label) {
  add("<div class=\"box %s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx\">", cls, x,y,w,h);
  escaped(label); add("</div>");
}
/* A one-line box whose text is cut with "..." instead of clipped. */
static void sbox(int x, int y, int w, int h, const char *cls, const char *label) {
  add("<div class=\"box %s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx\">", cls, x,y,w,h);
  shortened(label,w,16); add("</div>");
}
static void rect(int x, int y, int w, int h, const char *cls, const char *color) {
  add("<div class=\"box %s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx%s%s\"></div>",cls,x,y,w,h,color?";background:":"",color?color:"");
}
/* CHOSEN marks the current choice of a group of buttons; it is not tappable. */
enum { PLAIN, PRIMARY, DANGER, CHOSEN };
static void linkbox(int x, int y, int w, int h, const char *id, const char *label, int enabled, int tone) {
  add("<a id=\"%s\" href=\"act:%s\" class=\"box btn %s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx;line-height:%dpx\">",id,enabled&&tone!=CHOSEN?id:"none",
      tone==CHOSEN?"chosen":!enabled?"disabled":tone==PRIMARY?"primary":tone==DANGER?"danger":"",x,y,w,h,h-2);
  /* A narrow button keeps a smaller margin, so a nine-letter name still fits in bold. */
  shortened(label,w-(w<110?10:24),16); add("</a>");
}
/* A tappable list row: bold title, muted detail line and a chevron. */
static void open_row(int x, int y, int w, int h, const char *id, int enabled, const char *extra) {
  add("<a id=\"%s\" href=\"act:%s\" class=\"box row %s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx\">",id,enabled?id:"none",enabled?extra:"off",x,y,w,h);
}
static void ico(const char *name, const char *hex, int x, int y, int sz) {
  add("<img src=\"icon:%s?c=%s\" class=\"box\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx\">",
      name, hex, x, y, sz, sz);
}
static void chevron(int h) {
  add("<img src=\"icon:chev_r?c=5c657a\" class=\"box\" style=\"right:10px;top:%dpx;width:16px;height:16px\">", (h - 16) / 2);
}
static void nav_row(int x, int y, int w, int h, const char *id, const char *title, const char *detail, const char *detail_cls, int enabled) {
  /* Rows under 52 px centre their two lines; taller ones keep the stylesheet's. */
  char top[2][32]={"",""};
  if(h<52){snprintf(top[0],sizeof(top[0])," style=\"top:%dpx\"",(h-44)/2);snprintf(top[1],sizeof(top[1])," style=\"top:%dpx\"",(h-44)/2+22);}
  open_row(x,y,w,h,id,enabled,"");
  add("<div class=\"name\"%s>",top[0]);shortened(title,w-50,16);
  add("</div><div class=\"sub %s\"%s>",enabled?detail_cls:"",top[1]);shortened(detail,w-50,16);
  add("</div>");chevron(h);add("</a>");
}
/* Row with a label on the left and a value on the right, vertically centred. */
static void value_row(int x, int y, int w, int h, const char *id, const char *label, const char *value, int enabled) {
  open_row(x,y,w,h,id,enabled,"");
  add("<div class=\"box muted\" style=\"left:14px;top:%dpx;width:%dpx;height:20px\">",(h-22)/2,w/2-14);escaped(label);
  add("</div><div class=\"box head right\" style=\"left:%dpx;top:%dpx;width:%dpx;height:20px\">",w/2-10,(h-22)/2,w/2-24);
  shortened(value,w/2-24,16);add("</div>");chevron(h);add("</a>");
}
static const char *summary(void) {
  return !data.stamp ? L("Loading status","正在加载状态") : stale() ? L("Status is stale","状态已过期") :
    applying(0) ? L("Applying changes","正在应用更改") : !data.has ? L("No configuration","尚未配置") :
    data.error ? L("Tunnel error","隧道错误") : !data.enabled ? L("Off","已关闭") :
    data.connected ? L("Recent handshake","握手正常") : L("Waiting for handshake","等待握手");
}
/* Colour of the summary above: red for trouble, green when connected, amber in between. */
static const char *summary_class(void) {
  return !data.stamp || applying(0) ? "warn" : stale() || data.error ? "bad" :
    !data.has || !data.enabled ? "muted" : data.connected ? "good" : "warn";
}
static const char *tone_color(const char *c) {
  return !strcmp(c,"good") ? "#4cc97a" : !strcmp(c,"bad") ? "#f06a6a" : !strcmp(c,"warn") ? "#eaa646" : "#646c78";
}
static const char *summary_color(void) { return tone_color(summary_class()); }
static const char *active_profile(void) {
  for (int i=0;i<data.np;i++) if(data.profiles[i].active) return data.profiles[i].name;
  return L("None selected","未选择");
}
static int selected_count(void) {
  int n=0;for(int i=0;i<data.n;i++) n+=data.rows[i].selected;return n;
}
static void grp_sep(int y) { rect(26, y, 268, 1, "sep", NULL); }
static const char *page_chip_cls(int p) {
  switch(p) {
  case WIFI_PAGE: case SIGNAL_PAGE: case ESIM: case SUBS: return "net";
  case UPLINK: case DIAG: return "teal";
  case PROXY: case WG: case CLASH: case TAILSCALE: case NODES: case GROUP: return "proxy";
  case POWER_PAGE: return "power";
  case USB_PAGE: case BOOSTER_PAGE: case CFOPT: case IMEI_PAGE: return "tool";
  default: return "sys";
  }
}
static const char *page_icon_name(int p) {
  switch (p) {
  case OVERVIEW: return "home";
  case UPLINK: return "wifi_tether";
  case PROXY: return "hub";
  case WG: case IMEI_PAGE: return "shield";
  case CLASH: return "bolt";
  case TAILSCALE: case NODES: case GROUP: return "globe";
  case ESIM: return "sim";
  case WIFI_PAGE: return "wifi";
  case SIGNAL_PAGE: return "signal";
  case USB_PAGE: return "usb";
  case POWER_PAGE: return "battery";
  case BOOSTER_PAGE: case CFOPT: case DIAG: return "speed";
  case PROFILES: case SUBS: case CORE: return "layers";
  default: return "users";
  }
}
static void mini_chip(int x, int y, int sz, const char *cls, const char *icon_name) {
  int isz = sz >= 36 ? 22 : sz >= 32 ? 20 : 16;
  int pad = (sz - isz) / 2;
  add("<div class=\"box chip%s %s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx\">",
      sz <= 28 ? " chip-sm" : "", cls, x, y, sz, sz);
  ico(icon_name, "ffffff", pad, pad, isz);
  add("</div>");
}
static const char *badge_cls_for(const char *tone) {
  if (!strcmp(tone, "good")) return "badge-ok";
  if (!strcmp(tone, "warn")) return "badge-warn";
  if (!strcmp(tone, "bad")) return "badge-bad";
  if (!strcmp(tone, "accent")) return "badge";
  return "badge-muted";
}
static void status_pill(int x, int y, int w, const char *tone, const char *text) {
  add("<div class=\"box %s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:22px;line-height:22px\">",
      badge_cls_for(tone), x, y, w);
  shortened(text, w - 10, 12);
  add("</div>");
}
static const char *hero_cls_for(const char *tone, const char *fallback) {
  if (!strcmp(tone, "good")) return "hero-good";
  if (!strcmp(tone, "bad")) return "hero-bad";
  if (!strcmp(tone, "warn")) return "hero-tool";
  return fallback;
}
static void grp_nav_row(int x, int y, int w, int h, const char *id, const char *title, const char *detail, const char *detail_cls, int enabled) {
  char top[2][32] = {"", ""};
  if (h < 54) { snprintf(top[0], sizeof(top[0]), " style=\"top:%dpx\"", (h - 42) / 2); snprintf(top[1], sizeof(top[1]), " style=\"top:%dpx\"", (h - 42) / 2 + 21); }
  add("<a id=\"%s\" href=\"act:%s\" class=\"box grp%s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx\">",
      id, enabled ? id : "none", enabled ? "" : " off", x, y, w, h);
  add("<div class=\"name\"%s>", top[0]); shortened(title, w - 44, 16);
  add("</div><div class=\"sub %s\"%s>", enabled ? detail_cls : "", top[1]); shortened(detail, w - 44, 15);
  add("</div>"); chevron(h); add("</a>");
}
static void grp_icon_row(int x, int y, int w, int h, const char *id, const char *ccls, const char *iname, const char *title, const char *detail, const char *detail_cls, int enabled) {
  int t0 = (h - 42) / 2;
  add("<a id=\"%s\" href=\"act:%s\" class=\"box grp%s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx\">",
      id, enabled ? id : "none", enabled ? "" : " off", x, y, w, h);
  mini_chip(14, (h - 28) / 2, 28, enabled ? ccls : "off", iname);
  add("<div class=\"name\" style=\"left:52px;top:%dpx;right:32px\">", t0); shortened(title, w - 84, 16);
  add("</div><div class=\"sub %s\" style=\"left:52px;top:%dpx;right:32px\">", enabled ? detail_cls : "", t0 + 21); shortened(detail, w - 84, 13);
  add("</div>"); chevron(h); add("</a>");
}
static void grp_switch_row(int y, int h, const char *id, const char *action, const char *title, const char *detail, int on, int enabled) {
  add("<a id=\"%s\" href=\"act:%s\" class=\"box grp%s\" style=\"left:12px;top:%dpx;width:296px;height:%dpx\">",
      id, enabled ? action : "none", enabled ? "" : " off", y, h);
  add("<div class=\"name\" style=\"top:%dpx;right:70px\">", (h - 42) / 2); shortened(title, 212, 16);
  add("</div><div class=\"sub\" style=\"top:%dpx;right:70px\">", (h - 42) / 2 + 21); shortened(detail, 212, 13); add("</div>");
  add("<div class=\"box track%s\" style=\"left:%dpx;top:%dpx;width:44px;height:24px\"></div>", on ? " on" : "", 296 - 58, (h - 24) / 2);
  add("<div class=\"box knob\" style=\"left:%dpx;top:%dpx;width:18px;height:18px\"></div></a>", 296 - 58 + (on ? 23 : 3), (h - 24) / 2 + 3);
}
static void grp_icon_switch_row(int y, int h, const char *id, const char *action, const char *ccls, const char *iname, const char *title, const char *detail, int on, int enabled) {
  int t0 = (h - 42) / 2;
  add("<a id=\"%s\" href=\"act:%s\" class=\"box grp%s\" style=\"left:12px;top:%dpx;width:296px;height:%dpx\">",
      id, enabled ? action : "none", enabled ? "" : " off", y, h);
  mini_chip(14, (h - 28) / 2, 28, enabled ? ccls : "off", iname);
  add("<div class=\"name\" style=\"left:52px;top:%dpx;right:70px\">", t0); shortened(title, 178, 16);
  add("</div><div class=\"sub\" style=\"left:52px;top:%dpx;right:70px\">", t0 + 21); shortened(detail, 178, 13); add("</div>");
  add("<div class=\"box track%s\" style=\"left:%dpx;top:%dpx;width:44px;height:24px\"></div>", on ? " on" : "", 296 - 58, (h - 24) / 2);
  add("<div class=\"box knob\" style=\"left:%dpx;top:%dpx;width:18px;height:18px\"></div></a>", 296 - 58 + (on ? 23 : 3), (h - 24) / 2 + 3);
}
/* Dual luminous RX/TX traffic cards reusing HOME_DASH circular Material arrow badges. */
static void traffic_duo(int y, const char *rx, const char *tx) {
  add("<div class=\"box card\" style=\"left:12px;top:%dpx;width:142px;height:66px\"></div>", y);
  add("<div class=\"box arrow-dl\" style=\"left:24px;top:%dpx;width:20px;height:20px\">", y + 10);
  ico("down", "4da6ff", 3, 3, 14);
  add("</div>");
  box(50, y + 11, 96, 18, "small muted", L("Downloaded", "下载"));
  sbox(24, y + 34, 120, 26, "title", rx);
  add("<div class=\"box card\" style=\"left:166px;top:%dpx;width:142px;height:66px\"></div>", y);
  add("<div class=\"box arrow-ul\" style=\"left:178px;top:%dpx;width:20px;height:20px\">", y + 10);
  ico("up", "30d158", 3, 3, 14);
  add("</div>");
  box(204, y + 11, 96, 18, "small muted", L("Uploaded", "上传"));
  sbox(178, y + 34, 120, 26, "title", tx);
}
static void seg_track(int y, int h) {
  add("<div class=\"box seg-track\" style=\"left:12px;top:%dpx;width:296px;height:%dpx\"></div>", y, h);
}
static void seg_btn(int x, int y, int w, int h, const char *id, const char *label, int enabled, int chosen) {
  add("<a id=\"%s\" href=\"act:%s\" class=\"box seg%s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx;line-height:%dpx\">",
      id, enabled && !chosen ? id : "none", chosen ? " chosen" : !enabled ? " disabled" : "", x, y, w, h, h - 2);
  shortened(label, w - 8, 15); add("</a>");
}
/* Title bar: luminous 34px circular back button + bold title + signature 28px colored page icon chip. */
static void header(const char *title) {
  rect(0,0,W,56,"bar",NULL);
  add("<a id=\"back\" href=\"act:back\" class=\"box\" style=\"left:5px;top:4px;width:48px;height:48px\">"
      "<div class=\"box nav-circle\" style=\"left:7px;top:7px;width:34px;height:34px\">");
  ico("chev_l", "d8e0ee", 7, 7, 18);
  add("</div></a>");
  add("<div class=\"box title\" style=\"left:58px;top:13px;width:210px;height:30px\">");shortened(title,210,21);add("</div>");
  mini_chip(278, 14, 28, page_chip_cls(page), page_icon_name(page));
}
static void dot(int x, int y, const char *color) {
  add("<div class=\"box\" style=\"left:%dpx;top:%dpx;width:10px;height:10px;border-radius:99px;background:%s\"></div>",x,y,color);
}
/* Label, right-aligned value and an optional gradient usage bar (percent < 0: no bar). */
static void stat_row(int y, const char *label, const char *value, double percent) {
  box(26,y,130,20,"muted",label);box(156,y,138,20,"head right",value);
  if(percent<0)return;
  int fill=(int)(percent<0?0:percent>100?268:percent*268/100);
  rect(26,y+26,268,8,"bar-track",NULL);
  if(fill>0)rect(26,y+26,fill,8,percent>=85?"fill-bad":percent>=60?"fill-warn":"fill-blue",NULL);
}
/* A section label above a group of controls. */
static void section(int y, const char *text) { sbox(16,y,292,20,"label",text); }
/* A row that turns something on or off: a title, its state and a switch on the right.
 * `id` stays the same whichever way it points; `action` is what a tap does now. */
static void switch_row(int x, int y, int w, int h, const char *id, const char *action, const char *title, const char *detail, int on, int enabled) {
  add("<a id=\"%s\" href=\"act:%s\" class=\"box row%s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:%dpx\">",id,enabled?action:"none",enabled?"":" off",x,y,w,h);
  add("<div class=\"name\" style=\"top:%dpx;right:70px\">",(h-44)/2);shortened(title,w-84,16);
  add("</div><div class=\"sub\" style=\"top:%dpx;right:70px\">",(h-44)/2+22);shortened(detail,w-84,16);add("</div>");
  add("<div class=\"box track%s\" style=\"left:%dpx;top:%dpx;width:44px;height:24px\"></div>",on?" on":"",w-58,(h-24)/2);
  add("<div class=\"box knob\" style=\"left:%dpx;top:%dpx;width:18px;height:18px\"></div></a>",w-58+(on?23:3),(h-24)/2+3);
}
/* Four 48px grouped targets on Overview; unknown is a label, never an OFF switch. */
static void admin_row(int row, int y) {
  const struct admin_info *a=&data.admin;
  const char *title=row==0?L("ADB now","ADB 即时开关"):row==1?L("ADB at boot","ADB 开机自启"):
                    row==2?L("SSH now","SSH 即时开关"):L("SSH at boot","SSH 开机自启");
  const char *ccls=row<2?"net":"proxy", *iname=row<2?"usb":"lock";
  char id[16];snprintf(id,sizeof(id),"admin%d",row);
  int available=row<2?a->adb_available:a->ssh_available;
  if(!admin_fresh()||!available) {
    add("<a id=\"%s\" href=\"act:none\" class=\"box grp off\" style=\"left:12px;top:%dpx;width:296px;height:48px\">",id,y);
    mini_chip(14,10,28,"off",iname);
    add("<div class=\"name\" style=\"left:52px;top:3px;right:12px\">");escaped(title);add("</div>");
    add("<div class=\"sub\" style=\"left:52px;top:24px;right:12px\">");escaped(!admin_fresh()?L("Unknown / stale","未知 / 已过期"):L("Unavailable","不可用"));add("</div></a>");
    return;
  }
  const char *detail=(row&1)?(admin_value(row)?L("On · next boot only","开 · 仅影响下次启动"):L("Off · next boot only","关 · 仅影响下次启动")):
                           (admin_value(row)?L("On · runtime only","开 · 仅本次运行"):L("Off · runtime only","关 · 仅本次运行"));
  if(row==0&&!a->adb_exposed)detail=a->adb_running?L("Daemon on · USB hidden","进程已开 · USB 未暴露"):L("No ADB USB function","无 ADB USB 功能");
  grp_icon_switch_row(y,48,id,id,admin_value(row)?ccls:"sys",iname,title,detail,admin_value(row),admin_can(row));
}
/* USB modes in the USB page's order; -1 when the active one is none of them. The B31
 * firmware switches only these two (its composition script has no NCM). */
static const char *const usb_modes[]={"rndis","ecm"};
static int usb_mode_index(const char *mode) {
  for(int i=0;i<2;i++)if(!strncmp(mode,usb_modes[i],strlen(usb_modes[i])))return i;
  return -1;
}
/* An applied USB switch the H record does not show yet. */
static int usb_switching(void) {
  if(usb_target<0)return 0;
  if(usb_mode_index(data.toolbox.usb_mode)==usb_target||(unsigned long long)(monotonic_ms()/1000)>=usb_target_until){usb_target=-1;return 0;}
  return 1;
}
/* Overview's USB LAN switch; no record (older agent) or a stale one is a label, not OFF. */
static int usb_lan_can(void) { return !blocked()&&data.toolbox.has&&data.toolbox.has_usb_lan; }
static void usb_lan_row(int y) {
  const struct toolbox_info *h=&data.toolbox;
  const char *title=L("USB LAN","USB 网络共享");
  if(!h->has||!h->has_usb_lan||stale()) {
    add("<a id=\"ulan\" href=\"act:none\" class=\"box grp off\" style=\"left:12px;top:%dpx;width:296px;height:48px\">",y);
    mini_chip(14,10,28,"off","usb");
    add("<div class=\"name\" style=\"left:52px;top:3px;right:12px\">");escaped(title);add("</div>");
    add("<div class=\"sub\" style=\"left:52px;top:24px;right:12px\">");escaped(L("Unknown / stale","未知 / 已过期"));add("</div></a>");
    return;
  }
  char detail[96];
  int has_if=h->usb_lan_iface[0]&&strcmp(h->usb_lan_iface,"-");
  if(pending&&pending_kind==JOB_TOOL)snprintf(detail,sizeof(detail),"%s",L("Applying…","正在应用…"));
  else if(!h->usb_lan_on)snprintf(detail,sizeof(detail),"%s",L("Off · not shared over USB","关 · 不向 USB 设备共享网络"));
  else if(!has_if)snprintf(detail,sizeof(detail),"%s",L("On · no USB adapter","开 · 未检测到 USB 网卡"));
  else if(h->usb_lan_state==2)snprintf(detail,sizeof(detail),L("On · %s connected","开 · %s 已连接"),h->usb_lan_iface);
  else if(h->usb_lan_state==1)snprintf(detail,sizeof(detail),L("On · waiting for USB host","开 · 等待 USB 设备连接"));
  else snprintf(detail,sizeof(detail),L("On · %s not up yet","开 · %s 尚未生效"),h->usb_lan_iface);
  grp_icon_switch_row(y,48,"ulan",h->usb_lan_on?"ulan0":"ulan1","tool","usb",title,detail,h->usb_lan_on,usb_lan_can());
}
static void dialog_card(int y, int h) {
  rect(0,61,W,H-61,"shade",NULL);
  add("<div class=\"box card\" style=\"left:12px;top:%dpx;width:296px;height:%dpx\"></div>",y,h);
}
#include "pages.h"
#include "imei_pages.h"
/* Main menu features: their names (shorter on a tile), marks, row details and the word
 * or two a tile shows. */
static const char *menu_title(int p, int tile) {
  switch(p) {
  case OVERVIEW: return L("Overview","概览");
  case PROXY: return L("Proxy","代理");
  case WG: return "WireGuard";
  case CLASH: return "Clash";
  case TAILSCALE: return "Tailscale";
  case ESIM: return "eSIM";
  case UPLINK: return L("Wi-Fi relay","无线中继");
  case WIFI_PAGE: return "Wi-Fi";
  case SIGNAL_PAGE: return L("Signal","信号");
  case USB_PAGE: return tile?L("USB & TTL","USB/TTL"):L("USB & TTL","USB 与 TTL");
  case POWER_PAGE: return tile?L("Battery","电池"):L("Battery & charge","电池与充电");
  case BOOSTER_PAGE: return tile?L("Booster","加速"):L("Booster","加速清理");
  case PROFILES: return tile?L("Profiles","配置"):L("Saved profiles","已保存配置");
  default: return tile?L("Routing","分流"):L("Device routing","设备分流");
  }
}
/* The mark of a feature inside its 26 px chip on a home tile: a glyph the text face has,
 * or a few boxes (Wi-Fi arcs are two rings cut off at half height). */
static const char *chip_class(int p) { return page_chip_cls(p); }
static const char *tile_icon_name(int p) { return page_icon_name(p); }
static void tile_chip(int p) {
  add("<div class=\"box chip %s\" style=\"left:12px;top:11px;width:30px;height:30px\">", chip_class(p));
  ico(tile_icon_name(p), "ffffff", 5, 5, 20);
  add("</div>");
}
static void battery_pill(int x, int y) {
  char bat[16];
  if (data.battery >= 0) snprintf(bat, sizeof(bat), "%d%%", data.battery);
  else snprintf(bat, sizeof(bat), "--%%");
  int chg = data.battery >= 0 && data.charging;
  int low = data.battery >= 0 && data.battery <= 20 && !chg;
  const char *cls = low ? "badge-bad" : "badge-ok";
  add("<div class=\"box %s\" style=\"left:%dpx;top:%dpx;width:60px;height:24px;line-height:24px\">", cls, x, y);
  if (chg) {
    ico("bolt", "4ee076", 7, 5, 14);
    add("<div class=\"box\" style=\"left:21px;top:0;width:34px;height:24px;line-height:24px;text-align:left\">%s</div>", bat);
  } else {
    escaped(bat);
  }
  add("</div>");
}
static void rounded_signal_bars(int x, int y, long long rsrp, int no_sim) {
  long long r = no_sim ? NO_FIGURE : rsrp;
  int lit = r == NO_FIGURE ? 0 : r >= -80 ? 5 : r >= -90 ? 4 : r >= -100 ? 3 : r >= -110 ? 2 : r >= -118 ? 1 : 0;
  const char *tone = r == NO_FIGURE ? "#323746" : r > -95 ? "#30d158" : r > -110 ? "#ff9f0a" : "#ff5b52";
  static const int hs[5] = {5, 7, 10, 13, 16};
  for (int i = 0; i < 5; i++)
    add("<div class=\"box\" style=\"left:%dpx;top:%dpx;width:3px;height:%dpx;border-radius:2px;background:%s\"></div>",
        x + i * 5, y + (16 - hs[i]), hs[i], i < lit ? tone : "#2c3140");
}
static void clock_hm(char *out, size_t n) {
  if (data.extra.has && !data.extra.clock_plausible) {
    snprintf(out, n, "--:--");
    return;
  }
  time_t t = time(NULL);
  struct tm tm_buf;
  if (localtime_r(&t, &tm_buf))
    snprintf(out, n, "%02d:%02d", tm_buf.tm_hour, tm_buf.tm_min);
  else
    snprintf(out, n, "--:--");
}
static void render_carousel_dots(int x, int y, int current, int total) {
  int cx = x;
  for (int i = 0; i < total; i++) {
    int w = i == current ? 18 : 6;
    add("<div class=\"box %s\" style=\"left:%dpx;top:%dpx;width:%dpx;height:6px\"></div>",
        i == current ? "dot-on" : "dot-off", cx, y, w);
    cx += w + 5;
  }
}
static void render_page_dots_hit(const char *id, int current, int total) {
  /* Transparent 48px-tall tap target at the bottom edge; visually just minimal iOS page dots. */
  int total_w = 18 + (total > 1 ? (total - 1) * 11 : 0);
  int dx = (140 - total_w) / 2;
  add("<a id=\"%s\" href=\"act:%s\" class=\"box\" style=\"left:90px;top:432px;width:140px;height:48px\">", id, id);
  render_carousel_dots(dx, 24, current, total);
  add("</a>");
}
static void render_status_bar(int allow_lock) {
  const struct toolbox_info *tb = &data.toolbox;
  const struct uplink_info *up = &data.uplink;
  char hm[12];
  clock_hm(hm, sizeof(hm));
  box(14, 15, 48, 20, "head", hm);
  int mask_info = pin_locked && data.pin_lock.has && data.pin_lock.hide_sensitive;
  const char *rtag = mask_info ? L("Locked", "已锁定")
                   : (up->has && up->state == 'n') ? "Wi-Fi"
                   : (tb->has && tb->sim == 0) ? L("No SIM", "无卡")
                   : (tb->has && tb->radio[0]) ? tb->radio : "5G";
  add("<div class=\"box badge\" style=\"left:66px;top:14px;width:56px;height:22px;line-height:22px\">");
  shortened(rtag, 50, 12);
  add("</div>");
  int show_lock = allow_lock && data.pin_lock.has && data.pin_lock.enabled;
  if (!mask_info) {
    rounded_signal_bars(show_lock ? 162 : 214, 17, tb->has ? tb->rsrp : NO_FIGURE, tb->has && tb->sim == 0);
  }
  battery_pill(show_lock ? 193 : 245, 13);
  if (show_lock) {
    add("<a id=\"lockbtn\" href=\"act:lockbtn\" class=\"box\" style=\"left:262px;top:1px;width:48px;height:48px\">"
        "<div class=\"box lock-circle\" style=\"left:7px;top:7px;width:34px;height:34px\">");
    ico("lock", "d8e0ee", 8, 8, 18);
    add("</div></a>");
  }
}
static void render_pin_lock_screen(void) {
  render_status_bar(0);

  unsigned long long rem = pin_lockout_remaining_s();
  if (rem > 0) {
    add("<div class=\"box warn-halo\" style=\"left:128px;top:64px;width:64px;height:64px\">");
    ico("lock", "ff5b52", 18, 18, 28);
    add("</div>");
    box(16, 140, 288, 28, "title center", L("Screen locked", "触控屏已暂时锁定"));
    box(16, 172, 288, 20, "small muted center", L("Too many failed PIN attempts", "连续输错 5 次 PIN 码"));
    add("<div class=\"box card\" style=\"left:18px;top:208px;width:284px;height:112px\"></div>");
    char tbuf[32];
    snprintf(tbuf, sizeof(tbuf), "%02llu:%02llu", rem / 60, rem % 60);
    box(18, 228, 284, 46, "timer-big", tbuf);
    box(28, 284, 264, 20, "small muted center", L("Try again after countdown", "倒计时结束后可重新尝试解锁"));
    add("<div class=\"box card\" style=\"left:18px;top:338px;width:284px;height:96px\"></div>");
    box(28, 360, 264, 20, "small muted center", L("Unlock in OpenUI (192.168.0.1:8080)", "可在网页端 192.168.0.1:8080 立即解锁"));
    box(28, 386, 264, 20, "small faint center", L("5G, proxy and Wi-Fi stay active", "当前 5G、代理与热点连接不受影响"));
    return;
  }

  add("<div class=\"box pin-halo\" style=\"left:136px;top:52px;width:48px;height:48px\">");
  ico("lock", "64b5ff", 13, 13, 22);
  add("</div>");
  box(16, 108, 288, 22, pin_msg[0] ? "small bad center" : "head center",
      pin_msg[0] ? pin_msg : L("Enter 4-digit PIN", "输入 4 位 PIN 码"));
  for (int i = 0; i < 4; i++) {
    add("<div class=\"box pin-dot%s\" style=\"left:%dpx;top:138px;width:14px;height:14px\"></div>",
        i < pin_len ? " filled" : "", 108 + i * 30);
  }
  static const char *keys[9] = {"1","2","3","4","5","6","7","8","9"};
  for (int i = 0; i < 9; i++) {
    int x = 40 + (i % 3) * 90, y = 174 + (i / 3) * 70;
    add("<a id=\"pk%d\" href=\"act:pk%d\" class=\"box pin-key\" style=\"left:%dpx;top:%dpx;width:60px;height:60px;line-height:58px\">%s</a>",
        i + 1, i + 1, x, y, keys[i]);
  }
  add("<a id=\"pkclr\" href=\"act:pkclr\" class=\"box pin-ghost\" style=\"left:40px;top:384px;width:60px;height:60px;line-height:60px\">%s</a>",
      L("Clear", "清空"));
  add("<a id=\"pk0\" href=\"act:pk0\" class=\"box pin-key\" style=\"left:130px;top:384px;width:60px;height:60px;line-height:58px\">0</a>");
  add("<a id=\"pkdel\" href=\"act:pkdel\" class=\"box pin-ghost\" style=\"left:220px;top:384px;width:60px;height:60px\">");
  ico("backspace", "9aa3b5", 18, 18, 24);
  add("</a>");
}
static void render_home_dash(void) {
  const struct backend_info *bk = &data.backend;
  const struct toolbox_info *tb = &data.toolbox;
  const struct uplink_info *up = &data.uplink;
  char tmp[160];

  /* Unified OS status bar */
  render_status_bar(1);

  /* Hero speed & link capsule (sparkline painted smoothly on top in draw_html) */
  add("<div class=\"box hero\" style=\"left:12px;top:52px;width:296px;height:184px\"></div>");
  int relay = up->has && up->state == 'n';
  const char *ucls = relay ? "good" : (tb->has && tb->sim == 0) ? "warn" : tb->has ? "good" : "muted";
  dot(26, 70, tone_color(ucls));
  if (relay) snprintf(tmp, sizeof(tmp), L("Relay · %s", "中继 · %s"), up->ssid);
  else if (tb->has && tb->sim == 0) snprintf(tmp, sizeof(tmp), "%s", L("No SIM card", "未插 SIM 卡"));
  else if (tb->has && tb->carrier[0] && tb->band[0] && strcmp(tb->band, "-"))
    snprintf(tmp, sizeof(tmp), "%s · %s", tb->carrier, tb->band);
  else if (tb->has && tb->carrier[0]) snprintf(tmp, sizeof(tmp), "%s", tb->carrier);
  else if (tb->has) snprintf(tmp, sizeof(tmp), L("Mobile · %s", "移动数据 · %s"), tb->radio[0] ? tb->radio : "5G");
  else snprintf(tmp, sizeof(tmp), "%s", L("Loading status", "正在加载状态"));
  sbox(42, 65, 178, 22, "head", tmp);
  if (tb->has && tb->sim != 0 && tb->rsrp != NO_FIGURE) {
    snprintf(tmp, sizeof(tmp), "%lld dBm", tb->rsrp);
    box(222, 66, 74, 20, tb->rsrp > -95 ? "small good right" : tb->rsrp > -110 ? "small warn right" : "small bad right", tmp);
  }
  if (tb->has) {
    char d_rate[24], u_rate[24], fig[24];
    format_rate(d_rate, sizeof(d_rate), tb->kbps_down);
    format_rate(u_rate, sizeof(u_rate), tb->kbps_up);
    snprintf(fig, sizeof(fig), "%s", d_rate);
    size_t len = strlen(fig);
    const char *unit = len && fig[len - 1] == 'M' ? "Mbps" : "Kbps";
    if (len) fig[len - 1] = 0;
    int fw = html_view_text_width_px(fig, 36) + 5;
    add("<div class=\"box arrow-dl\" style=\"left:24px;top:105px;width:24px;height:24px\">");
    ico("down", "64b5ff", 5, 5, 14);
    add("</div>");
    box(54, 96, fw, 42, "speed", fig);
    box(55 + fw, 114, 42, 18, "tiny muted", unit);
    add("<div class=\"box arrow-ul\" style=\"left:212px;top:108px;width:20px;height:20px\">");
    ico("up", "4ee076", 4, 4, 12);
    add("</div>");
    box(236, 109, 60, 20, "small good head", u_rate);
  } else {
    box(26, 108, 268, 24, "muted", L("Waiting for speed data", "等待实时速率数据"));
  }
  if (data.chart.n < 2) {
    rect(24, 210, 272, 1, "line", NULL);
    box(24, 182, 272, 18, "tiny faint center", L("Collecting live speed curve…", "正在采集实时速率曲线…"));
  }

  /* Middle 2 priority cards: Proxy+DoH & Hotspot+Temp */
  int doh_on = data.doh.has && (data.doh.local_on || data.doh.remote_on || data.doh.healthy);
  add("<a id=\"dashproxy\" href=\"act:dashproxy\" class=\"box card\" style=\"left:12px;top:246px;width:143px;height:100px\">");
  add("<div class=\"box chip proxy\" style=\"left:12px;top:13px;width:32px;height:32px\">");
  ico("hub", "ffffff", 6, 6, 20);
  add("</div>");
  if (doh_on) {
    add("<div class=\"box badge\" style=\"left:90px;top:17px;width:40px;height:22px;line-height:22px\">DoH</div>");
  } else if (bk->has && bk->active != BK_OFF) {
    dot(120, 23, "#30d158");
  }
  const char *ptitle = !bk->has || bk->active == BK_OFF ? L("Proxy Off", "代理已关闭")
                     : bk->active == BK_CLASH ? L("Clash", "Clash 规则")
                     : bk->active == BK_WG ? "WireGuard" : "Tailscale";
  const char *psub = bk->has ? proxy_summary() : summary();
  add("<div class=\"box head\" style=\"left:12px;top:53px;width:120px;height:20px\">"); shortened(ptitle, 120, 15);
  add("</div><div class=\"box tiny %s\" style=\"left:12px;top:75px;width:120px;height:16px\">",
      bk->has && bk->active != BK_OFF ? "good" : "muted"); shortened(psub, 120, 12); add("</div></a>");

  add("<a id=\"dashwifi\" href=\"act:dashwifi\" class=\"box card\" style=\"left:165px;top:246px;width:143px;height:100px\">");
  add("<div class=\"box chip net\" style=\"left:12px;top:13px;width:32px;height:32px\">");
  ico("wifi", "ffffff", 6, 6, 20);
  add("</div>");
  if (tb->has && (tb->wifi_2g_on || tb->wifi_5g_on)) dot(120, 23, "#30d158");
  if (tb->has && !tb->wifi_2g_on && !tb->wifi_5g_on) snprintf(tmp, sizeof(tmp), "%s", L("Wi-Fi Off", "热点已关"));
  else if (tb->has) snprintf(tmp, sizeof(tmp), L("%llu online", "%llu 台在线"), tb->wifi_clients);
  else snprintf(tmp, sizeof(tmp), "%s", L("Hotspot", "Wi-Fi 热点"));
  add("<div class=\"box head\" style=\"left:12px;top:53px;width:120px;height:20px\">"); shortened(tmp, 120, 15);
  if (data.temperature != -999) snprintf(tmp, sizeof(tmp), "%s · %.0f°C", tb->wifi_5g_on ? "5GHz" : "2.4G", data.temperature / 10.0);
  else snprintf(tmp, sizeof(tmp), "%s", tb->wifi_5g_on ? "5GHz Wi-Fi" : "2.4GHz Wi-Fi");
  add("</div><div class=\"box tiny muted\" style=\"left:12px;top:75px;width:120px;height:16px\">"); shortened(tmp, 120, 12); add("</div></a>");

  /* Bottom 3-metric capsule strip */
  add("<div class=\"box card\" style=\"left:12px;top:356px;width:296px;height:72px\"></div>");
  rect(110, 371, 1, 42, "line", NULL);
  rect(209, 371, 1, 42, "line", NULL);
  if (tb->has && tb->sim != 0 && tb->sinr != NO_FIGURE) {
    box(16, 368, 90, 16, "tiny faint center", "SINR");
    snprintf(tmp, sizeof(tmp), "%lld dB", tb->sinr);
    box(16, 389, 90, 22, tb->sinr >= 12 ? "head good center" : tb->sinr >= 0 ? "head warn center" : "head bad center", tmp);
  } else {
    box(16, 368, 90, 16, "tiny faint center", "CPU");
    snprintf(tmp, sizeof(tmp), "%.0f%%", data.cpu);
    box(16, 389, 90, 22, "head center", tmp);
  }
  if (tb->has && tb->chg_limit_on) {
    box(115, 368, 90, 16, "tiny faint center", L("Charge cap", "充电上限"));
    snprintf(tmp, sizeof(tmp), "%llu%%", tb->chg_stop);
    box(115, 389, 90, 22, "head center", tmp);
  } else {
    box(115, 368, 90, 16, "tiny faint center", L("Battery", "剩余电量"));
    if (data.battery >= 0) snprintf(tmp, sizeof(tmp), "%d%%", data.battery); else snprintf(tmp, sizeof(tmp), "--");
    box(115, 389, 90, 22, "head good center", tmp);
  }
  box(214, 368, 90, 16, "tiny faint center", L("Memory", "内存占用"));
  if (data.memory >= 0) snprintf(tmp, sizeof(tmp), "%.0f%%", data.memory); else snprintf(tmp, sizeof(tmp), "--");
  box(214, 389, 90, 22, "head center", tmp);

  /* Minimal centered iOS page dots (no bulky card) */
  render_page_dots_hit("gopage", 0, menu_total_slides());
}
static const char *menu_icon(int p) {
  switch(p) {
  case OVERVIEW: return "&#9673;";      /* ◉ */
  case PROXY: return "&#8644;";         /* ⇄ */
  case WG: return "&#9919;";            /* ⚿ */
  case CLASH: return "&#10022;";        /* ✦ */
  case TAILSCALE: return "&#8644;";
  case ESIM: return "&#9635;";          /* ▣ */
  case UPLINK: return "&#8673;";        /* ⇡ */
  case WIFI_PAGE: return "&#8779;";     /* ≋ */
  case SIGNAL_PAGE: return "&#9602;&#9604;&#9606;"; /* ▂▄▆ */
  case USB_PAGE: return "&#8652;";      /* ⇌ */
  case POWER_PAGE: return "&#9889;";    /* ⚡ */
  case BOOSTER_PAGE: return "&#10227;"; /* ⟳ */
  case PROFILES: return "&#9776;";      /* ☰ */
  default: return "&#8862;";            /* ⊞ */
  }
}
static const char *menu_detail(int p) {
  const struct backend_info *bk=&data.backend;
  switch(p) {
  case OVERVIEW: return L("Battery, uptime and load","电池、运行时间与系统负载");
  case PROXY: return !bk->has||bk->active==BK_OFF?L("Proxy modes & Tailscale","代理模式与 Tailscale"):
    bk->active==BK_WG?L("Active: WireGuard","当前：WireGuard"):bk->active==BK_TS?L("Active: Tailscale","当前：Tailscale"):L("Active: Clash","当前：Clash");
  case WG: return L("Tunnel status and on / off","隧道状态与开关");
  case CLASH: return L("Nodes, subscriptions and core","节点、订阅与内核");
  case TAILSCALE: return ts_summary();
  case ESIM: return esim_summary();
  case UPLINK: return uplink_summary();
  case WIFI_PAGE: return L("Bands and connected clients","频段开关与在线终端");
  case SIGNAL_PAGE: return L("Signal and network mode","信号与网络制式");
  case USB_PAGE: return L("USB mode and TTL","USB 模式与 TTL");
  case POWER_PAGE: return L("Charging and limit","充电开关与上限");
  case BOOSTER_PAGE: return L("Free memory","清理内存与冗余进程");
  case PROFILES: return L("Switch between up to 5 configs","在最多 5 个配置之间切换");
  default: return L("Choose WireGuard or direct","选择走 WireGuard 或直连");
  }
}
static void tile_state(int p, char *buf, size_t n, const char **cls) {
  const struct toolbox_info *h=&data.toolbox;
  const struct backend_info *bk=&data.backend;
  *cls="muted";
  switch(p) {
  case OVERVIEW: snprintf(buf,n,"CPU %.0f%%",data.cpu); return;
  case PROXY:
    *cls=bk->has?proxy_class():"muted";
    snprintf(buf,n,"%s",!bk->has||bk->active==BK_OFF?L("Off","关闭"):bk->active==BK_WG?"WireGuard":bk->active==BK_TS?"Tailscale":"Clash"); return;
  case WG: *cls=summary_class(); snprintf(buf,n,"%s",summary()); return;
  case CLASH: *cls=data.clash.has?clash_class():"muted"; snprintf(buf,n,"%s",data.clash.has?clash_summary():"--"); return;
  case TAILSCALE: snprintf(buf,n,"%s",ts_summary()); return;
  case ESIM:
    if(data.esim.has&&!strcmp(data.esim.card,"euicc"))snprintf(buf,n,"%s",esim_summary());
    else snprintf(buf,n,"%s",data.esim.has&&!strcmp(data.esim.card,"sim")?L("SIM card","普通 SIM"):"--");
    return;
  case UPLINK: *cls=uplink_class();
    if(data.uplink.has&&data.uplink.state=='n'&&data.uplink.ssid[0])snprintf(buf,n,"%s",data.uplink.ssid);
    else snprintf(buf,n,"%s",data.uplink.has?uplink_state_text(data.uplink.state):"--");
    return;
  case WIFI_PAGE:
    if(!h->wifi_2g_on&&!h->wifi_5g_on){*cls="warn";snprintf(buf,n,"%s",L("Off","已关闭"));}
    else snprintf(buf,n,L("%llu online","%llu 台在线"),h->wifi_clients);
    return;
  case SIGNAL_PAGE:
    if(h->has&&h->sim==0){*cls="warn";snprintf(buf,n,"%s",L("No SIM","无 SIM 卡"));return;}
    if(!h->has||h->rsrp==NO_FIGURE){snprintf(buf,n,"--");return;}
    *cls=h->rsrp>-95?"good":h->rsrp>-110?"warn":"bad";snprintf(buf,n,"%lld dBm",h->rsrp); return;
  case USB_PAGE:
    if(h->ttl_val)snprintf(buf,n,"TTL %llu",h->ttl_val);
    else snprintf(buf,n,"%s",h->usb_mode[0]?h->usb_mode:"--");
    return;
  case POWER_PAGE:
    if(!h->chg_enabled){*cls="warn";snprintf(buf,n,"%s",L("Paused","已停充"));}
    else if(h->chg_limit_on)snprintf(buf,n,L("Limit %llu%%","上限 %llu%%"),h->chg_stop);
    else if(data.battery>=0)snprintf(buf,n,"%d%%",data.battery);
    else snprintf(buf,n,"--");
    return;
  case BOOSTER_PAGE: snprintf(buf,n,L("RAM %.0f%%","内存 %.0f%%"),data.memory>=0?data.memory:0.0); return;
  case PROFILES: snprintf(buf,n,"%s",active_profile()); return;
  default: snprintf(buf,n,"%d / %d",selected_count(),data.n); return;
  }
}
static uint16_t pixels[W * H];
/* The current page as HTML. Cheap next to laying it out and drawing it. */
static void build_html(void) {
  html_used=0;relay_wipe(html,sizeof(html));
  add("<!DOCTYPE html><html lang=\"%s\"><head><meta charset=\"UTF-8\"><style>%s</style></head><body>",L("en","zh"),style_asset);
  char tmp[256],rx[32],tx[32];
  if (pin_locked) {
    render_pin_lock_screen();
  } else if (dialog>=DLG_POWER) render_power_dialog();
  else if (dialog) {
    header(page_title());
    if (dialog==5) render_confirm();
    else if (dialog==6) render_sub_dialog();
    else if (dialog==1 || dialog==4) {
      dialog_card(112,244);
      box(28,128,264,32,"title",dialog==1?L("Disable WireGuard?","关闭 WireGuard？"):L("Switch profile?","切换配置？"));
      box(28,170,264,60,"wrap",dialog==1?L("Devices will return to the normal network.","设备将恢复为普通网络。"):
          data.enabled?L("Tunnel traffic will briefly pause. Routing choices stay saved.","隧道流量会短暂中断，设备分流选择保持不变。"):
          L("Select this profile. WireGuard will remain off.","选中此配置，WireGuard 仍保持关闭。"));
      if(dialog==4) { add("<div class=\"box head accent\" style=\"left:28px;top:236px;width:264px;height:20px\">");shortened(chosen_name,264,16);add("</div>"); }
      linkbox(24,284,128,56,"dismiss",L("Cancel","取消"),1,PLAIN);
      linkbox(168,284,128,56,"confirm",dialog==1?L("Disable","关闭"):L("Switch","切换"),!blocked(),dialog==1?DANGER:PRIMARY);
    } else if(dialog==2) {
      dialog_card(88,332);
      box(28,106,264,32,"title",L("Unsaved changes","有未保存的更改"));
      box(28,146,264,40,"wrap muted",L("Device routing choices have not been saved.","设备分流的选择尚未保存。"));
      linkbox(24,200,272,56,"saveback",L("Save and return","保存并返回"),!blocked(),PRIMARY);
      linkbox(24,268,272,56,"discard",L("Discard changes","放弃更改"),1,DANGER);
      linkbox(24,336,272,56,"dismiss",L("Keep editing","继续编辑"),1,PLAIN);
    } else {
      dialog_card(112,244);
      box(28,128,264,32,"title bad",L("Action failed","操作失败"));
      box(28,170,264,40,"wrap",notice);
      /* The agent's own message, when it gave one (English). */
      box(28,214,264,60,"wrap muted",failure_text[0]?failure_text:L("Reload status before trying again.","请先刷新状态再重试。"));
      /* WireGuard pages go back to WireGuard; the others reload where they are. */
      linkbox(24,284,272,56,"refresh",page==WG||page==PROFILES||page==DEVICES?L("Refresh and back","刷新并返回"):L("Refresh","刷新"),1,PRIMARY);
    }
  } else if (page == HOME_DASH) {
    render_home_dash();
  } else if (page == MENU) {
    /* Unified OS status bar + full-height 2x4 controls grid (Stock UI included as final option). */
    const int pages[] = {OVERVIEW,UPLINK,PROXY,WG,CLASH,ESIM,WIFI_PAGE,SIGNAL_PAGE,USB_PAGE,POWER_PAGE,BOOSTER_PAGE,TAILSCALE,PROFILES,DEVICES};
    const char *ids[] = {"overview","uplink","proxy","wireguard","clash","esim","wifi","signal","usb","power","booster","tailscale","profiles","devices"};
    int vis_idx[15], total_items = 0;
    for (int i = 0; i < 14; i++) if (visible_page(pages[i])) vis_idx[total_items++] = i;
    vis_idx[total_items++] = -1; /* Stock UI integrated cleanly as the final menu option */
    int total_slides = total_items > 8 ? 3 : 2;
    if (total_items <= 8) menu_slide = 0;

    render_status_bar(1);

    if (total_items <= 4) {
      for (int r = 0; r < total_items; r++) {
        int i = vis_idx[r];
        if (i < 0)
          nav_row(12, 54 + 92 * r, 296, 80, "stock", L("Stock UI", "原厂界面"), L("Exit DevUI", "退出 DevUI"), "", 1);
        else
          nav_row(12, 54 + 92 * r, 296, 80, ids[i], menu_title(pages[i], 0), menu_detail(pages[i]), "", 1);
      }
    } else {
      int start = menu_slide * 8;
      int show = total_items - start;
      if (show > 8) show = 8;
      for (int r = 0; r < show; r++) {
        int i = vis_idx[start + r];
        int x = 12 + (r % 2) * 152, y = 52 + (r / 2) * 95;
        if (i < 0) {
          add("<a id=\"stock\" href=\"act:stock\" class=\"box tile\" style=\"left:%dpx;top:%dpx;width:144px;height:86px\">", x, y);
          add("<div class=\"box chip sys\" style=\"left:12px;top:12px;width:32px;height:32px\">");
          ico("router", "ffffff", 6, 6, 20);
          add("</div>");
          ico("chev_r", "555f75", 118, 16, 16);
          add("<div class=\"box head\" style=\"left:12px;top:48px;width:120px;height:20px\">");
          shortened(L("Stock UI", "原厂界面"), 120, 15);
          add("</div><div class=\"box tiny muted\" style=\"left:12px;top:67px;width:120px;height:15px\">");
          shortened(L("Exit DevUI", "退出 DevUI"), 120, 12);
          add("</div></a>");
        } else {
          const char *scls = "muted";
          tile_state(pages[i], tmp, sizeof(tmp), &scls);
          int active = !strcmp(scls, "good");
          add("<a id=\"%s\" href=\"act:%s\" class=\"box tile%s\" style=\"left:%dpx;top:%dpx;width:144px;height:86px\">",
              ids[i], ids[i], active ? " on" : "", x, y);
          add("<div class=\"box chip %s\" style=\"left:12px;top:12px;width:32px;height:32px\">", chip_class(pages[i]));
          ico(tile_icon_name(pages[i]), "ffffff", 6, 6, 20);
          add("</div>");
          if (active) dot(122, 18, "#30d158");
          else ico("chev_r", "555f75", 118, 16, 16);
          add("<div class=\"box head\" style=\"left:12px;top:48px;width:120px;height:20px\">");
          shortened(menu_title(pages[i], 1), 120, 15);
          add("</div><div class=\"box tiny %s\" style=\"left:12px;top:67px;width:120px;height:15px\">", scls);
          shortened(tmp, 120, 12);
          add("</div></a>");
        }
      }
    }

    /* Minimal centered iOS page dots (no bulky footer bar) */
    render_page_dots_hit(total_items > 8 ? "mslide" : "gohome", 1 + menu_slide, total_slides);
  } else if(page==WG) {
    header("WireGuard");
    const char *scls=summary_class();
    add("<div class=\"box %s\" style=\"left:12px;top:62px;width:296px;height:90px\"></div>",hero_cls_for(scls,"hero-proxy"));
    mini_chip(24,76,36,data.enabled&&data.connected?"power":"proxy","shield");
    box(70,73,134,20,"head",L("WireGuard","WireGuard"));
    status_pill(204,72,92,scls,summary());
    if(!data.has)snprintf(tmp,sizeof(tmp),"%s",L("Import a config in OpenUI","请先在 OpenUI 中导入配置"));
    else if(data.enabled&&data.handshake)snprintf(tmp,sizeof(tmp),L("Last handshake: %llu s ago","上次握手：%llu 秒前"),(unsigned long long)time(NULL)>data.handshake?(unsigned long long)time(NULL)-data.handshake:0);
    else snprintf(tmp,sizeof(tmp),"%s",data.enabled?L("Waiting for the server","正在等待服务器响应"):L("Devices use normal internet","设备使用普通网络"));
    sbox(70,97,224,18,"small muted",tmp);
    sbox(24,126,272,18,"tiny faint",L("Internet access not verified","未验证互联网连通性"));
    amount(rx,sizeof(rx),data.rx);amount(tx,sizeof(tx),data.tx);
    traffic_duo(162,rx,tx);
    linkbox(12,240,296,52,"toggle",data.enabled?L("Disable WireGuard","关闭 WireGuard"):
            data.backend.has&&data.backend.active==BK_CLASH?L("Switch to WireGuard","切换到 WireGuard"):L("Enable WireGuard","开启 WireGuard"),
            !blocked()&&data.has,data.enabled?DANGER:PRIMARY);
    add("<div class=\"box card\" style=\"left:12px;top:304px;width:296px;height:112px\"></div>");
    grp_icon_row(12,306,296,53,"profiles","proxy","layers",L("Profile","当前配置"),active_profile(),"",reachable(PROFILES));
    grp_sep(360);
    snprintf(tmp,sizeof(tmp),L("%d / %d via WireGuard","%d / %d 台走隧道"),selected_count(),data.n);
    grp_icon_row(12,361,296,53,"devices","teal","users",L("Device routing","设备分流"),tmp,"",reachable(DEVICES));
    if(notice[0])box(16,432,292,20,"small bad",notice);
    else box(16,432,292,20,"small muted",data.all?L("New devices: WireGuard","新设备：走 WireGuard"):L("New devices: normal network","新设备：走普通网络"));
  } else if(page==PROFILES) {
    header(L("Saved profiles","已保存配置"));
    snprintf(tmp,sizeof(tmp),L("%d / 5 saved · tap to switch","已保存 %d / 5 个，点击切换"),data.np);
    box(16,64,292,20,"small muted",tmp);
    if(data.np>0) {
      add("<div class=\"box card\" style=\"left:12px;top:90px;width:296px;height:%dpx\"></div>",data.np*56+4);
      for(int i=0;i<data.np;i++) {
        char id[16];snprintf(id,sizeof(id),"p%d",i);
        int active=data.profiles[i].active,y=92+i*56;
        if(i>0)grp_sep(y);
        if(active)add("<div class=\"box grp-hi\" style=\"left:16px;top:%dpx;width:288px;height:48px\"></div>",y+4);
        add("<a id=\"%s\" href=\"act:%s\" class=\"box grp%s\" style=\"left:12px;top:%dpx;width:296px;height:55px\">",
            id,(active||!blocked())?id:"none",(active||!blocked())?"":" off",y);
        add("<div class=\"box head\" style=\"left:16px;top:17px;width:%dpx;height:20px\">",active?196:234);shortened(data.profiles[i].name,active?196:234,16);add("</div>");
        if(active)add("<div class=\"box badge\" style=\"right:14px;top:16px;width:54px;height:22px;line-height:22px\">%s</div>",L("Active","当前"));
        else chevron(55);
        add("</a>");
      }
    } else box(28,150,264,60,"wrap muted center",L("Import profiles in the OpenUI webpage first.","请先在 OpenUI 网页中导入配置。"));
    if(stale())box(16,416,292,40,"wrap bad",L("Status is stale. Controls are disabled.","状态已过期，控制已停用。"));
    else {
      box(16,416,292,20,"small muted",L("Switching keeps device routing.","切换配置不会改变设备分流。"));
      box(16,438,292,20,"small faint",L("Manage names and keys in OpenUI.","名称与密钥请在 OpenUI 中管理。"));
    }
  } else if(page==DEVICES) {
    header(L("Device routing","设备分流"));
    box(16,60,292,18,"small muted",draft.all?L("New devices: WireGuard","新设备：走 WireGuard"):L("New devices: normal network","新设备：走普通网络"));
    box(16,80,292,18,stale()?"small bad":"small faint",stale()?L("Status is stale; changes disabled.","状态已过期，无法修改。"):
        data.enabled?L("Checked: WireGuard. Others: direct.","勾选的走 WireGuard，其余直连。"):L("Changes take effect when WG is on.","WireGuard 开启后生效。"));
    int shown_dev=draft.n-offset;if(shown_dev>4)shown_dev=4;if(shown_dev<0)shown_dev=0;
    if(shown_dev>0) {
      add("<div class=\"box card\" style=\"left:12px;top:106px;width:296px;height:%dpx\"></div>",shown_dev*54+4);
      for(int i=0;i<shown_dev;i++) {
        struct row *r=&draft.rows[offset+i];
        int dup=!strcmp(r->name,"-");
        for(int j=0;j<draft.n;j++)if(j!=offset+i&&!strcmp(r->name,draft.rows[j].name))dup=1;
        int y=108+i*54;
        if(i>0)grp_sep(y);
        if(r->selected)add("<div class=\"box grp-hi\" style=\"left:16px;top:%dpx;width:288px;height:46px\"></div>",y+4);
        add("<a id=\"d%d\" href=\"act:d%d\" class=\"box grp\" style=\"left:12px;top:%dpx;width:296px;height:53px\">",i,i,y);
        add("<div class=\"box check%s\" style=\"left:14px;top:14px;width:24px;height:24px\">%s</div>",r->selected?" on":"",r->selected?"&#10003;":"");
        add("<div class=\"name\" style=\"left:50px;right:12px;top:7px\">");
        shortened(!strcmp(r->name,"-")?L("Unknown device","未知设备"):r->name,230,16);
        add("</div><div class=\"sub\" style=\"left:50px;right:12px;top:29px\"><span class=\"%s\">&#9679;</span> ",r->online?"good":"muted");
        snprintf(tmp,sizeof(tmp),"%s  %s%s%s",r->online?L("Online","在线"):L("Offline","离线"),strcmp(r->ip,"-")?r->ip:"",dup?"  ":"",dup?r->mac+9:"");
        escaped(tmp);add("</div></a>");
      }
    } else box(28,180,264,40,"wrap muted center",L("No devices found","未发现设备"));
    linkbox(12,340,100,48,"prev",L("‹ Prev","‹ 上页"),offset>0,PLAIN);
    linkbox(208,340,100,48,"next",L("Next ›","下页 ›"),offset+4<draft.n,PLAIN);
    snprintf(tmp,sizeof(tmp),"%d / %d",offset/4+1,draft.n?(draft.n+3)/4:1);box(112,354,96,20,"muted center",tmp);
    linkbox(12,404,142,52,"back",L("Cancel","取消"),1,PLAIN);
    linkbox(166,404,142,52,"save",pending?L("Applying","正在应用"):L("Save","保存"),dirty&&!blocked(),PRIMARY);
  } else if(page==OVERVIEW) {
    header(L("Overview","概览"));
    /* Luminous Apple Watch Battery + 3-column KPI Hero card (y=60..202) + grouped switches (y=212..456). */
    int pct=data.battery<0?0:data.battery>100?100:data.battery;
    int chg=data.battery>=0&&data.charging==1;
    int low=data.battery>=0&&pct<=20&&!chg;
    add("<div class=\"box %s\" style=\"left:12px;top:60px;width:296px;height:142px\"></div>",low?"hero-bad":"hero-good");
    mini_chip(24,72,36,low?"bad":"power","battery");
    if(data.battery<0)snprintf(tmp,sizeof(tmp),"--%%");else snprintf(tmp,sizeof(tmp),"%d%%",pct);
    box(70,71,116,36,"big",tmp);
    status_pill(194,70,100,data.charging>=1?"good":low?"bad":"muted",
        data.charging==1?L("⚡Charging","⚡充电中"):data.charging==2?L("⚡Full","⚡已充满"):L("Battery","电池"));
    if(data.temperature!=-999)snprintf(tmp,sizeof(tmp),"%.1f °C",data.temperature/10.0);
    else snprintf(tmp,sizeof(tmp),"-- °C");
    box(194,95,100,18,"small muted right",tmp);
    /* Animated horizontal battery fill bar (preserves charging-climb frame test). */
    rect(24,119,272,7,"bar-track",NULL);
    int climb=chg&&pct<100?272*(pct+(100-pct)*charge_frame/(CHARGE_FRAMES-1))/100:0;
    if(climb>272*pct/100)
      add("<div class=\"box\" style=\"left:24px;top:119px;width:%dpx;height:7px;background:#2f8a55;border-radius:99px\"></div>",climb);
    if(data.battery>=0&&pct>0) {
      if(low)add("<div class=\"box\" style=\"left:24px;top:119px;width:%dpx;height:7px;background:#f06a6a;border-radius:99px\"></div>",272*pct/100);
      else rect(24,119,272*pct/100,7,"fill-good",NULL);
    }
    rect(24,137,272,1,"sep",NULL);
    /* 3-column horizontal KPI strip matching HOME_DASH DNA */
    box(16,145,96,16,"tiny muted center",L("Uptime","运行时间"));
    if(data.uptime>=86400)snprintf(tmp,sizeof(tmp),"%llud %lluh",data.uptime/86400,data.uptime/3600%24);
    else snprintf(tmp,sizeof(tmp),"%lluh %llum",data.uptime/3600,data.uptime/60%60);
    sbox(16,164,96,20,"head center",tmp);
    rect(114,150,1,34,"kpi-sep",NULL);
    box(116,145,88,16,"tiny muted center","CPU");
    snprintf(tmp,sizeof(tmp),"%.1f%%",data.cpu);
    sbox(116,164,88,20,"head center",tmp);
    rect(206,150,1,34,"kpi-sep",NULL);
    box(208,145,96,16,"tiny muted center",L("Memory","内存"));
    if(data.memory>=0)snprintf(tmp,sizeof(tmp),"%.1f%%",data.memory);else strcpy(tmp,"--");
    sbox(208,164,96,20,"head center",tmp);
    add("<div class=\"box card\" style=\"left:12px;top:212px;width:296px;height:244px\"></div>");
    usb_lan_row(214);
    for(int row=0;row<4;row++){
      int ry=263+row*48;
      grp_sep(ry);
      admin_row(row,ry);
    }
    const char *status=!admin_fresh()||stale()?L("Service status unavailable / stale","服务状态不可用或已过期"):
      pending||data.admin.busy?L("Applying service change…","正在应用服务更改…"):
      !data.admin.adb_exposed?L("ADB USB not exposed · no USB switch","ADB USB 未暴露 · 不切换 USB"):
      L("Boot toggles affect next boot only","自启开关仅影响下次启动");
    add("<div class=\"box small %s\" style=\"left:16px;top:460px;width:292px;height:18px\">",!admin_fresh()||stale()?"bad":"faint");shortened(status,292,13);add("</div>");
  }
  else if(page==PROXY) render_proxy();
  else if(page==CLASH) render_clash();
  else if(page==NODES) render_nodes();
  else if(page==GROUP) render_group();
  else if(page==SUBS) render_subs();
  else if(page==CORE) render_core();
  else if(page==DIAG) render_diag();
  else if(page==CFOPT) render_cfopt();
  else if(page==TAILSCALE) render_tailscale();
  else if(page==ESIM) render_esim();
  else if(page==UPLINK) render_uplink();
  else if(page==WIFI_PAGE) render_wifi();
  else if(page==SIGNAL_PAGE) render_signal();
  else if(page==IMEI_PAGE) render_imei();
  else if(page==USB_PAGE) render_usb();
  else if(page==POWER_PAGE) render_power();
  else if(page==BOOSTER_PAGE) render_booster();
  add("</body></html>");
}
/* The last HTML draw, plus a keyboard-only structural cache. No credential is cached:
 * the scaffold contains anchors/labels, while value/count live only in editor + pixels. */
static char drawn_html[sizeof html];
static int drawn_valid;
static struct {
  int valid,key,mode,show,zh;
  unsigned long long epoch,revision;
} relay_keyboard_cache;
/* Non-secret work counters for preview tests and the native synthetic benchmark. */
static unsigned long long relay_keyboard_scaffold_draws,relay_keyboard_dynamic_draws;
static int relay_keyboard_active(void) {
  return !pin_locked&&page==UPLINK&&relay_view==RV_KEYBOARD&&relay_edit.active&&!dialog;
}
static int relay_keyboard_same_scaffold(void) {
  return relay_keyboard_cache.valid&&relay_keyboard_cache.epoch==relay_key_epoch&&
    relay_keyboard_cache.key==relay_edit.key&&relay_keyboard_cache.mode==relay_edit.keymode&&
    relay_keyboard_cache.show==relay_edit.show&&relay_keyboard_cache.zh==settings_zh;
}
static void copy_pixels(struct drm_buf *b) {
  for(int y=0;y<H;y++)memcpy((uint8_t*)b->map+y*b->pitch,pixels+y*W,W*2);
}
static void draw_html(struct drm_buf *b) {
  static int initialized;
  if (!initialized) {
    html_view_init(pixels,W,H,W,0,NULL);
    initialized=1;
  }
  /* Any full render replaces the hit document and clears the logical pixels. */
  relay_keyboard_cache.valid=0;drawn_valid=0;
  int ok=html_view_render_to(pixels,html)>=0;
  if (!pin_locked && !dialog && data.chart.n >= 2) {
    if (page == HOME_DASH) {
      html_view_target_begin(pixels, 0);
      html_view_sparkline(24, 152, 272, 72, data.chart.down, data.chart.up, data.chart.n);
      html_view_target_end();
    } else if (page == SIGNAL_PAGE) {
      html_view_target_begin(pixels, 0);
      html_view_sparkline(24, 214, 272, 58, data.chart.down, data.chart.up, data.chart.n);
      html_view_target_end();
    }
  }
  if(relay_keyboard_active()) {
    relay_keyboard_paint(pixels);relay_keyboard_scaffold_draws++;
    relay_keyboard_cache.valid=ok;relay_keyboard_cache.epoch=relay_key_epoch;
    relay_keyboard_cache.key=relay_edit.key;relay_keyboard_cache.mode=relay_edit.keymode;
    relay_keyboard_cache.show=relay_edit.show;relay_keyboard_cache.zh=settings_zh;
    relay_keyboard_cache.revision=relay_key_revision;
  }
  copy_pixels(b);
}
static void render(struct drm_buf *b) {
  build_html();
  draw_html(b);
}
/* -1: needs a full scaffold; 0: unchanged; 1: text repainted. This runs BEFORE
 * build_html, avoiding repeated CSS/HTML parsing, layout and static glyph work. */
static int relay_keyboard_render_cached(struct drm_buf *b,int force) {
  if(!relay_keyboard_active()||force||!relay_keyboard_same_scaffold())return -1;
  if(relay_keyboard_cache.revision==relay_key_revision)return 0;
  relay_keyboard_paint(pixels);copy_pixels(b);
  relay_keyboard_cache.revision=relay_key_revision;relay_keyboard_dynamic_draws++;
  return 1;
}
static unsigned long long drawn_chart_sig;
static unsigned long long chart_sig(void) {
  unsigned long long h = 1469598103934665603ULL ^ (unsigned long long)data.chart.n;
  for (int i = 0; i < data.chart.n && i < CHART_POINTS; i++) {
    h = (h ^ data.chart.down[i]) * 1099511628211ULL;
    h = (h ^ data.chart.up[i]) * 1099511628211ULL;
  }
  return h;
}
/* Equal HTML skips ordinary pages. Keyboard edit revision, not its static HTML,
 * controls text repaint; structural changes, forced frames, dialogs, and chart updates rebuild. */
static int render_changed(struct drm_buf *b, int force) {
  int keyboard=relay_keyboard_render_cached(b,force);
  if(keyboard>=0)return keyboard;
  build_html();
  int has_chart = !pin_locked && !dialog && (page == HOME_DASH || page == SIGNAL_PAGE);
  unsigned long long csig = has_chart ? chart_sig() : 0;
  if (!force && !relay_keyboard_active() && drawn_valid && !strcmp(html,drawn_html) &&
      (!has_chart || csig == drawn_chart_sig)) return 0;
  draw_html(b);
  relay_wipe(drawn_html,sizeof(drawn_html));memcpy(drawn_html,html,html_used+1);
  drawn_chart_sig = csig;
  drawn_valid=1;
  return 1;
}
