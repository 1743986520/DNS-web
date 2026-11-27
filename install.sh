#!/bin/sh
# DNS 攔截面板 — 多系統安裝(Ubuntu/Debian 優先)
# 用法:
#   sh install.sh              # 自動模式:有 root+nftables → 原生安裝;否則 → Docker 模式
#   sh install.sh --native     # 強制原生(systemd/OpenRC + nsd + nftables)
#   sh install.sh --docker     # 強制 Docker 模式(任何有 Docker 的系統)
set -eu

# 某些環境的 sudo secure_path 不含 sbin(rc-update/rc-service/nft 會 not found)
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

MODE=""
case "${1:-}" in
  --native) MODE="native" ;;
  --docker) MODE="docker" ;;
  "") MODE="auto" ;;
  *) echo "用法: sh install.sh [--native|--docker]" >&2; exit 1 ;;
esac

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
[ -f "$HERE/panel.py" ] || { echo "找不到 panel.py" >&2; exit 1; }

# ---------- 偵測 ----------
IS_ROOT=false; [ "$(id -u)" -eq 0 ] && IS_ROOT=true
HAS_DOCKER=false; command -v docker >/dev/null 2>&1 && HAS_DOCKER=true

# 套件管理器:先按 /etc/os-release 的 ID 選「原生」套管(避免殘留的外來 apt/dnf 搶答),
# 認不出發行版才退回 command -v 探測鏈。Ubuntu/Debian(apt)優先。
PKG=""
DISTRO_ID=""
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  DISTRO_ID="${ID:-}"
fi
case "$DISTRO_ID" in
  ubuntu|debian|linuxmint|pop|raspbian|kali) PKG="apt" ;;
  rocky|rhel|centos|almalinux|fedora|ol|amzn) PKG="dnf" ;;
  alpine) PKG="apk" ;;
  arch|manjaro|endeavouros|omarchy|archarm) PKG="pacman" ;;
  opensuse*|suse|sles) PKG="zypper" ;;
  *)
    command -v apt-get >/dev/null 2>&1 && PKG="apt"
    [ -z "$PKG" ] && command -v dnf >/dev/null 2>&1 && PKG="dnf"
    [ -z "$PKG" ] && command -v yum >/dev/null 2>&1 && PKG="yum"
    [ -z "$PKG" ] && command -v apk >/dev/null 2>&1 && PKG="apk"
    [ -z "$PKG" ] && command -v pacman >/dev/null 2>&1 && PKG="pacman"
    [ -z "$PKG" ] && command -v zypper >/dev/null 2>&1 && PKG="zypper"
    ;;
esac

DISTRO="未知發行版"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  DISTRO="${PRETTY_NAME:-${NAME:-$ID}}"
fi

echo "==> 環境: $DISTRO | root=$IS_ROOT pkg=${PKG:-none} docker=$HAS_DOCKER"

if [ "$MODE" = "auto" ]; then
  # root 一律走原生(nftables 由本腳本安裝;核心不支援時有探測警告,面板仍可用)。
  # 非 root 但有 docker 才退回 Docker 模式。
  if $IS_ROOT; then MODE="native"
  elif $HAS_DOCKER; then MODE="docker"
  else echo "非 root 且無 docker,無法安裝" >&2; exit 1
  fi
fi
echo "==> 安裝模式: $MODE"

INITIAL_PASSWORD=""
RCBK=/opt/dnspanel/resolv.conf.pre-dnspanel
NSDBK=/etc/nsd/nsd.conf.pre-dnspanel

# ---------- Docker 模式(先處理,不依賴 root) ----------
if [ "$MODE" = "docker" ]; then
  $HAS_DOCKER || { echo "無 docker" >&2; exit 1; }
  # 預生成 nsd 配置與目錄(compose 掛載點必須先存在,否則 docker 會建出目錄擋位)
  mkdir -p "$HERE/data/nsd/zones"
  # nsd 首次啟動前 include 檔必須存在(空檔即可;面板新增 zone 後會寫入)
  [ -f "$HERE/data/nsd/dnspanel-zones.inc" ] || : > "$HERE/data/nsd/dnspanel-zones.inc"
  # 失敗的 compose up 會把單檔掛載點建成目錄 → 清掉後重生成
  [ -d "$HERE/data/nsd/nsd.conf" ] && rmdir "$HERE/data/nsd/nsd.conf" 2>/dev/null \
    || rm -rf "$HERE/data/nsd/nsd.conf" 2>/dev/null || true
  if [ ! -f "$HERE/data/nsd/nsd.conf" ]; then
    cat > "$HERE/data/nsd/nsd.conf" <<'CONF'
server:
    username: nsd
    database: ""
    zonesdir: "/etc/nsd/zones"
    pidfile: "/tmp/nsd.pid"
    ip-address: 0.0.0.0@5354
    verbosity: 1

include: "/etc/nsd/dnspanel-zones.inc"
CONF
  fi
  (cd "$HERE" && docker compose up -d --build)
  INITIAL_PASSWORD=$(docker compose -f "$HERE/docker-compose.yml" logs dnspanel 2>/dev/null | grep -oE "初始密碼：[A-Za-z0-9]+" | sed -E 's/.*：//' | head -1 || true)
  echo ""
  echo "=== Docker 模式安裝完成 ==="
  echo "面板:   http://127.0.0.1:9553"
  [ -n "$INITIAL_PASSWORD" ] && echo "初始密碼: $INITIAL_PASSWORD"
  echo "(Docker 模式不含宿主機 nft 攔截;Linux 可重跑 sh install.sh --native 加裝)"
  exit 0
fi

# ---------- 原生模式(需要 root) ----------
$IS_ROOT || { echo "原生模式需要 root" >&2; exit 1; }

echo "==> 安裝依賴 (python3/nsd/nftables/dig/curl)"
case "$PKG" in
  apt)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq python3 nsd nftables dnsutils curl openssl
    ;;
  dnf|yum)
    "$PKG" install -y -q epel-release 2>/dev/null || true   # nsd 在 EPEL(RHEL/CentOS)
    "$PKG" install -y -q python3 nsd nftables bind-utils curl openssl
    ;;
  apk)
    apk add --no-cache python3 nsd nsd-openrc nftables nftables-openrc bind-tools curl openssl \
      || (sed -i 's/^https/http/' /etc/apk/repositories && apk add --no-cache python3 nsd nsd-openrc nftables nftables-openrc bind-tools curl openssl)
    ;;
  pacman)
    pacman -Sy --noconfirm --needed python nsd nftables bind curl openssl
    ;;
  zypper)
    zypper --non-interactive install python3 nsd nftables bind-utils curl openssl
    ;;
  *)
    echo "未識別的發行版:請手動安裝 python3 nsd nftables dig curl 後重跑" >&2
    exit 1
    ;;
esac

# 核心能力探測:inet 語義表(CentOS 7 等舊核心不支援)
if ! nft add table inet dnspanel_probe 2>/dev/null; then
  echo "⚠ 核心 nftables 不可用(inet 表建立失敗,常見於 CentOS 7 等舊核心)" >&2
  echo "  面板與自訂 zone 仍可用,但「啟用攔截」會失敗。" >&2
else
  nft delete table inet dnspanel_probe 2>/dev/null || true
fi

mkdir -p /opt/dnspanel /etc/nsd/zones /var/log/dnspanel
chmod 700 /opt/dnspanel
cp "$HERE/panel.py" /opt/dnspanel/panel.py
chmod 700 /opt/dnspanel/panel.py

# ---------- nsd.conf:面板統一接管(跨發行版一致) ----------
# 不與各發行版自帶的 nsd.conf 纏鬥:統一寫入最小安全配置(僅聽 127.0.0.1@5354,
# 不占 53 埠 → 不與面板 DNSPANEL_PORT53 直聽衝突)。既有設定自動備份,uninstall 還原。
if [ -f /etc/nsd/nsd.conf ] && grep -q "dnspanel-zones.inc" /etc/nsd/nsd.conf 2>/dev/null; then
  echo "==> 偵測到既有 dnspanel nsd.conf,保留不動"
elif [ -f /etc/nsd/nsd.conf ]; then
  cp /etc/nsd/nsd.conf "$NSDBK"
  echo "==> 已備份原有 nsd.conf → $NSDBK"
  cat > /etc/nsd/nsd.conf <<'CONF'
server:
    username: nsd
    database: ""
    zonesdir: "/etc/nsd/zones"
    logfile: "/var/log/nsd.log"
    pidfile: "/run/nsd/nsd.pid"
    ip-address: 127.0.0.1@5354
    verbosity: 1
CONF
else
  cat > /etc/nsd/nsd.conf <<'CONF'
server:
    username: nsd
    database: ""
    zonesdir: "/etc/nsd/zones"
    logfile: "/var/log/nsd.log"
    pidfile: "/run/nsd/nsd.pid"
    ip-address: 127.0.0.1@5354
    verbosity: 1
CONF
fi
grep -q "dnspanel-zones.inc" /etc/nsd/nsd.conf 2>/dev/null || \
  printf '\ninclude: "/etc/nsd/dnspanel-zones.inc"\n' >> /etc/nsd/nsd.conf
touch /var/log/nsd.log && chown nsd:nsd /var/log/nsd.log 2>/dev/null || true
mkdir -p /run/nsd

# 示例 zone(冪等)
if [ ! -f /etc/nsd/zones/demo.test.zone ]; then
  cat > /etc/nsd/zones/demo.test.zone <<'ZONE'
$ORIGIN demo.test.
$TTL 300
@ IN SOA ns1.demo.test. hostmaster.demo.test. 1 3600 600 604800 300
@ IN NS ns1.demo.test.
ns1 IN A 127.0.0.1
@ IN A 192.0.2.42
ZONE
fi

# 重建 include:掃描 zone 目錄為每個 .zone 生成 zone 區塊(自癒;之後由面板維護此檔)。
# 必須在 zone 檔就位「之後」執行 — 全新安裝才會把 demo.test 註冊進 nsd。
: > /etc/nsd/dnspanel-zones.inc
for zf in /etc/nsd/zones/*.zone; do
  [ -f "$zf" ] || continue
  zn=$(basename "$zf" .zone)
  printf 'zone:\n    name: "%s"\n    zonefile: "%s"\n' "$zn" "$zf" >> /etc/nsd/dnspanel-zones.inc
done

nsd-checkconf /etc/nsd/nsd.conf
nsd-checkzone demo.test /etc/nsd/zones/demo.test.zone

# 初始密碼:必須在服務啟動「前」生成 — 服務一啟動就會建 config.json,之後 --init 不再印
INITIAL_PASSWORD=$(python3 "$HERE/panel.py" --init 2>/dev/null || true)

# ---------- resolv.conf 適配(按各系統的解析管理器分別處理) ----------
# 攔截本身靠 nft output 鏈,不依賴 resolv.conf 內容(任何上游查詢都會被攔);
# 這裡把系統解析指向 127.0.0.1 是為了:自訂 zone 快速路徑 + 攔截關閉時仍可解析
# (面板同時直聽 127.0.0.1:53,DNSPANEL_PORT53=1)。原檔一律先備份,uninstall 還原。
if [ ! -f "$RCBK" ]; then
  cp -L /etc/resolv.conf "$RCBK" 2>/dev/null || true
  echo "==> 已備份原 resolv.conf → $RCBK"
fi
write_static_resolv() {
  rm -f /etc/resolv.conf
  { grep -E '^(search|domain)' "$RCBK" 2>/dev/null || true
    printf '# managed by dnspanel — 還原: cp %s /etc/resolv.conf\n' "$RCBK"
    printf 'nameserver 127.0.0.1\noptions timeout:2 attempts:2\n'
  } > /etc/resolv.conf
}
if command -v resolvconf >/dev/null 2>&1 && [ -f /etc/resolvconf.conf ]; then
  # openresolv(Alpine/Gentoo/Artix 等)
  if grep -q '^name_servers=' /etc/resolvconf.conf 2>/dev/null; then
    sed -i 's/^name_servers=.*/name_servers=127.0.0.1/' /etc/resolvconf.conf
  else
    printf 'name_servers=127.0.0.1\n' >> /etc/resolvconf.conf
  fi
  resolvconf -u 2>/dev/null || true
  echo "==> openresolv 接管 → nameserver 127.0.0.1(/etc/resolvconf.conf)"
elif command -v resolvconf >/dev/null 2>&1 && [ -d /etc/resolvconf/resolv.conf.d ]; then
  # 傳統 resolvconf(Debian resolvconf 套件):寫入 head,確保 127.0.0.1 排最前
  grep -q 'dnspanel' /etc/resolvconf/resolv.conf.d/head 2>/dev/null || \
    printf '\n# added by dnspanel\nnameserver 127.0.0.1\n' >> /etc/resolvconf/resolv.conf.d/head
  resolvconf -u 2>/dev/null || true
  echo "==> resolvconf 接管 → nameserver 127.0.0.1(resolv.conf.d/head)"
else
  if [ -d /run/systemd/resolve ] && command -v resolvectl >/dev/null 2>&1; then
    echo "==> systemd-resolved 場景:/etc/resolv.conf 軟鏈改為靜態檔"
  fi
  command -v nmcli >/dev/null 2>&1 && nmcli -t -f STATE general status 2>/dev/null | grep -q '^connected' && {
    # NetworkManager 管理(桌面 Ubuntu/Debian):阻止其改寫 resolv.conf
    mkdir -p /etc/NetworkManager/conf.d
    printf '[main]\ndns=none\n' > /etc/NetworkManager/conf.d/dnspanel.conf
    echo "==> NetworkManager 場景:已停用其 resolv.conf 改寫(conf.d/dnspanel.conf)"
  }
  write_static_resolv
  echo "==> /etc/resolv.conf → nameserver 127.0.0.1"
fi

# ---------- 服務單元 ----------
# 以發行版決定 init 系統(OpenRC 發行版可能殘留 systemctl 二進位,誤入 systemd 分支會炸);
# 認不出再按 systemctl / rc-service 探測。
INIT_SYSTEM=""
case "$DISTRO_ID" in
  alpine|gentoo|artix|void) INIT_SYSTEM="openrc" ;;
  *)
    if command -v systemctl >/dev/null 2>&1; then INIT_SYSTEM="systemd"
    elif command -v rc-service >/dev/null 2>&1; then INIT_SYSTEM="openrc"
    fi
    ;;
esac
if [ "$INIT_SYSTEM" = "systemd" ]; then
  cat > /etc/systemd/system/dnspanel.service <<'UNIT'
[Unit]
Description=DNS Hijack Panel
After=network.target nsd.service
Wants=nsd.service

[Service]
Type=simple
# port 53 loopback 直聽:攔截未啟用/面板重啟期間,resolv.conf=127.0.0.1 仍可解析。
# 容器網段需直查面板時,可另加 Environment=DNSPANEL_EXTRA_UDP=172.17.0.1
Environment=DNSPANEL_PORT53=1
RuntimeDirectory=nsd
ExecStart=/usr/bin/env python3 /opt/dnspanel/panel.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  # 個別守護:單一服務 enable/restart 失敗不拖垮整體安裝
  systemctl enable nsd 2>/dev/null || true
  systemctl enable dnspanel 2>/dev/null || true
  systemctl restart nsd || true
  systemctl restart dnspanel
elif [ "$INIT_SYSTEM" = "openrc" ]; then
  cat > /etc/init.d/dnspanel <<'OPENRC'
#!/sbin/openrc-run
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
DNSPANEL_PORT53=1
export DNSPANEL_PORT53
supervisor=supervise-daemon
command="/usr/bin/python3"
command_args="/opt/dnspanel/panel.py"
respawn_delay=5
respawn_max=0
depend() {
    need net
    after nsd firewall
}
start_pre() {
    mkdir -p /run/nsd
}
OPENRC
  chmod 755 /etc/init.d/dnspanel
  rc-update add nsd default 2>/dev/null || true
  rc-update add dnspanel default
  rc-service nsd restart 2>/dev/null || rc-service nsd start
  rc-service dnspanel restart 2>/dev/null || rc-service dnspanel start
else
  echo "無 systemd/OpenRC,請手動啟動: python3 /opt/dnspanel/panel.py" >&2
fi

# ---------- 自測 ----------
i=0; while ! dig @127.0.0.1 -p 5354 demo.test SOA +short +time=1 +tries=1 2>/dev/null | grep -q .; do
  i=$((i+1)); [ $i -ge 15 ] && { echo "nsd 自測失敗" >&2; break; }; sleep 1
done
i=0; while ! dig @127.0.0.1 -p 5353 demo.test A +short +time=1 +tries=1 2>/dev/null | grep -q .; do
  i=$((i+1)); [ $i -ge 15 ] && { echo "proxy 自測失敗" >&2; break; }; sleep 1
done
i=0; while ! dig @127.0.0.1 demo.test A +short +time=1 +tries=1 2>/dev/null | grep -q .; do
  i=$((i+1)); [ $i -ge 15 ] && { echo "port 53 直聽自測失敗(可能有其他服務占用)" >&2; break; }; sleep 1
done

echo ""
echo "=== 原生模式安裝完成($DISTRO)==="
echo "面板:   http://127.0.0.1:9553 (SSH 隧道: ssh -L 19553:127.0.0.1:9553 root@本機)"
echo "proxy:  127.0.0.1:5353(攔截啟用後全系統 53 埠流量自動匯入)"
echo "直聽:   127.0.0.1:53(攔截未啟用時 resolv.conf 也能解析)"
[ -n "$INITIAL_PASSWORD" ] && printf '%s\n' "$INITIAL_PASSWORD" || echo "(沿用既有密碼)"
echo "攔截未啟用 — 登入面板按「啟用攔截」"
