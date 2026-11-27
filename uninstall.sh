#!/bin/sh
# DNS 攔截面板 — 通用移除腳本(自動備份資料、還原系統配置)
set -eu
[ "$(id -u)" -eq 0 ] || { echo "請以 root 執行" >&2; exit 1; }

RCBK=/opt/dnspanel/resolv.conf.pre-dnspanel
NSDBK=/etc/nsd/nsd.conf.pre-dnspanel

# 1) 移除攔截表
nft delete table inet dnshijack 2>/dev/null || true

# 2) 還原 resolv.conf(依安裝時的管理器分別清理)
if [ -f "$RCBK" ]; then
  if command -v resolvconf >/dev/null 2>&1 && [ -f /etc/resolvconf.conf ]; then
    # openresolv:移除 name_servers 行後重建
    sed -i '/^name_servers=/d' /etc/resolvconf.conf 2>/dev/null || true
    resolvconf -u 2>/dev/null || cp "$RCBK" /etc/resolv.conf
  elif command -v resolvconf >/dev/null 2>&1 && [ -d /etc/resolvconf/resolv.conf.d ]; then
    # 傳統 resolvconf:移除 head 中的 dnspanel 行
    sed -i '/added by dnspanel/d; /dnspanel/d' /etc/resolvconf/resolv.conf.d/head 2>/dev/null || true
    resolvconf -u 2>/dev/null || cp "$RCBK" /etc/resolv.conf
  else
    # systemd-resolved / NetworkManager / 靜態:直接還原備份檔
    cp "$RCBK" /etc/resolv.conf
    # 若原本是指向 systemd-resolved stub 的軟鏈,恢復軟鏈
    if [ -f /run/systemd/resolve/stub-resolv.conf ]; then
      ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
    fi
  fi
  rm -f /etc/NetworkManager/conf.d/dnspanel.conf
  echo "==> resolv.conf 已還原"
fi

# 3) 停止並移除服務
if command -v systemctl >/dev/null 2>&1; then
  systemctl stop dnspanel 2>/dev/null || true
  systemctl disable dnspanel 2>/dev/null || true
  rm -f /etc/systemd/system/dnspanel.service
  systemctl daemon-reload
fi
if command -v rc-service >/dev/null 2>&1; then
  rc-service dnspanel stop 2>/dev/null || true
  rc-update del dnspanel default 2>/dev/null || true
  rm -f /etc/init.d/dnspanel
fi

# 4) Docker 模式殘留
if command -v docker >/dev/null 2>&1 && [ -f "$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/docker-compose.yml" ]; then
  (cd "$(dirname -- "$0")" && docker compose down 2>/dev/null) || true
fi

# 5) 備份並清理資料
if [ -d /opt/dnspanel ]; then
  backup="/root/dnspanel-backup-$(date +%Y%m%d-%H%M%S).tar.gz"
  tar -czf "$backup" -C /opt dnspanel 2>/dev/null || true
  echo "已備份: $backup"
  rm -rf /opt/dnspanel
fi
[ -d /var/log/dnspanel ] && rm -rf /var/log/dnspanel

# 6) nsd:還原安裝前的 nsd.conf;無備份則僅移除面板追加的 include
if [ -f "$NSDBK" ]; then
  cp "$NSDBK" /etc/nsd/nsd.conf
  rm -f /etc/nsd/dnspanel-zones.inc
  echo "==> nsd.conf 已還原為安裝前版本"
elif [ -f /etc/nsd/nsd.conf ]; then
  sed -i '/dnspanel-zones.inc/d' /etc/nsd/nsd.conf
  rm -f /etc/nsd/dnspanel-zones.inc
fi
command -v rc-service >/dev/null 2>&1 && rc-service nsd restart 2>/dev/null || true
command -v systemctl >/dev/null 2>&1 && systemctl restart nsd 2>/dev/null || true

echo "已移除面板;nft 攔截表已刪;nsd/resolv.conf 已還原。"
