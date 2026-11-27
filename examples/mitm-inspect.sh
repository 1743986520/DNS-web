#!/bin/bash
# 沙箱 MITM 檢視環境:mitmweb 透明模式 + CA 全機信任 + nft 443 重導向
set -eu
export PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

echo "==> 安裝 mitmproxy + nftables"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq mitmproxy nftables >/dev/null

echo "==> 建立專用使用者 mitm(代理自身出站流量不被重導向,避免迴圈)"
id -u mitm >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin mitm

echo "==> 生成 CA + 啟動 mitmweb(transparent, 8080 代理 / 8081 Web UI)"
mkdir -p /opt/mitm && chown mitm:mitm /opt/mitm
cat > /etc/systemd/system/mitmweb.service <<'UNIT'
[Unit]
Description=mitmweb transparent TLS inspector
After=network.target

[Service]
Type=simple
User=mitm
ExecStart=/usr/bin/mitmweb --mode transparent --listen-host 0.0.0.0 --listen-port 8080 --set web_host=0.0.0.0 --set web_port=8081 --set confdir=/opt/mitm --set termlog_verbosity=info
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now mitmweb 2>/dev/null || systemctl restart mitmweb
sleep 4

echo "==> CA 裝進全機信任庫(update-ca-certificates)"
cp /opt/mitm/mitmproxy-ca-cert.pem /usr/local/share/ca-certificates/mitmproxy-ca.crt
update-ca-certificates >/dev/null 2>&1 && echo "CA-TRUSTED"

echo "==> nft 443 透明重導向(排除 mitm 使用者自身)"
nft list table inet mitmhijack 2>/dev/null && nft delete table inet mitmhijack || true
nft -f - <<'NFT'
table inet mitmhijack {
    chain out443 {
        type nat hook output priority dstnat; policy accept;
        skuid != "mitm" meta l4proto tcp th dport 443 redirect to :8080
    }
}
NFT
echo NFT-OK

echo "==> 自測:透明攔截(無代理環境變數,直接 https)"
curl -s --max-time 10 https://example.com | head -1
echo "==> 自測:mitmweb API 看解密流"
curl -s --max-time 5 http://127.0.0.1:8081/flows | head -c 400
echo ""
echo SETUP-DONE
