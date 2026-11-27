# DNS 攔截面板通用版 — 面板+proxy 容器
FROM python:3.12-alpine

# docker-cli:經 docker.sock 重啟 nsd 容器;nsd 套件:提供 nsd-checkzone/nsd-checkconf(zone 校驗)
RUN apk add --no-cache bind-tools curl docker-cli nsd \
    || (sed -i 's/^https/http/' /etc/apk/repositories && apk add --no-cache bind-tools curl docker-cli nsd)

WORKDIR /app
COPY panel.py /app/panel.py
RUN chmod 700 /app/panel.py

# 資料與 zone 目錄由掛載卷提供;DNSPANEL_NSD=/etc/nsd 與 nsd 容器同路徑,
# 讓 nsd-checkconf/nsd-checkzone 直接驗證同一份 nsd.conf + include + zones
ENV DNSPANEL_HOME=/data \
    DNSPANEL_NSD=/etc/nsd \
    DNSPANEL_NSD_ADDR=nsd:5354 \
    DNSPANEL_LOGDIR=/data/log \
    DNSPANEL_DRYRUN=0

EXPOSE 9553 5353
HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
    CMD dig @127.0.0.1 -p 5353 ns1.healthcheck.panel +time=2 +tries=1 >/dev/null || exit 1

# --listen 0.0.0.0:容器模式必須綁所有介面,否則 docker publish 轉發不到(容器內 127.0.0.1 收不到外部流量)
CMD ["python3", "/app/panel.py", "--listen", "0.0.0.0"]
