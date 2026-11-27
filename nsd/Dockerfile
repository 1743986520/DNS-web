# NSD 權威 DNS — 自建映像(不依賴第三方 registry)
FROM alpine:3.21
# https 不通時(受限網路/warp MTU)降級 http;apk 本身有簽章驗證,完整性不受影響
RUN apk add --no-cache nsd \
    || (sed -i 's/^https/http/' /etc/apk/repositories && apk add --no-cache nsd)
EXPOSE 5354
CMD ["nsd", "-d", "-c", "/etc/nsd/nsd.conf"]
