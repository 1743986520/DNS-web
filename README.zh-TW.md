# DNS-web

[English](README.md) | **繁體中文** | [简体中文](README.zh-CN.md)

透明 DNS 攔截面板：攔截整台 Linux 機器（含容器）的明文 DNS，自訂域名由內建 NSD 權威回答，
其餘轉發上游 —— 附密碼保護的 Web 管理面板、回應快取與多發行版安裝器。

> 這是一套供**你自己控制**的機器使用的網路管理工具（企業 DNS 過濾、實驗室／滲透測試基礎設施、
> 家用網路去廣告、DNS 行為測試）。完整部署細節見 [README.txt](README.txt)。

## 功能特性

- **透明攔截** —— nftables 重導向 53 埠（IPv4 + IPv6）到本機代理，客戶端零設定。
- **權威區域** —— 內建 NSD 直接回答自訂域名（`A/AAAA/TXT/CNAME/NS/MX`、SOA 編輯、原始記錄），
  修改即時生效。
- **快速轉發** —— TTL 感知的回應快取（singleflight 合併並發查詢）、上游並行競速（最快者勝）、
  zone 檔 mtime 快取。
- **Web 面板** —— 深色介面、即時查詢日誌頁、局部刷新儀表板、快取統計、密碼與會話管理
  （PBKDF2-310k、CSRF、登入限速）。
- **自修復** —— 攔截狀態會被記住：啟用後面板重啟、健康自修復都會自動恢復攔截（不需手動重開）。
  健康檢查失敗時先自修復（進程內重建 proxy、自動補載 nft 規則），連續修復無效才暫時停用；
  健康恢復後會自動把攔截補回來。來源 ACL 預設僅私網，永不變成開放解析器。
- **加密 DNS 攔截** —— DoT（853）重導向到內建終結器；DoH 僅對已知 DoH 伺服器 IP 重導向，
  並按 SNI 分流：DoH 主機名解 TLS 並在 `/dns-query` 回答，其餘流量原樣透傳（pinned 應用不受影響）。
  信任面板 CA（`/ca.crt` 下載）的客戶端可獲得解密回答；不信任者連線失敗自動回落 :53，仍被攔截。
  面板上可即時開關（狀態跨重啟記住）；`DNSPANEL_ENC=0` 可把預設設為關。
- **多發行版原生安裝** —— Ubuntu/Debian（實測）、Alpine（實測）、Arch（實測）、
  RHEL 系與 openSUSE（提供套件路徑），另有 Docker 模式後備。

## 快速開始（Linux，root）

```sh
sh install.sh            # 自動：root 走原生，否則 Docker
# 或：sh install.sh --native | --docker

# 面板只聽 127.0.0.1:9553 —— 用 SSH 隧道存取：
ssh -L 19553:127.0.0.1:9553 root@你的機器
# 開 http://127.0.0.1:19553 → 用印出的初始密碼登入
# 新增一個區域，然後按「啟用攔截」
```

驗證：

```sh
dig @127.0.0.1 -p 5353 demo.test A          # → 192.0.2.42（自訂區域）
dig @8.8.8.8 example.com A                   # → 被攔截並記錄在面板查詢日誌
```

卸載會自動從備份還原 `resolv.conf` / `nsd.conf` 並移除 nft 表：

```sh
sh uninstall.sh
```

## 架構

```
客戶端 ──53──► nft 重導向 ──► 面板代理 :5353 ──► NSD :5354   （自訂區域）
                                        └──────────► 上游   （1.1.1.1/8.8.8.8/9.9.9.9，帶快取）
面板 Web UI :9553（127.0.0.1）—— 區域管理、查詢日誌、攔截開關
```

面板同時監聽 `127.0.0.1:53`（`DNSPANEL_PORT53=1`），因此指向 loopback 的 `resolv.conf`
在攔截停用或面板重啟期間也不會斷線。

## 環境變數

| 變數 | 預設 | 說明 |
|---|---|---|
| `DNSPANEL_ACL` | `private` | 允許的查詢來源：`private`、`open` 或 CIDR 清單 |
| `DNSPANEL_CACHE` | `1` | 回應快取開關 |
| `DNSPANEL_CACHE_MAX` | `4096` | 快取條數上限 |
| `DNSPANEL_NO_RACE` | 未設 | `1` 關閉上游並行競速 |
| `DNSPANEL_PORT53` | 未設 | `1` = 同時監聽 127.0.0.1:53 / [::1]:53 |
| `DNSPANEL_EXTRA_UDP` | 未設 | 額外 UDP 綁定位址（如 docker bridge 網關） |
| `DNSPANEL_PBKDF2_ITERS` | `310000` | 密碼雜湊迭代數（舊配置自動相容） |
| `DNSPANEL_ENC` | `1` | 加密 DNS（DoT/DoH）攔截開關 |
| `DNSPANEL_DOH_HOSTS` | 內建清單 | 逗號分隔的 DoH 主機名清單 |

## Docker 模式

```sh
sh install.sh --docker
```

啟動 `dnspanel` + `nsd` 兩個容器（皆由 `alpine` / `python:3.12-alpine` 本地建置，不依賴第三方
registry），資料落在 `./data/`。宿主機層級攔截需使用原生模式或 `--profile host`。

## 附加元件

- `examples/mitm-inspect.sh` —— 選配的 TLS 檢視伴侶：在同一台機器安裝 mitmproxy 透明模式
  （根證書進系統信任庫、nft 443 重導向、Web UI），可檢視**該機器**的加密流量。
  只對信任所生成 CA 的客戶端生效；有證書固定的客戶端會依法拒絕。

## 使用範圍與責任

本工具會透明攔截並可重新回答執行所在機器的 DNS。僅用於你擁有或獲授權管理的系統。
它不繞過認證、不竊取資料、不隱藏自身；與企業 DNS 過濾設備屬於同一類軟體。請勿指向第三方。

## 授權

MIT —— 見 [LICENSE](LICENSE)。

## 作者

維護者：**di0x**
