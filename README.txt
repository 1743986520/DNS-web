DNS 攔截面板 — 多系統部署說明(Ubuntu/Debian 優先)
=====================================================

一、這是什麼
--------
DNS Hijack Panel 的多系統打包版:攔截本機(與容器網段)所有明文 DNS(53 埠),
自訂域名由內建權威 DNS(NSD)直接回答,其餘域名轉發上游;附帶密碼登入的 Web
管理面板。以 Linux 原生安裝為主,Ubuntu/Debian 為第一優先適配對象。

不支援 Windows(如需在 Windows 使用,請自行用 Docker 模式嘗試,不做保證)。

二、支援矩陣(原生模式,Linux 優先順序;已實測標 ✓)
--------
  ✓ 實測通過  Ubuntu 24.04(apt/systemd)— 安裝/建zone/攔截實錄/卸載還原 全綠
  ✓ 實測通過  Alpine 3.21(apk/OpenRC)— 同上 全綠
  ✓ 實測通過  Arch Linux(pacman/systemd)— 同上 全綠
  ◐ 部分驗證  Debian 12(apt 分支與 Ubuntu 同碼;沙箱匯入環境的 perl ABI 缺陷非腳本問題)
  ◐ 結構驗證  RHEL/Rocky/Alma/Fedora(dnf+EPEL)、openSUSE(zypper):
              套件名與 repo 解析已驗證;instabox 免費沙箱無法完整匯入這兩類 systemd 映像
  △ 核心過舊  CentOS 7 — nftables inet 表不支援,面板可用、攔截不可用(安裝時會警告)

  套件管理器偵測:優先按 /etc/os-release 的 ID 選原生套管(apt/dnf/apk/pacman/zypper),
  認不出才退回 command -v 探測 — 避免混裝環境的外來套管搶答。

  resolv.conf 適配按偵測結果自動選擇:
  - openresolv(Alpine 等)   → /etc/resolvconf.conf name_servers=127.0.0.1 + resolvconf -u
  - 傳統 resolvconf(Debian) → resolv.conf.d/head 寫入 nameserver 127.0.0.1
  - systemd-resolved(Ubuntu/Debian 12 預設)→ /etc/resolv.conf 改靜態檔(備份保留)
  - NetworkManager(桌面版) → conf.d/dnspanel.conf 停用其改寫,再寫靜態檔
  - 其他                     → 直接寫靜態檔
  原檔一律備份到 /opt/dnspanel/resolv.conf.pre-dnspanel;sh uninstall.sh 還原。
  即使 resolv.conf 被別的工具改寫,nftables output 鏈仍會攔下所有出站 53 埠查詢,
  攔截功能不受影響。

三、快速開始(原生模式,推薦)
--------
  1. root 執行: sh install.sh        (自動偵測;也可 --native 強制原生)
  2. 看輸出的「初始密碼」
  3. 瀏覽器經 SSH 隧道開啟 http://127.0.0.1:9553 → 登入 → 修改密碼 →「區域」頁加自訂域名
  4. 「狀態」頁按「啟用攔截」→ 全系統 53 埠流量匯入面板

  安裝後架構:
    nsd       127.0.0.1:5354  權威 DNS(自訂 zone)
    panel     127.0.0.1:9553  Web 面板(systemd/OpenRC 守護,自動重啟)
    proxy     0.0.0.0:5353    DNS 轉發/分流(nftables 攔截的落點)
    直聽      127.0.0.1:53    攔截未啟用/面板重啟期間系統解析不斷線
  攔截規則僅在面板「啟用攔截」時存在(不寫入開機 include,故障不會自動重攔)。

四、Docker 模式(後備,任何 Linux)
--------
  sh install.sh --docker
  兩容器 + 可選外掛:
    dnspanel  面板+proxy(內建 docker-cli,經掛載的 docker.sock 重啟 nsd 完成 zone reload)
    nsd       權威 DNS(自建映像,僅依賴 alpine 基底;不依賴任何第三方 registry)
    dnsjailed host 攔截外掛(--profile host,nftables 攔截宿主機 53 埠)
  資料全部落在 ./data/(nsd.conf、zone 檔、include、面板 config、查詢日誌),
  遷移整包拷走即可。安裝腳本自動生成 ./data/nsd/nsd.conf。
  注意:面板容器掛載 /var/run/docker.sock(唯讀)以重啟 nsd 容器;
        docker.sock 等同宿主機 root 權限,請勿對外暴露面板埠。
  面板容器預設僅發布 127.0.0.1:9553;遠端訪問用 SSH 隧道:
    ssh -L 19553:127.0.0.1:9553 root@你的機器
  (本地 9553 常被 Hyper-V 保留,隧道本地端建議用 19553)

五、容器網段直查面板(可選)
--------
  宿主機原生模式下,Docker 容器可經網關直查面板:
    在 dnspanel.service 加 Environment=DNSPANEL_EXTRA_UDP=172.17.0.1(填對應 bridge 網關)
  容器內則用: nameserver 172.17.0.1(或對應網關 IP)

六、常用操作與環境變數
--------
  systemctl status dnspanel nsd       # systemd 系
  rc-service dnspanel status          # Alpine
  tail -f /var/log/dnspanel/queries.log   # 查詢日誌(含攔截路由;面板內建 📜 查詢日誌頁)
  sh uninstall.sh                     # 完整移除(自動備份資料 + 還原 resolv.conf/nsd.conf)

  面板環境變數(寫在服務單元 Environment= 或 docker compose):
    DNSPANEL_ACL        查詢來源白名單:private(預設,loopback+私網+ULA+CGNAT)|
                        open|逗號分隔 CIDR — 預設擋公網開放解析
    DNSPANEL_CACHE      轉發回應快取 1(預設)|0 關閉;TTL 取回應最小 RR TTL
    DNSPANEL_CACHE_MAX  快取條數上限(預設 4096)
    DNSPANEL_NO_RACE    1 = 關閉上游並行競速(預設前兩個上游並行,取最快回應)
    DNSPANEL_PORT53     1 = 面板加聽 127.0.0.1:53(原生模式預設開啟)
    DNSPANEL_EXTRA_UDP  額外 UDP 綁定位址(容器網關直查,如 172.17.0.1)
    DNSPANEL_PBKDF2_ITERS  密碼雜湊迭代數(預設 310000;舊配置自動相容)

七、安全須知
--------
  - 面板預設只聽 127.0.0.1:9553;公網直連請自負風險(僅一層密碼保護)
  - 初始密碼只在首次建立時印出一次,務必立即修改
  - 已知邊界:本機 loopback 查詢不經攔截鏈(由 127.0.0.1:53 直聽承接);DoH(443)不在攔截範圍
