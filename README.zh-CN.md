# DNS-web

[English](README.md) | [繁體中文](README.zh-TW.md) | **简体中文**

透明 DNS 拦截面板：拦截整台 Linux 机器（含容器）的明文 DNS，自定义域名由内置 NSD 权威回答，
其余转发上游 —— 附密码保护的 Web 管理面板、响应缓存与多发行版安装器。

> 这是一套供**你自己控制**的机器使用的网络管理工具（企业 DNS 过滤、实验室／渗透测试基础设施、
> 家庭网络去广告、DNS 行为测试）。完整部署细节见 [README.txt](README.txt)。

## 功能特性

- **透明拦截** —— nftables 重定向 53 端口（IPv4 + IPv6）到本机代理，客户端零配置。
- **权威区域** —— 内置 NSD 直接回答自定义域名（`A/AAAA/TXT/CNAME/NS/MX`、SOA 编辑、原始记录），
  修改即时生效。
- **快速转发** —— TTL 感知的响应缓存（singleflight 合并并发查询）、上游并行竞速（最快者胜）、
  zone 文件 mtime 缓存。
- **Web 面板** —— 深色界面、实时查询日志页、局部刷新仪表盘、缓存统计、密码与会话管理
  （PBKDF2-310k、CSRF、登录限速）。
- **自修复** —— 拦截状态会被记住：启用后面板重启、健康自修复都会自动恢复拦截（不需手动重开）。
  健康检查失败时先自修复（进程内重建 proxy、自动补载 nft 规则），连续修复无效才暂时停用；
  健康恢复后会自动把拦截补回来。来源 ACL 默认仅私网，永不变成开放解析器。
- **加密 DNS 拦截** —— DoT（853）重定向到内置终结器；DoH 仅对已知 DoH 服务器 IP 重定向，
  并按 SNI 分流：DoH 主机名解 TLS 并在 `/dns-query` 回答，其余流量原样透传（pinned 应用不受影响）。
  信任面板 CA（`/ca.crt` 下载）的客户端可获得解密回答；不信任者连接失败自动回落 :53，仍被拦截。
  面板上可即时开关（状态跨重启记住）；`DNSPANEL_ENC=0` 可把默认设为关。
- **多发行版原生安装** —— Ubuntu/Debian（实测）、Alpine（实测）、Arch（实测）、
  RHEL 系与 openSUSE（提供软件包路径），另有 Docker 模式后备。

## 快速开始（Linux，root）

```sh
sh install.sh            # 自动：root 走原生，否则 Docker
# 或：sh install.sh --native | --docker

# 面板只监听 127.0.0.1:9553 —— 用 SSH 隧道访问：
ssh -L 19553:127.0.0.1:9553 root@你的机器
# 打开 http://127.0.0.1:19553 → 用打印出的初始密码登录
# 新增一个区域，然后按「启用拦截」
```

验证：

```sh
dig @127.0.0.1 -p 5353 demo.test A          # → 192.0.2.42（自定义区域）
dig @8.8.8.8 example.com A                   # → 被拦截并记录在面板查询日志
```

卸载会自动从备份还原 `resolv.conf` / `nsd.conf` 并移除 nft 表：

```sh
sh uninstall.sh
```

## 架构

```
客户端 ──53──► nft 重定向 ──► 面板代理 :5353 ──► NSD :5354   （自定义区域）
                                        └──────────► 上游   （1.1.1.1/8.8.8.8/9.9.9.9，带缓存）
面板 Web UI :9553（127.0.0.1）—— 区域管理、查询日志、拦截开关
```

面板同时监听 `127.0.0.1:53`（`DNSPANEL_PORT53=1`），因此指向 loopback 的 `resolv.conf`
在拦截停用或面板重启期间也不会断线。

## 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `DNSPANEL_ACL` | `private` | 允许的查询来源：`private`、`open` 或 CIDR 列表 |
| `DNSPANEL_CACHE` | `1` | 响应缓存开关 |
| `DNSPANEL_CACHE_MAX` | `4096` | 缓存条目上限 |
| `DNSPANEL_NO_RACE` | 未设 | `1` 关闭上游并行竞速 |
| `DNSPANEL_PORT53` | 未设 | `1` = 同时监听 127.0.0.1:53 / [::1]:53 |
| `DNSPANEL_EXTRA_UDP` | 未设 | 额外 UDP 绑定地址（如 docker bridge 网关） |
| `DNSPANEL_PBKDF2_ITERS` | `310000` | 密码哈希迭代数（旧配置自动兼容） |
| `DNSPANEL_ENC` | `1` | 加密 DNS（DoT/DoH）拦截开关 |
| `DNSPANEL_DOH_HOSTS` | 内置清单 | 逗号分隔的 DoH 主机名清单 |

## Docker 模式

```sh
sh install.sh --docker
```

启动 `dnspanel` + `nsd` 两个容器（皆由 `alpine` / `python:3.12-alpine` 本地构建，不依赖第三方
registry），数据落在 `./data/`。宿主机层级拦截需使用原生模式或 `--profile host`。

## 附加组件

- `examples/mitm-inspect.sh` —— 选配的 TLS 检视伴侣：在同一台机器安装 mitmproxy 透明模式
  （根证书进系统信任库、nft 443 重定向、Web UI），可检视**该机器**的加密流量。
  只对信任所生成 CA 的客户端生效；有证书固定的客户端会依设计拒绝。

## 使用范围与责任

本工具会透明拦截并可重新回答执行所在机器的 DNS。仅用于你拥有或获授权管理的系统。
它不绕过认证、不窃取数据、不隐藏自身；与企业 DNS 过滤设备属于同一类软件。请勿指向第三方。

## 授权

MIT —— 见 [LICENSE](LICENSE)。

## 作者

维护者：**di0x**
