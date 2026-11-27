# DNS-web

**English** | [繁體中文](README.zh-TW.md) | [简体中文](README.zh-CN.md)

Transparent DNS interception panel with an authoritative zone manager and a web UI.
Intercept all plaintext DNS on a Linux box (host + containers), answer custom zones
from a built-in NSD instance, forward everything else upstream — with a password-protected
management panel, response cache and multi-distro installer.

## Features

- **Transparent interception** — nftables redirect of port 53 (IPv4 + IPv6) into the local proxy.
  Nothing to configure on clients.
- **Authoritative zones** — built-in NSD answers your custom domains (`A/AAAA/TXT/CNAME/NS/MX`,
  SOA editing, raw records). Changes go live immediately.
- **Fast forwarding** — response cache (TTL-aware, singleflight), parallel upstream race
  (first answer wins), zone-file mtime cache.
- **Web panel** — dark UI, live query log page, partial-refresh dashboard, cache stats,
  password + session management (PBKDF2-310k, CSRF, rate-limited login).
- **Self-healing** — the interception state is remembered: once enabled, panel restarts
  and health self-repair restore it automatically (no manual re-enable). Health failures
  trigger an in-process proxy rebuild and automatic nft-rule reload first; interception is
  only paused after repeated failed repairs — and comes back on its own when health recovers.
  Source ACL stays private-only by default (never an open resolver).
- **Encrypted DNS interception** — DoT (853) is redirected to a built-in terminator; DoH is
  redirected only for known DoH server IPs and split by SNI: DoH hostnames get TLS terminated
  and answered at `/dns-query`, everything else is relayed untouched (pinned apps unaffected).
  Clients that trust the panel CA (download at `/ca.crt`) get decrypted answers; clients that
  don't simply fail over to plain :53 — still intercepted. Toggle it live from the panel
  (state is remembered across restarts); `DNSPANEL_ENC=0` sets the default off.
- **Multi-distro native install** — Ubuntu/Debian (tested), Alpine (tested), Arch (tested),
  RHEL-family & openSUSE (package paths provided), plus a Docker mode fallback.

## Quick start (Linux, root)

```sh
sh install.sh            # auto: native on root, docker otherwise
# or: sh install.sh --native | --docker

# Panel is on 127.0.0.1:9553 — use an SSH tunnel:
ssh -L 19553:127.0.0.1:9553 root@your-box
# open http://127.0.0.1:19553  → login with the printed initial password
# add a zone, then press "啟用攔截" (enable interception)
```

Verify:

```sh
dig @127.0.0.1 -p 5353 demo.test A          # → 192.0.2.42  (custom zone)
dig @8.8.8.8 example.com A                   # → intercepted and logged in the panel
```

Uninstall restores `resolv.conf` / `nsd.conf` from backups and removes the nft table:

```sh
sh uninstall.sh
```

## Architecture

```
clients ──53──► nft redirect ──► panel proxy :5353 ──► NSD :5354   (custom zones)
                                        └──────────► upstreams   (1.1.1.1/8.8.8.8/9.9.9.9, cached)
panel web UI :9553 (127.0.0.1) — zones, logs, hijack toggle
```

The panel also listens on `127.0.0.1:53` (`DNSPANEL_PORT53=1`) so a `resolv.conf` pointing
at loopback keeps working even while interception is disabled or the panel restarts.

## Environment variables

| Variable | Default | Meaning |
|---|---|---|
| `DNSPANEL_ACL` | `private` | Allowed client sources: `private`, `open`, or CIDR list |
| `DNSPANEL_CACHE` | `1` | Response cache on/off |
| `DNSPANEL_CACHE_MAX` | `4096` | Cache entry limit |
| `DNSPANEL_NO_RACE` | unset | `1` disables parallel upstream race |
| `DNSPANEL_PORT53` | unset | `1` = also listen on 127.0.0.1:53 / [::1]:53 |
| `DNSPANEL_EXTRA_UDP` | unset | Extra UDP bind IPs (e.g. docker bridge gateway) |
| `DNSPANEL_PBKDF2_ITERS` | `310000` | Password hash iterations (legacy configs auto-compatible) |
| `DNSPANEL_ENC` | `1` | Encrypted-DNS (DoT/DoH) interception on/off |
| `DNSPANEL_DOH_HOSTS` | built-in list | Comma-separated DoH hostnames to terminate |

## Docker mode

```sh
sh install.sh --docker
```
Brings up `dnspanel` + `nsd` (both built locally from `alpine`/`python:3.12-alpine`), data in
`./data/`. Host-level interception needs the native mode or `--profile host`.

## Extras

- `examples/mitm-inspect.sh` — optional companion: installs mitmproxy in transparent mode on
  the same box (root CA into the system store, nft 443 redirect, web UI) to inspect **TLS**
  traffic of that box. Only affects clients that trust the generated CA; pinned clients will
  refuse by design.

## Scope and responsibility

This tool transparently intercepts and can re-answer DNS for the machine it runs on. Use it on
systems you own or are authorized to administer. It does not bypass authentication, exfiltrate
data, or hide itself; it is the same class of software as corporate DNS-filtering appliances.
Do not point it at third parties.


## License

MIT — see `LICENSE`.

## Author

Maintained by **di0x**.
