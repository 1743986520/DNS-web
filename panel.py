"""DNS 攔截分流、權威區域管理與本機 Web 面板。"""
import ipaddress
import os
import shutil
import base64
import ssl
import socket
import struct
import threading
from pathlib import Path
from typing import Any


def parse_question(packet):
    """嚴格解析一個未壓縮的 DNS 問題，拒絕截斷和多問題封包。"""
    if len(packet) < 12:
        raise ValueError('DNS header truncated')
    _, flags, count, _, _, _ = struct.unpack_from('!6H', packet)
    if flags & 0x8000 or count != 1:
        raise ValueError('not a single-question DNS query')
    labels = []
    pos = 12
    while True:
        if pos >= len(packet):
            raise ValueError('truncated name')
        size = packet[pos]
        pos += 1
        if size == 0:
            break
        if size > 63 or pos + size > len(packet):
            raise ValueError('invalid label')
        label = packet[pos:pos + size]
        # DNS label 可包含任意位元組；以標準十進位跳脫保留 label 邊界並避免日誌換行。
        labels.append(''.join(chr(c).lower() if 33 <= c <= 126 and c not in (46, 92) else '\\%03d' % c for c in label))
        pos += size
        if pos - 12 > 254:
            raise ValueError('name too long')
    if pos + 4 > len(packet):
        raise ValueError('truncated question')
    qtype, qclass = struct.unpack_from('!HH', packet, pos)
    return '.'.join(labels), qtype, qclass, pos + 4


def choose_zone(name, zones):
    name = name.rstrip('.').lower()
    matches = [z for z in zones if name == z or name.endswith('.' + z)]
    return max(matches, key=len, default=None)


_ZONE_CACHE: dict[str, Any] = {'key': None, 'zones': frozenset()}

def read_zones(directory):
    # 合併 NSD 原有設定與目錄中的面板區域，並排除已刪除的區域。
    # 查詢熱路徑:以 mtime 簽名快取,目錄/排除檔沒動就不再掃描與讀檔。
    root = Path(directory)
    key = []
    try: key.append(root.stat().st_mtime_ns)
    except OSError: key.append(None)
    for name in ('existing-zones.txt', 'excluded-zones.txt'):
        p = BASE / name
        try: key.append(p.stat().st_mtime_ns)
        except OSError: key.append(None)
    key = tuple(key)
    cached = _ZONE_CACHE.get('key')
    if cached == key:
        return _ZONE_CACHE['zones']
    zones = {p.name[:-5].lower() for p in root.glob('*.zone') if p.is_file()}
    try:
        zones.update(line.strip().rstrip('.').lower() for line in (BASE / 'existing-zones.txt').read_text(encoding='utf-8').splitlines() if line.strip())
    except OSError:
        pass
    try:
        excluded = {line.strip().rstrip('.').lower() for line in (BASE / 'excluded-zones.txt').read_text(encoding='utf-8').splitlines() if line.strip()}
    except OSError:
        excluded = set()
    result = frozenset(zones - excluded)
    _ZONE_CACHE['key'] = key
    _ZONE_CACHE['zones'] = result
    return result


def socket_deadline(sock, deadline):
    # 每一個上游使用同一個絕對期限，避免分段回覆無限延長查詢。
    remaining = deadline - time.monotonic()
    if remaining <= 0: raise TimeoutError('上游查詢超時')
    sock.settimeout(remaining)


def _question_bytes(packet):
    """回傳問題段位元組與結束位置(供回應驗證比對)。"""
    _, _, _, end = parse_question(packet)
    return packet[12:end], end


def _check_upstream_answer(packet, answer):
    """ID/QR/rcode 之外,再驗證回應問題段與查詢一致(抗偽造回應)。"""
    question, qend = _question_bytes(packet)
    if len(answer) < 12 or answer[:2] != packet[:2] or not answer[2] & 0x80:
        raise ValueError('unexpected DNS response')
    if answer[3] & 15 in (2, 5):
        raise ValueError('upstream returned SERVFAIL or REFUSED')
    if answer[12:12 + len(question)] != question:
        raise ValueError('upstream answer question mismatch')


def _probe_udp(packet, host, port, timeout, marked):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        deadline = time.monotonic() + timeout
        socket_deadline(sock, deadline)
        if marked and not DRY:
            # SO_MARK 需要 CAP_NET_ADMIN;Docker 預設容器沒有 → 靜默降級為不標記,
            # 否則 setsockopt EPERM 會讓每一個上游都失敗,整條轉發鏈 SERVFAIL。
            try: sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x444e53)
            except (AttributeError, OSError): pass
        socket_deadline(sock, deadline); sock.connect((host, port))
        socket_deadline(sock, deadline); sock.send(packet)
        socket_deadline(sock, deadline); answer = sock.recv(65535)
        _check_upstream_answer(packet, answer)
        return answer


def query_upstream(packet, hosts, port=53, timeout=2, marked=True):
    # 前兩個上游並行競速(尾部延遲 ≈ 最快者),其餘依序後備;DNSPANEL_NO_RACE=1 可關閉。
    if len(hosts) >= 2 and not DRY and os.environ.get('DNSPANEL_NO_RACE') != '1':
        result: dict[str, bytes] = {}
        def probe(host):
            try: result[host] = _probe_udp(packet, host, port, timeout, marked)
            except (OSError, ValueError): pass
        threads = [threading.Thread(target=probe, args=(h,), daemon=True) for h in hosts[:2]]
        for t in threads: t.start()
        for t in threads: t.join(timeout + 0.5)
        for h in hosts[:2]:
            if h in result: return result[h]
        hosts = hosts[2:]
    for host in hosts:
        try:
            return _probe_udp(packet, host, port, timeout, marked)
        except (OSError, ValueError):
            continue
    raise TimeoutError('all DNS upstreams failed')


def recv_exact(sock, length, deadline=None):
    """讀取 TCP DNS 指定長度，提前斷線時回報錯誤。"""
    chunks = []
    while length:
        if deadline is not None: socket_deadline(sock, deadline)
        data = sock.recv(length)
        if not data:
            raise ConnectionError('truncated DNS over TCP message')
        chunks.append(data)
        length -= len(data)
    return b''.join(chunks)


def query_upstream_tcp(packet, hosts, port=53, timeout=2, marked=True):
    """依序嘗試上游，驗證回應 ID/QR/問題段；每次嘗試有獨立期限。"""
    if len(packet) > 65535:
        raise ValueError('DNS message exceeds TCP frame limit')
    for host in hosts:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                deadline = time.monotonic() + timeout
                socket_deadline(sock, deadline)
                if marked and not DRY:
                    try: sock.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x444e53)
                    except (AttributeError, OSError): pass
                socket_deadline(sock, deadline); sock.connect((host, port))
                socket_deadline(sock, deadline); sock.sendall(struct.pack('!H', len(packet)) + packet)
                length = struct.unpack('!H', recv_exact(sock, 2, deadline))[0]
                answer = recv_exact(sock, length, deadline)
                _check_upstream_answer(packet, answer)
                return answer
        except (OSError, ValueError):
            continue
    raise TimeoutError('all DNS upstreams failed')


def response_for(packet, rcode=0):
    """產生不含資源記錄的 DNS 回應。"""
    _, _, _, end = parse_question(packet)
    flags = struct.unpack_from('!H', packet, 2)[0]
    flags = 0x8000 | (flags & 0x7900) | 0x0080 | rcode
    return packet[:2] + struct.pack('!HHHHH', flags, 1, 0, 0, 0) + packet[12:end]


class DNSForwardError(TimeoutError):
    def __init__(self, route):
        super().__init__('DNS 上游查詢失敗')
        self.route = route


# ---------- 轉發回應快取(僅 forwarded 路由;zone/health 不快取) ----------
# TTL 取回應中最小的 RR TTL;同鍵並發查詢以 singleflight 合併,只打一次上游。
DNS_CACHE: dict[tuple, tuple[float, bytes]] = {}
DNS_INFLIGHT: dict[tuple, threading.Event] = {}
DNS_CACHE_LOCK = threading.Lock()
DNS_CACHE_MAX = int(os.environ.get('DNSPANEL_CACHE_MAX', '4096'))
DNS_CACHE_STATS = {'hits': 0, 'misses': 0, 'size': 0}

def _cache_enabled():
    return os.environ.get('DNSPANEL_CACHE', '1') == '1' and not DRY

def _min_rr_ttl(answer):
    """掃 answer+authority 的 RR TTL(支援壓縮指標);無法解析回 0 = 不快取。"""
    try:
        qd, an, ns, _ = struct.unpack_from('!4H', answer, 4)
        pos = 12
        for _ in range(qd):
            pos = _skip_dns_name(answer, pos) + 4
        smallest = None
        for _ in range(an + ns):
            pos = _skip_dns_name(answer, pos)
            ttl = struct.unpack_from('!I', answer, pos + 4)[0]
            rdlen = struct.unpack_from('!H', answer, pos + 8)[0]
            smallest = ttl if smallest is None else min(smallest, ttl)
            pos += 10 + rdlen
        if smallest is None: return 0
        return max(5, min(smallest, 86400))
    except (struct.error, IndexError, ValueError):
        return 0

def _adapt_cached_answer(cached, query):
    """以查詢者的 ID/RD 改寫快取回應;其餘旗標與內容沿用上游原樣。"""
    flags = struct.unpack_from('!H', cached, 2)[0]
    flags = (flags & ~0x0100) | (0x0100 if query[2] & 0x01 else 0)
    return query[:2] + struct.pack('!H', flags) + cached[4:]

def _cache_key(packet, name, qtype, qclass, qend):
    # 附加段長度納入鍵:不同 EDNS/DO 變體不互撞。
    return (name, qtype, qclass, len(packet) - qend)

def query_with_cache(packet, zone_dir, tcp=False):
    """UDP/TCP 共用入口:health/zone 直查,轉發走 TTL 快取 + singleflight。"""
    zones = read_zones(zone_dir)
    name, qtype, qclass, qend = parse_question(packet)
    if name == 'ns1.healthcheck.panel' or choose_zone(name, zones):
        return dispatch(packet, zones, tcp=tcp)
    if not _cache_enabled():
        return dispatch(packet, zones, tcp=tcp)
    key = _cache_key(packet, name, qtype, qclass, qend)
    now = time.monotonic()
    with DNS_CACHE_LOCK:
        hit = DNS_CACHE.get(key)
        if hit and hit[0] > now:
            DNS_CACHE_STATS['hits'] += 1
            return _adapt_cached_answer(hit[1], packet), 'forwarded (cache)'
        if hit: DNS_CACHE.pop(key, None)
        ev = DNS_INFLIGHT.get(key)
        leader = ev is None
        if leader:
            ev = threading.Event(); DNS_INFLIGHT[key] = ev
    if not leader:
        ev.wait(timeout=3)
        with DNS_CACHE_LOCK:
            hit = DNS_CACHE.get(key)
            if hit and hit[0] > time.monotonic():
                DNS_CACHE_STATS['hits'] += 1
                return _adapt_cached_answer(hit[1], packet), 'forwarded (cache)'
        # 領隊失敗未留下結果 → 自己再查一次
        with DNS_CACHE_LOCK:
            ev = DNS_INFLIGHT.get(key)
            leader = ev is None
            if leader:
                ev = threading.Event(); DNS_INFLIGHT[key] = ev
    try:
        answer, route = dispatch(packet, zones, tcp=tcp)
        ttl = _min_rr_ttl(answer)
        if ttl > 0:
            with DNS_CACHE_LOCK:
                if len(DNS_CACHE) >= DNS_CACHE_MAX:
                    # 先清過期,再驅逐最舊一半(字典保持插入序)
                    cutoff = time.monotonic()
                    for k in [k for k, v in DNS_CACHE.items() if v[0] <= cutoff]:
                        DNS_CACHE.pop(k, None)
                    while len(DNS_CACHE) >= DNS_CACHE_MAX:
                        for k in list(DNS_CACHE)[:max(1, DNS_CACHE_MAX // 4)]:
                            DNS_CACHE.pop(k, None)
                DNS_CACHE[key] = (time.monotonic() + ttl, answer)
                DNS_CACHE_STATS['size'] = len(DNS_CACHE)
        DNS_CACHE_STATS['misses'] += 1
        return answer, route
    finally:
        with DNS_CACHE_LOCK:
            DNS_INFLIGHT.pop(key, None)
            DNS_CACHE_STATS['size'] = len(DNS_CACHE)
        ev.set()


def dispatch(packet, zones, upstream_udp=query_upstream, upstream_tcp=query_upstream_tcp, tcp=False):
    """依查詢名稱決定本機權威伺服器或外部上游。"""
    name, _, _, _ = parse_question(packet)
    if name == 'ns1.healthcheck.panel':
        return response_for(packet, 3), 'health'
    zone = choose_zone(name, zones)
    route = zone or 'forwarded'
    forward = upstream_tcp if tcp else upstream_udp
    try:
        if zone:
            nsd_host, _, nsd_port = NSD_ADDR.rpartition(':')
            return forward(packet, [nsd_host], port=int(nsd_port), marked=False), route
        return forward(packet, ['1.1.1.1', '8.8.8.8', '9.9.9.9']), route
    except TimeoutError as error:
        raise DNSForwardError(route) from error

# UDP 與 TCP 共用查詢分流邏輯。
import logging
from logging.handlers import RotatingFileHandler
import socketserver
import threading

# 查詢來源 ACL:預設僅允許 loopback/私網/ULA(避免被當公網開放解析器)。
# DNSPANEL_ACL=private(預設)|open|逗號分隔 CIDR。
_acl_spec = os.environ.get('DNSPANEL_ACL', 'private').strip()
if _acl_spec.lower() == 'open':
    _ACL_NETS = None          # None = 不限制
elif _acl_spec.lower() in ('private', ''):
    _ACL_NETS = [ipaddress.ip_network(n) for n in (
        '127.0.0.0/8', '::1/128', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
        '169.254.0.0/16', 'fe80::/10', 'fc00::/7', '100.64.0.0/10')]
else:
    _ACL_NETS = [ipaddress.ip_network(n.strip()) for n in _acl_spec.split(',') if n.strip()]

def acl_allowed(client_ip):
    if _ACL_NETS is None: return True
    try:
        addr = ipaddress.ip_address(client_ip)
        if addr.version == 4 and _ACL_NETS[0].version == 6: addr = ipaddress.ip_address('::ffff:' + client_ip)
        return any(addr in net for net in _ACL_NETS)
    except ValueError:
        return False

class DNSUDPHandler(socketserver.BaseRequestHandler):
    server: Any
    def handle(self):
        packet, sock = self.request
        if not acl_allowed(self.client_address[0]):
            self.server.log_query(packet, self.client_address[0], 'acl-drop')
            return
        try:
            answer, route = query_with_cache(packet, self.server.zone_dir)
            sock.sendto(answer, self.client_address)
            self.server.log_query(packet, self.client_address[0], route)
        except DNSForwardError as error:
            try:
                self.server.log_query(packet, self.client_address[0], error.route + ' (SERVFAIL)')
                sock.sendto(response_for(packet, 2), self.client_address)
            except ValueError:
                pass
        except (ValueError, OSError):
            pass

class DNSTCPHandler(socketserver.BaseRequestHandler):
    server: Any
    def handle(self):
        if not acl_allowed(self.client_address[0]):
            self.server.log_query(b'', self.client_address[0], 'acl-drop')
            return
        self.request.settimeout(10)
        while True:
            try:
                size = struct.unpack('!H', recv_exact(self.request, 2))[0]
                packet = recv_exact(self.request, size)
                try:
                    answer, route = query_with_cache(packet, self.server.zone_dir, tcp=True)
                    self.server.log_query(packet, self.client_address[0], route)
                except DNSForwardError as error:
                    self.server.log_query(packet, self.client_address[0], error.route + ' (SERVFAIL)')
                    answer = response_for(packet, 2)
                self.request.sendall(struct.pack('!H', len(answer)) + answer)
            except (ValueError, OSError, ConnectionError):
                return

class _DNSConfig:
    allow_reuse_address = True
    daemon_threads = True
    _acl_log_ts: dict[str, float] = {}

    def configure(self, zone_dir, logger):
        self.zone_dir = zone_dir
        self.logger = logger

    def log_query(self, packet, client, route):
        # 健康檢查每五秒執行，不納入使用者查詢日誌。
        if route == 'health': return
        try:
            name, qtype, _, _ = parse_question(packet)
        except ValueError:
            name, qtype = '-', '-'
        if route == 'acl-drop':
            # 同源 60 秒只記一筆,避免公網掃描灌爆日誌。
            now = time.monotonic()
            if now - self._acl_log_ts.get(client, 0) < 60: return
            self._acl_log_ts[client] = now
            if len(self._acl_log_ts) > 4096:
                for k in [k for k, ts in self._acl_log_ts.items() if now - ts > 300]:
                    self._acl_log_ts.pop(k, None)
        self.logger.info('%s %s %s %s', client, name, qtype, route)

class UDPServer(_DNSConfig, socketserver.ThreadingUDPServer):
    # socketserver 的預設 8192 bytes 會截斷較大的合法 DNS UDP 封包。
    max_packet_size = 65535

class TCPServer(_DNSConfig, socketserver.ThreadingTCPServer):
    pass

class UDP6Server(UDPServer):
    address_family = socket.AF_INET6
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

class TCP6Server(TCPServer):
    address_family = socket.AF_INET6
    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()

class UDP6LoopbackServer(UDPServer):
    address_family = socket.AF_INET6

class Proxy:
    def __init__(self, address, port, zone_dir, logger):
        udp_cls, tcp_cls = (UDP6Server, TCP6Server) if address == '::' else (UDPServer, TCPServer)
        self.servers: list[Any] = []
        try:
            self.udp = udp_cls((address, port), DNSUDPHandler)
            self.servers.append(self.udp)
            actual_port = self.udp.server_address[1]
            self.tcp = tcp_cls((address, actual_port), DNSTCPHandler)
            self.servers.append(self.tcp)
            # output redirect 的目的位址是 loopback；專用 UDP socket 確保回覆來源位址正確。
            if address in ('::', '0.0.0.0'):
                self.servers.append(UDPServer(('127.0.0.1', actual_port), DNSUDPHandler))
            if address == '::':
                self.servers.append(UDP6LoopbackServer(('::1', actual_port), DNSUDPHandler))
            # 可選額外 UDP 位址(如 docker bridge gateway,讓容器直接查詢面板):
            #   DNSPANEL_EXTRA_UDP=172.17.0.1,fd00::1
            for extra_ip in [x.strip() for x in os.environ.get('DNSPANEL_EXTRA_UDP', '').split(',') if x.strip()]:
                try:
                    cls = UDP6LoopbackServer if ':' in extra_ip else UDPServer
                    self.servers.append(cls((extra_ip, actual_port), DNSUDPHandler))
                except OSError as bind_error:
                    logger.warning('額外 UDP 綁定 %s 失敗(可忽略):%s', extra_ip, bind_error)
            # 可選 port 53 直聽(僅 loopback):讓 resolv.conf=127.0.0.1 在攔截未啟用時也能解析,
            # 避免重啟面板/關閉攔截的瞬間全系統 DNS 失聯。被 dnsmasq 等占用時靜默跳過。
            if os.environ.get('DNSPANEL_PORT53') == '1' and actual_port != 53:
                for bind_ip, udp_cls, tcp_cls in (('127.0.0.1', UDPServer, TCPServer),
                                                  ('::1', UDP6LoopbackServer, TCP6Server)):
                    try:
                        self.servers.append(udp_cls((bind_ip, 53), DNSUDPHandler))
                        self.servers.append(tcp_cls((bind_ip, 53), DNSTCPHandler))
                    except OSError as bind_error:
                        logger.warning('port 53 綁定 %s 失敗(可能有其他 DNS 服務):%s', bind_ip, bind_error)
            for server in self.servers: server.configure(zone_dir, logger)
        except BaseException:
            for server in self.servers: server.server_close()
            raise
        self.threads = []

    def start(self):
        for server in self.servers:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.threads.append(thread)

    def close(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join()

# zone 產生器只處理本面板所建立的受控紀錄格式。
import re

_NAME = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*\.?$', re.I)

def dns_name(value):
    if not _NAME.fullmatch(value):
        raise ValueError('無效網域名稱')
    return value.rstrip('.').lower() + '.'

def validate_record(zone, owner, kind, value, ttl=300):
    zone = dns_name(zone)
    owner = zone if owner == '@' else dns_name(owner)
    if owner != zone and not owner.endswith('.' + zone):
        raise ValueError('記錄名稱不屬於此 zone')
    ttl = int(ttl)
    if not 0 <= ttl <= 2147483647:
        raise ValueError('TTL 超出範圍')
    kind = kind.upper()
    if kind in ('A', 'AAAA'):
        value = str(ipaddress.ip_address(value))
        if ipaddress.ip_address(value).version != (4 if kind == 'A' else 6):
            raise ValueError('IP 版本錯誤')
    elif kind in ('CNAME', 'NS'):
        value = dns_name(value)
    elif kind == 'MX':
        fields = value.split()
        if len(fields) != 2 or not fields[0].isdigit() or int(fields[0]) > 65535:
            raise ValueError('MX 需填優先值及目的名稱')
        value = str(int(fields[0])) + ' ' + dns_name(fields[1])
    elif kind == 'TXT':
        encoded = value.encode('utf-8')
        if len(encoded) > 255 or any(c < 32 or c == 127 for c in encoded):
            raise ValueError('TXT 長度過長或包含控制字元')
        value = '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'
    else:
        raise ValueError('不支援的記錄類型')
    return f'{owner} {ttl} IN {kind} {value}'

import argparse
import hashlib
import hmac
import html
import json
import secrets
import shlex
import subprocess
import tempfile
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

BASE = Path(os.environ.get('DNSPANEL_HOME', '/opt/dnspanel'))
NSD = Path(os.environ.get('DNSPANEL_NSD', '/etc/nsd'))
ZONES = NSD / 'zones'
MANAGED = NSD / 'dnspanel-zones.inc'
CONFIG = BASE / 'config.json'
NFTFILE = Path(os.environ.get('DNSPANEL_NFTFILE', '/etc/nftables.d/dnshijack.nft'))
NSD_ADDR = os.environ.get('DNSPANEL_NSD_ADDR', '127.0.0.1:5354')
DRY = os.environ.get('DNSPANEL_DRYRUN') == '1'
LOCK = threading.RLock()
SESSIONS: dict[str, dict[str, Any]] = {}
FAILURES: dict[str, tuple[list[float], float]] = {}
HEALTH = {'failed': False, 'message': ''}
NFT_SETS = """    set doh4 {
        type ipv4_addr
        elements = { 8.8.8.8, 8.8.4.4, 1.1.1.1, 1.0.0.1, 9.9.9.9, 149.112.112.112,
                     94.140.14.14, 94.140.15.15, 208.67.222.222, 208.67.220.220 }
    }
    set doh6 {
        type ipv6_addr
        elements = { 2001:4860:4860::8888, 2001:4860:4860::8844, 2606:4700:4700::1111,
                     2606:4700:4700::1001, 2620:fe::fe, 2620:fe::9, 2a10:50c0::ad1:ff,
                     2a10:50c0::ad2:ff }
    }
"""

def render_nft(enc):
    """組裝 nft 規則表:53 攔截為基底;加密段(853/443)由 enc 開關決定。"""
    if enc:
        sets = NFT_SETS
        pre_enc = """        meta l4proto tcp th dport 853 redirect to :8853
        ip daddr @doh4 meta l4proto tcp th dport 443 redirect to :8443
        ip6 daddr @doh6 meta l4proto tcp th dport 443 redirect to :8443
"""
        out_enc = """        oifname != "lo" meta mark != 0x444e53 meta l4proto tcp th dport 853 redirect to :8853
        oifname != "lo" meta mark != 0x444e53 ip daddr @doh4 meta l4proto tcp th dport 443 redirect to :8443
"""
        out6_enc = """        oifname != "lo" meta mark != 0x444e53 meta l4proto tcp th dport 853 redirect to :8853
        oifname != "lo" meta mark != 0x444e53 ip6 daddr @doh6 meta l4proto tcp th dport 443 redirect to :8443
"""
        tcp853 = ""
    else:
        sets = ""
        pre_enc = out_enc = out6_enc = ""
        tcp853 = "        tcp dport 853 reject with tcp reset\n"
    return ('table inet dnshijack\nflush table inet dnshijack\ntable inet dnshijack {\n' + sets +
        """    chain pre {
        type nat hook prerouting priority dstnat; policy accept;
        meta l4proto { tcp, udp } th dport 53 redirect to :5353
""" + pre_enc + """    }
    chain out {
        type nat hook output priority dstnat; policy accept;
        oifname != "lo" meta mark != 0x444e53 meta l4proto { tcp, udp } th dport 53 redirect to :5353
""" + out_enc + """    }
    chain out6 {
        type nat hook output priority dstnat - 1; policy accept;
        oifname != "lo" meta mark != 0x444e53 meta l4proto { tcp, udp } th dport 53 counter dnat ip6 to [::1]:5353
""" + out6_enc + """    }
    chain fwd853 {
        type filter hook forward priority 0; policy accept;
""" + tcp853 + """        udp dport 853 drop
    }
    chain out853 {
        type filter hook output priority 0; policy accept;
""" + (tcp853.replace("        ", "oifname != \"lo\" ", 1) if tcp853 else "") + """oifname != "lo" udp dport 853 drop
    }
}
""")



def run(cmd, **kwargs):
    if DRY:
        return subprocess.CompletedProcess(cmd, 0, '', '')
    return subprocess.run(cmd, check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kwargs)

def atomic(path, data, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.' + path.name + '.', suffix='.tmp', dir=str(path.parent))
    try:
        if hasattr(os, 'fchmod'): os.fchmod(fd, mode)
        elif not DRY: raise OSError('平台不支援安全設定檔案權限')
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name): os.unlink(name)

PBKDF2_ITERS = int(os.environ.get('DNSPANEL_PBKDF2_ITERS', '310000'))

def password_data(password):
    salt = secrets.token_hex(16)
    return {'salt': salt, 'hash': hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), PBKDF2_ITERS).hex(), 'iters': PBKDF2_ITERS}

def init_config():
    if CONFIG.exists(): return None
    password = ''.join(secrets.choice('abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(24))
    atomic(CONFIG, json.dumps(password_data(password)), 0o600)
    return password

def password_ok(password):
    cfg = json.loads(CONFIG.read_text(encoding='utf-8'))
    iters = int(cfg.get('iters', 100000))   # 舊配置(無 iters 欄)自動以 100000 驗證
    got = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(cfg['salt']), iters).hex()
    return hmac.compare_digest(got, cfg['hash'])

def zone_file(name):
    name = dns_name(name).rstrip('.')
    external = BASE / 'existing-zones.txt'
    try: names = {x.strip().rstrip('.').lower() for x in external.read_text(encoding='utf-8').splitlines()}
    except OSError: names = set()
    if name in names and not DRY:
        filename = run(['nsd-checkconf', '-f', '-z', name, '-o', 'zonefile', str(NSD / 'nsd.conf')]).stdout.strip()
        if not filename: raise ValueError('此 NSD 區域沒有可用的 zone 檔案')
        return Path(filename)
    return ZONES / (name + '.zone')

def zone_names():
    return sorted(read_zones(ZONES))

def nsd_service(action):
    """跨發行版 nsd 控制:systemd → OpenRC → docker 容器。"""
    if DRY:
        return
    if shutil.which('systemctl'):
        run(['systemctl', action, 'nsd']); return
    if shutil.which('rc-service'):
        run(['rc-service', 'nsd', action]); return
    if shutil.which('docker'):
        run(['docker', 'restart', 'dnspanel-nsd']); return
    logging.warning('無可用的 nsd 服務控制方式，跳過 %s', action)

def nsd_status_text():
    if shutil.which('systemctl'):
        r = subprocess.run(['systemctl', 'is-active', 'nsd'], text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return 'active' if r.returncode == 0 else (r.stdout.strip() or 'inactive')
    if shutil.which('rc-service'):
        r = subprocess.run(['rc-service', 'nsd', 'status'], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        return r.stdout.strip()
    if shutil.which('docker'):
        r = subprocess.run(['docker', 'inspect', '-f', '{{.State.Status}}', 'dnspanel-nsd'], text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return r.stdout.strip() if r.returncode == 0 else 'not-found'
    return 'unknown'

def reload_nsd(reconfigure=True):
    config = str(NSD / 'nsd.conf')
    run(['nsd-checkconf', config])
    # NSD 的 SIGHUP 會重載 zone 檔；新增與刪除 zone 需要重新讀取配置。
    checks_files = DRY or run(['nsd-checkconf', '-o', 'zonefiles-check', config]).stdout.strip().lower() == 'yes'
    action = 'restart' if reconfigure or not checks_files else 'reload'
    nsd_service(action)


def _skip_dns_name(data, position):
    while True:
        if position >= len(data): raise ValueError('DNS 名稱截斷')
        size = data[position]
        if size & 0xc0 == 0xc0:
            if position + 1 >= len(data): raise ValueError('DNS 指標截斷')
            return position + 2
        if size & 0xc0 or position + size >= len(data): raise ValueError('DNS 名稱無效')
        position += size + 1
        if not size: return position


def wait_zone_serial(zone, expected):
    if DRY: return
    wire = b''.join(bytes((len(label),)) + label.encode('ascii') for label in zone.split('.')) + b'\x00'
    query = os.urandom(2) + struct.pack('!HHHHH', 0x0100, 1, 0, 0, 0) + wire + struct.pack('!HH', 6, 1)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            answer = query_upstream(query, [NSD_ADDR.rpartition(':')[0]], port=int(NSD_ADDR.rpartition(':')[2]), timeout=0.5, marked=False)
            qd, an = struct.unpack_from('!HH', answer, 4)
            pos = 12
            for _ in range(qd): pos = _skip_dns_name(answer, pos) + 4
            for _ in range(an):
                pos = _skip_dns_name(answer, pos)
                kind, _, _, length = struct.unpack_from('!HHIH', answer, pos)
                pos += 10; end = pos + length
                if end > len(answer): raise ValueError('DNS 資源記錄截斷')
                if kind == 6:
                    serial_pos = _skip_dns_name(answer, _skip_dns_name(answer, pos))
                    if serial_pos + 4 <= end and struct.unpack_from('!I', answer, serial_pos)[0] == expected:
                        return
                pos = end
        except (TimeoutError, OSError, ValueError, struct.error):
            pass
        time.sleep(0.1)
    raise TimeoutError('NSD 未在時限內提供新的 SOA serial')

def rewrite_include():
    try: existing = {x.strip().rstrip('.').lower() for x in (BASE / 'existing-zones.txt').read_text().splitlines() if x.strip()}
    except OSError: existing = set()
    s = ''.join('zone:\n    name: "' + z + '"\n    zonefile: "' + str(zone_file(z)) + '"\n' for z in zone_names() if z.lower() not in existing)
    atomic(MANAGED, s)

def save_zone(zone, text):
    name = dns_name(zone).rstrip('.')
    if len(text.encode()) > 1024 * 1024: raise ValueError('zone 太大')
    path = zone_file(name)
    ZONES.mkdir(parents=True, exist_ok=True)
    old = path.read_text(encoding='utf-8') if path.exists() else None
    old_mtime = path.stat().st_mtime_ns if old is not None else 0
    old_conf = MANAGED.read_text(encoding='utf-8') if MANAGED.exists() else ''
    fd, tmp = tempfile.mkstemp(prefix='.' + name + '.', suffix='.tmp', dir=str(ZONES))
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f: f.write(text); f.flush(); os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
        run(['nsd-checkzone', name, tmp])
        os.replace(tmp, path)
        try:
            if old is not None:
                st = path.stat()
                os.utime(path, ns=(st.st_atime_ns, max(st.st_mtime_ns, old_mtime + 1_000_000_000)))
            rewrite_include(); reload_nsd(reconfigure=old is None)
            soa_line = next(line for line in text.splitlines() if ' IN SOA ' in line)
            expected = int(soa_line.split(' IN SOA ', 1)[1].split()[2])
            wait_zone_serial(name, expected)
        except Exception:
            if old is None: path.unlink(missing_ok=True)
            else: atomic(path, old)
            atomic(MANAGED, old_conf)
            try: reload_nsd()
            except Exception: pass
            raise
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def _zone_block(text, target):
    """只處理能明確定位的一般 NSD zone 區塊。"""
    lines = text.splitlines(keepends=True)
    sections = {'server', 'zone', 'pattern', 'key', 'remote-control', 'tls-auth', 'verify', 'include'}
    boundaries = []
    for index, line in enumerate(lines):
        match = re.match(r'^\s*([a-zA-Z][a-zA-Z0-9-]*)\s*:\s*(.*?)\s*$', line)
        if match and match.group(1).lower() in sections:
            boundaries.append((index, match.group(1).lower()))
    matches = []
    for pos, (start, kind) in enumerate(boundaries):
        if kind != 'zone': continue
        end = boundaries[pos + 1][0] if pos + 1 < len(boundaries) else len(lines)
        names = []
        for line in lines[start + 1:end]:
            match = re.match(r'^\s*name\s*:\s*(.*)$', line, re.I)
            if match:
                values = shlex.split(match.group(1), comments=True)
                if len(values) != 1: raise ValueError('zone 名稱格式無法安全解析')
                names.append(values[0].rstrip('.').lower())
        if names == [target]: matches.append((start, end))
    if len(matches) > 1: raise ValueError('找到多個相同 zone 區塊')
    if not matches: return None
    start, end = matches[0]
    return ''.join(lines[:start] + ['# 已由 dnspanel 刪除 zone ' + target + '\n'] + lines[end:])


def _nsd_config_files():
    import glob
    root = NSD.resolve()
    pending = [NSD / 'nsd.conf']
    seen = set()
    while pending:
        path = pending.pop().resolve()
        if path in seen: continue
        seen.add(path)
        if not path.is_file(): raise ValueError('NSD include 檔案不存在：' + str(path))
        text = path.read_text(encoding='utf-8')
        yield path, text
        for line in text.splitlines():
            match = re.match(r'^\s*include\s*:\s*(.*)$', line, re.I)
            if not match: continue
            parts = shlex.split(match.group(1), comments=True)
            if len(parts) != 1: raise ValueError('無法安全解析 NSD include')
            pattern = parts[0]
            if not os.path.isabs(pattern): pattern = str(root / pattern)
            pending.extend(Path(name) for name in glob.glob(pattern))


def delete_external_zone(zone):
    """安全移除靜態設定中的 zone；保留 zone 檔及設定回復備份。"""
    target = dns_name(zone).rstrip('.')
    found = []
    for path, text in _nsd_config_files():
        changed = _zone_block(text, target)
        if changed is not None: found.append((path, text, changed))
    if len(found) != 1: raise ValueError('無法唯一定位既有 zone 設定，未做任何修改')
    path, old, new = found[0]
    root = NSD.resolve()
    if path != root and root not in path.parents:
        raise ValueError('zone 設定位於 /etc/nsd 外，拒絕自動修改')
    modifications = [(path, old, new)]
    main = (NSD / 'nsd.conf').resolve()
    backup = NSD / 'nsd.conf.dnspanel-backup'
    if path == main and backup.exists():
        backup_old = backup.read_text(encoding='utf-8')
        backup_new = _zone_block(backup_old, target)
        if backup_new is None: raise ValueError('原設定備份中的 zone 不一致，未做任何修改')
        modifications.append((backup, backup_old, backup_new))
    config_backup = BASE / 'config-backups'
    for path, old, _ in modifications:
        label = hashlib.sha256(str(path).encode()).hexdigest()[:16]
        atomic(config_backup / (label + '-' + str(time.time_ns()) + '.conf'), old, 0o600)
    original_normalized = None
    original_zones = None
    if not DRY:
        config = str(NSD / 'nsd.conf')
        original_zones = {line.strip().rstrip('.').lower() for line in run(['nsd-checkconf', '-o', 'zones', config]).stdout.splitlines() if line.strip()}
        verbose = run(['nsd-checkconf', '-v', config]).stdout
        without_target = _zone_block(verbose, target)
        if target not in original_zones or without_target is None:
            raise ValueError('無法確認既有 NSD 區域，未做任何修改')
        original_normalized = [line.strip() for line in without_target.splitlines() if line.strip() and not line.lstrip().startswith('#')]
    external = BASE / 'existing-zones.txt'
    excluded_file = BASE / 'excluded-zones.txt'
    external_old = external.read_text(encoding='utf-8')
    excluded_old = excluded_file.read_text(encoding='utf-8') if excluded_file.exists() else None
    try:
        for path, old, new in modifications:
            atomic(path, new, path.stat().st_mode & 0o777)
        run(['nsd-checkconf', str(NSD / 'nsd.conf')])
        if not DRY:
            remaining = {line.strip().rstrip('.').lower() for line in run(['nsd-checkconf', '-o', 'zones', str(NSD / 'nsd.conf')]).stdout.splitlines() if line.strip()}
            assert original_zones is not None
            if remaining != original_zones - {target}:
                raise ValueError('修改影響了其他 zone，已回復')
            actual = run(['nsd-checkconf', '-v', str(NSD / 'nsd.conf')]).stdout
            normalized = [line.strip() for line in actual.splitlines() if line.strip() and not line.lstrip().startswith('#')]
            if normalized != original_normalized:
                raise ValueError('修改影響了其他 NSD 設定，已回復')
        reload_nsd()
        existing = {x.strip().rstrip('.').lower() for x in external_old.splitlines() if x.strip()}
        try: excluded = {x.strip().rstrip('.').lower() for x in excluded_file.read_text(encoding='utf-8').splitlines() if x.strip()}
        except OSError: excluded = set()
        existing.discard(target); excluded.add(target)
        # 先寫排除清單，避免 route 清單將保留的原始 zone 檔重新納入。
        atomic(excluded_file, ''.join(x + '\n' for x in sorted(excluded)), 0o600)
        atomic(external, ''.join(x + '\n' for x in sorted(existing)), 0o600)
    except Exception:
        for path, old, _ in modifications:
            atomic(path, old, path.stat().st_mode & 0o777)
        atomic(external, external_old, 0o600)
        if excluded_old is None: excluded_file.unlink(missing_ok=True)
        else: atomic(excluded_file, excluded_old, 0o600)
        try: reload_nsd()
        except Exception: pass
        raise


def create_zone(zone):
    """新增或重新建立已刪除的 zone；保留同名舊檔備份。"""
    name = dns_name(zone).rstrip('.')
    excluded_file = BASE / 'excluded-zones.txt'
    excluded_old = excluded_file.read_text(encoding='utf-8') if excluded_file.exists() else None
    excluded = {x.strip().rstrip('.').lower() for x in (excluded_old or '').splitlines() if x.strip()}
    recreated = name in excluded
    if name in zone_names(): raise ValueError('zone 已存在')
    path = zone_file(name)
    previous = None
    if path.exists():
        if not recreated: raise ValueError('同名 zone 檔已存在，未覆寫')
        # 不得移動仍被其他權威區域引用的檔案。
        if not DRY:
            configured = run(['nsd-checkconf', '-o', 'zones', str(NSD / 'nsd.conf')]).stdout.splitlines()
            for other in configured:
                other = other.strip().rstrip('.')
                if not other or other.lower() == name: continue
                filename = run(['nsd-checkconf', '-f', '-z', other, '-o', 'zonefile', str(NSD / 'nsd.conf')]).stdout.strip()
                if filename and Path(filename).resolve() == path.resolve():
                    raise ValueError('同名舊檔仍被其他區域使用，未覆寫')
        previous = path.read_bytes()
        backup_dir = BASE / 'deleted-zones'; backup_dir.mkdir(parents=True, exist_ok=True)
        backup = backup_dir / (name + '-' + str(time.time_ns()) + '.zone')
        fd, tmp = tempfile.mkstemp(prefix='.backup.', suffix='.tmp', dir=str(backup_dir))
        try:
            if hasattr(os, 'fchmod'): os.fchmod(fd, 0o600)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(previous); stream.flush(); os.fsync(stream.fileno())
            os.replace(tmp, backup)
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
        path.unlink()
    obj = {'serial': int(time.time()), 'records': []}
    saved = False
    try:
        if recreated:
            excluded.remove(name)
            atomic(excluded_file, ''.join(x + '\n' for x in sorted(excluded)), 0o600)
        save_zone(name, render_zone(name, obj['serial'], obj['records']))
        saved = True
        obj['zone_hash'] = hashlib.sha256(path.read_bytes()).hexdigest()
        atomic(zone_metadata_path(name), json.dumps(obj), 0o600)
    except Exception:
        if saved:
            path.unlink(missing_ok=True)
        if previous is not None:
            fd, tmp = tempfile.mkstemp(prefix='.restore.', suffix='.tmp', dir=str(path.parent))
            try:
                if hasattr(os, 'fchmod'): os.fchmod(fd, 0o644)
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(previous); stream.flush(); os.fsync(stream.fileno())
                os.replace(tmp, path)
            finally:
                if os.path.exists(tmp): os.unlink(tmp)
        if excluded_old is None: excluded_file.unlink(missing_ok=True)
        else: atomic(excluded_file, excluded_old, 0o600)
        if saved:
            try: rewrite_include(); reload_nsd()
            except Exception: pass
        raise

def nft_enabled():
    if DRY: return bool(HEALTH.get('mock_enabled'))
    # 環境沒有 nft(Docker 面板容器)→ 視為未啟用,啟動時不會誤刪也不會崩潰
    if not shutil.which('nft'): return False
    return subprocess.run(['nft', 'list', 'table', 'inet', 'dnshijack'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0

def disable_nft():
    if DRY: HEALTH['mock_enabled'] = False; return
    if nft_enabled():
        try: run(['nft', 'delete', 'table', 'inet', 'dnshijack'])
        except subprocess.CalledProcessError:
            if nft_enabled(): raise

def enable_nft():
    if HEALTH['failed']: raise ValueError('健康檢查未恢復')
    if not DRY and not shutil.which('nft'):
        raise ValueError('此環境沒有 nftables — Docker 模式請用 --profile host 的 dnsjailed 做宿主機攔截')
    if not DRY:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.connect(('127.0.0.1', 5353))
            s.send(health_packet())
            response = s.recv(512)
            if len(response) < 12 or response[:2] != b'\x44\x11' or not response[2] & 0x80:
                raise ValueError('proxy 健康檢查失敗')
    if DRY:
        HEALTH['mock_enabled'] = True
        (BASE / 'health-autodisabled').unlink(missing_ok=True)
        HEALTH['message'] = ''
        return
    NFTFILE.parent.mkdir(parents=True, exist_ok=True)
    atomic(NFTFILE, render_nft(enc_desired()))
    run(['nft', '-c', '-f', str(NFTFILE)])
    run(['nft', '-f', str(NFTFILE)])
    (BASE / 'health-autodisabled').unlink(missing_ok=True)
    HEALTH['message'] = ''

def health_packet():
    return struct.pack('!6H', 0x4411, 0x100, 1, 0, 0, 0) + b'\x03ns1\x0bhealthcheck\x05panel\0' + struct.pack('!HH', 1, 1)

def record_health_event(message):
    path = Path(os.environ.get('DNSPANEL_LOGDIR', '/var/log/dnspanel')) / 'health.log'
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('a', encoding='utf-8') as stream:
            stream.write(time.strftime('%Y-%m-%d %H:%M:%S ') + message + '\n')
    except OSError as error:
        logging.error('寫入健康日誌失敗：%s', error)

# ---------- 攔截狀態記憶與自修復 ----------
HIJACK_STATE = BASE / 'hijack-state'

def hijack_desired():
    """使用者是否要求攔截開啟(跨重啟記住;自修復依此自動恢復)。"""
    try: return HIJACK_STATE.read_text(encoding='utf-8').strip() == 'on'
    except OSError: return False

def set_hijack_desired(on):
    atomic(HIJACK_STATE, 'on\n' if on else 'off\n', 0o600)

ENC_STATE = BASE / 'enc-state'

def enc_desired():
    """加密 DNS(DoT/DoH)是否啟用:面板開關優先,其次環境變數(預設開)。"""
    try: return ENC_STATE.read_text(encoding='utf-8').strip() == 'on'
    except OSError: return os.environ.get('DNSPANEL_ENC', '1') == '1'

def set_enc_desired(on):
    atomic(ENC_STATE, 'on' if on else 'off', 0o600)

def load_nft_rules():
    """單純載入 nft 規則(不做健康檢查;供自修復用)。"""
    NFTFILE.parent.mkdir(parents=True, exist_ok=True)
    atomic(NFTFILE, render_nft(enc_desired()))
    run(['nft', '-c', '-f', str(NFTFILE)])
    run(['nft', '-f', str(NFTFILE)])

def probe_health():
    """單次探測 proxy 是否回應(2 秒)。"""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2); s.sendto(health_packet(), ('127.0.0.1', 5353)); data, addr = s.recvfrom(512)
        return addr[0] == '127.0.0.1' and len(data) >= 12 and data[:2] == b'\x44\x11' and bool(data[2] & 0x80)

PROXY_REF: dict[str, Any] = {'proxy': None, 'zone_dir': '', 'logger': None}

def repair_proxy():
    """進程內自修復:關閉並重建 proxy 的 sockets/threads(不影響面板其他部分)。"""
    proxy = PROXY_REF.get('proxy'); zone_dir = PROXY_REF.get('zone_dir'); logger = PROXY_REF.get('logger')
    if proxy is None or not zone_dir: return False
    try: proxy.close()
    except Exception: pass
    try:
        try:
            new = Proxy('::', 5353, zone_dir, logger)
        except OSError as error:
            if error.errno not in (socket.EAFNOSUPPORT if hasattr(socket, 'EAFNOSUPPORT') else 97, 97, 10047): raise
            new = Proxy('0.0.0.0', 5353, zone_dir, logger)
        new.start()
        PROXY_REF['proxy'] = new
        return True
    except Exception as error:
        logging.error('proxy 自修復失敗:%s', error)
        record_health_event('proxy 自修復失敗:%s' % error)
        return False

def healthcheck():
    """健康監控 + 自修復階梯:先重建 proxy → 仍失敗才退讓(停用攔截是最後手段)。
    恢復後若使用者要求攔截(hijack-state=on),會自動把 nft 規則補回去。"""
    failures = 0
    repair_streak = 0
    ensure_retry_at = 0.0
    while True:
        try:
            if not probe_health(): raise ValueError('proxy 未回應健康探測')
            failures = 0
            with LOCK: HEALTH['failed'] = False
            # 一致性自癒:要求攔截但 nft 表缺失(被 flush/重開機)→ 自動補載
            if (hijack_desired() and not (BASE / 'health-autodisabled').exists()
                    and not nft_enabled() and time.monotonic() >= ensure_retry_at):
                try:
                    load_nft_rules()
                    HEALTH['message'] = ''
                    record_health_event('偵測到攔截規則缺失,已自動補載')
                except Exception as error:
                    ensure_retry_at = time.monotonic() + 60
                    record_health_event('自動補載攔截失敗(60 秒後重試):%s' % error)
        except (OSError, ValueError):
            failures += 1
            if failures >= 3:
                with LOCK:
                    HEALTH['failed'] = True
                    # 自修復第 1 步:進程內重建 proxy
                    repaired = repair_proxy() and probe_health()
                    if repaired:
                        HEALTH['failed'] = False
                        HEALTH['message'] = '健康檢查失敗 → proxy 已自動重建'
                        record_health_event(HEALTH['message'])
                        failures = 0; repair_streak = 0
                    else:
                        repair_streak += 1
                        HEALTH['message'] = '自修復失敗(第 %d 次),攔截暫維持原狀' % repair_streak
                        record_health_event(HEALTH['message'])
                        # 連續 3 次自修復無效才退讓:停用攔截,避免全機 DNS 指向死代理。
                        # 狀態記憶保留 on — 健康恢復後會自動把攔截補回來。
                        if repair_streak >= 3:
                            try:
                                was_enabled = nft_enabled()
                                disable_nft()
                                if was_enabled:
                                    atomic(BASE / 'health-autodisabled', '攔截已自動停用(自修復連續失敗)\n', 0o600)
                                    HEALTH['message'] = '自修復連續失敗,攔截已暫時停用;恢復後會自動重新啟用'
                                    logging.error(HEALTH['message']); record_health_event(HEALTH['message'])
                            except Exception as error:
                                HEALTH['message'] = '自動停用失敗：' + str(error); record_health_event(HEALTH['message'])
        time.sleep(5)

def session_sweeper():
    """每 5 分鐘清掉過期會話;總量破 1000 時先驅逐最舊,防記憶體慢性成長。"""
    while True:
        time.sleep(300)
        try:
            now = time.time()
            with LOCK:
                expired = [t for t, s in SESSIONS.items() if s['expires'] <= now]
                for t in expired: SESSIONS.pop(t, None)
                if len(SESSIONS) > 1000:
                    for t in sorted(SESSIONS, key=lambda t: SESSIONS[t]['expires'])[:len(SESSIONS) - 1000]:
                        SESSIONS.pop(t, None)
        except Exception as error:
            logging.error('會話清理失敗:%s', error)

def render_zone(zone, serial, records, soa=None, raw_records=(), auto_ns=True):
    zone = dns_name(zone)
    soa = soa or ['ns1.' + zone, 'hostmaster.' + zone, 3600, 600, 604800, 300]
    primary, mailbox = dns_name(soa[0]), dns_name(soa[1])
    numbers = [int(x) for x in soa[2:]]
    if len(numbers) != 4 or any(not 0 <= x <= 2147483647 for x in numbers):
        raise ValueError('SOA 欄位無效')
    lines = ['$ORIGIN ' + zone, '$TTL 300', zone + ' 300 IN SOA ' + primary + ' ' + mailbox + ' ' + str(serial) + ' ' + ' '.join(str(n) for n in numbers)]
    if auto_ns: lines.append(zone + ' 300 IN NS ' + primary)
    lines.extend(validate_record(zone, *record) for record in records)
    for raw in raw_records:
        if not raw or raw.startswith(('$', ';')) or '\n' in raw or '\r' in raw or any(ord(c) < 32 for c in raw):
            raise ValueError('原始記錄只能包含單行 DNS 資料，不能包含指令或控制字元')
        lines.append(raw)
    return '\n'.join(lines) + '\n'

def zone_metadata_path(zone):
    return BASE / 'zones' / (dns_name(zone).rstrip('.') + '.json')

def canonical_records(output, zone):
    """讀取 nsd-checkzone -p 的 $ORIGIN、省略 owner 與多行記錄。"""
    origin = dns_name(zone)
    last_owner = None
    logical = []
    buf = ''
    depth = 0
    quoted = False
    escaped = False
    for line in output.splitlines():
        if not buf and (not line.strip() or line.lstrip().startswith(';')):
            continue
        if not buf and line.startswith('$'):
            logical.append(line)
            continue
        for char in line:
            if escaped:
                buf += char; escaped = False; continue
            if char == '\\':
                buf += char; escaped = True; continue
            if char == '"':
                quoted = not quoted; buf += char; continue
            if not quoted and char == ';': break
            if not quoted and char == '(':
                depth += 1; buf += ' '; continue
            if not quoted and char == ')':
                depth -= 1
                if depth < 0: raise ValueError('zone 括號不匹配')
                buf += ' '; continue
            buf += char
        if not depth and not quoted:
            if buf.strip(): logical.append(buf.rstrip())
            buf = ''
        else:
            buf += ' '
    if buf.strip() or depth or quoted: raise ValueError('zone 記錄不完整')
    records = []; raw_records = []; soa = None; serial = None
    for line in logical:
        if line.startswith('$'):
            parts = line.split()
            if len(parts) == 2 and parts[0].upper() == '$ORIGIN':
                origin = dns_name(parts[1]); continue
            if len(parts) == 2 and parts[0].upper() == '$TTL': continue
            raise ValueError('無法處理 NSD 輸出的指令')
        omitted_owner = line[0].isspace()
        parts = line.split(None, 4 if not omitted_owner else 3)
        if omitted_owner:
            if last_owner is None or len(parts) != 4: raise ValueError('記錄缺少 owner')
            owner = last_owner
            ttl, rrclass, kind, rdata = parts
        else:
            if len(parts) != 5: raise ValueError('記錄格式無法辨識')
            owner, ttl, rrclass, kind, rdata = parts
            if owner == '@': owner = origin
            elif not owner.endswith('.'): owner = owner + '.' + origin
            last_owner = owner
        if not ttl.isdigit() or rrclass.upper() != 'IN': raise ValueError('記錄 TTL 或 class 無效')
        kind = kind.upper()
        canonical = owner + ' ' + ttl + ' IN ' + kind + ' ' + rdata
        if kind == 'SOA':
            values = shlex.split(rdata, comments=False)
            if soa is not None or len(values) != 7 or '\\' in rdata: raise ValueError('SOA 格式無法匯入')
            serial = int(values[2]); soa = [values[0], values[1]] + [int(n) for n in values[3:]]
        elif kind in ('A', 'AAAA', 'TXT', 'CNAME', 'NS', 'MX') and '\\' not in rdata:
            try:
                values = shlex.split(rdata, comments=False)
                if kind == 'TXT' and len(values) != 1: raise ValueError('多段 TXT')
                value = ' '.join(values)
                validate_record(zone, owner, kind, value, int(ttl))
                records.append([owner, kind, value, int(ttl)])
            except ValueError: raw_records.append(canonical)
        else: raw_records.append(canonical)
    if soa is None: raise ValueError('找不到 SOA，無法匯入')
    return {'serial': serial, 'soa': soa, 'records': records, 'raw_records': raw_records, 'auto_ns': False}

def load_managed(zone):
    p = zone_metadata_path(zone)
    if p.exists():
        obj = json.loads(p.read_text(encoding='utf-8'))
        expected = obj.get('zone_hash')
        if expected and hashlib.sha256(zone_file(zone).read_bytes()).hexdigest() != expected:
            raise ValueError('zone 檔已由面板以外修改，為避免覆寫而停止操作')
        return obj
    # NSD 負責正規化；未支援的記錄以原始資料保留。
    path = zone_file(zone)
    output = run(['nsd-checkzone', '-p', dns_name(zone).rstrip('.'), str(path)]).stdout
    obj = canonical_records(output, zone)
    obj['zone_hash'] = hashlib.sha256(path.read_bytes()).hexdigest()
    return obj

def commit_records(zone, data):
    data['serial'] = (int(data['serial']) + 1) % 4294967296
    text = render_zone(zone, data['serial'], data['records'], data.get('soa'), data.get('raw_records', []), data.get('auto_ns', True))
    save_zone(zone, text)
    data['zone_hash'] = hashlib.sha256(zone_file(zone).read_bytes()).hexdigest()
    atomic(zone_metadata_path(zone), json.dumps(data, ensure_ascii=False), 0o600)

def record_count(zone):
    try:
        data = load_managed(zone)
        return len(data['records']) + len(data.get('raw_records', [])) + 1 + int(data.get('auto_ns', True))
    except (OSError, ValueError, KeyError, json.JSONDecodeError):
        return '?'

def esc(s): return html.escape(str(s), quote=True)

CSS = """
:root{--bg:#0b1020;--panel:#151b2e;--panel2:#1b2338;--line:#2a3352;--txt:#e7ecf7;--dim:#93a0bd;--acc:#6ea8fe;--ok:#4ade80;--bad:#fb7185;--warn:#fbbf24}
*{box-sizing:border-box}
body{background:var(--bg);color:var(--txt);font:15px/1.5 -apple-system,'Segoe UI',Roboto,'Noto Sans TC',sans-serif;margin:0;display:flex;min-height:100vh}
aside{width:210px;background:var(--panel);border-right:1px solid var(--line);padding:18px 14px;position:sticky;top:0;height:100vh;flex-shrink:0}
aside h1{font-size:17px;margin:0 0 4px;color:var(--acc)}
aside .sub{color:var(--dim);font-size:12px;margin-bottom:18px}
aside a{display:block;color:var(--txt);text-decoration:none;padding:9px 12px;border-radius:8px;margin:2px 0}
aside a:hover{background:var(--panel2)}
aside a.on{background:var(--panel2);color:var(--acc);font-weight:600}
main{flex:1;padding:22px 26px;max-width:1080px}
h2{font-size:16px;margin:26px 0 10px;color:var(--dim);text-transform:uppercase;letter-spacing:.06em}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:10px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
.stat .k{color:var(--dim);font-size:12px}.stat .v{font-size:19px;font-weight:650;margin-top:2px}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}
input,select,button{background:var(--panel2);color:var(--txt);border:1px solid var(--line);border-radius:8px;padding:8px 11px;font:inherit}
input:focus,select:focus{outline:1px solid var(--acc)}
button{cursor:pointer;background:var(--acc);color:#0b1020;font-weight:650;border:none}
button.ghost{background:var(--panel2);color:var(--txt);border:1px solid var(--line);font-weight:400}
button.danger{background:var(--bad)}
button.mini{padding:4px 9px;font-size:13px}
table{border-collapse:collapse;width:100%;margin:8px 0}
th{color:var(--dim);text-align:left;font-size:12px;text-transform:uppercase;letter-spacing:.05em;padding:7px 10px;border-bottom:1px solid var(--line)}
td{padding:8px 10px;border-bottom:1px solid var(--line);word-break:break-all}
tr:hover td{background:rgba(110,168,254,.05)}
code,.mono{font-family:ui-monospace,Consolas,monospace;font-size:13.5px}
pre{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px;overflow-x:auto;white-space:pre-wrap;word-break:break-all;font-size:12.5px;max-height:420px;overflow-y:auto}
.badge{display:inline-block;padding:2px 10px;border-radius:99px;font-size:12.5px;font-weight:650}
.badge.on{background:rgba(74,222,128,.15);color:var(--ok)}
.badge.off{background:rgba(251,113,133,.15);color:var(--bad)}
form{display:inline-block;margin:0}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
.row input,.row select{min-width:0}
.flash{border-radius:10px;padding:10px 14px;margin:10px 0}
.flash.err{background:rgba(251,113,133,.12);border:1px solid var(--bad);color:var(--bad)}
.flash.info{background:rgba(110,168,254,.1);border:1px solid var(--acc);color:var(--acc)}
.hint{color:var(--dim);font-size:12.5px}
@media(max-width:760px){body{flex-direction:column}aside{width:100%;height:auto;position:static;display:flex;flex-wrap:wrap;align-items:center;gap:4px}aside h1{margin-right:8px}aside a{padding:6px 10px}main{padding:14px}}
"""

# ---------- 加密 DNS 攔截(DoT 853 / DoH 443) ----------
# 設計:DoT 全部重導向到內建終結器;DoH 只重導向已知 DoH 伺服器 IP(集合見 NFT),
# SNI 分流器對 DoH 主機名解 TLS 並回答 /dns-query,其餘流量原樣透傳(pinned 應用不受影響)。
# 客戶端信任本面板 CA → 解密回答;不信任 → 連線失敗並回落 :53(仍被攔截)。
CA_DIR = BASE / 'ca'
DOH_HOSTS = {x.strip().lower() for x in os.environ.get('DNSPANEL_DOH_HOSTS', '').split(',') if x.strip()} or {
    'dns.google', 'dns.google.com', 'cloudflare-dns.com', '1dot1dot1dot1.cloudflare-dns.com',
    'mozilla.cloudflare-dns.com', 'dns.quad9.net', 'dns.nextdns.io', 'doh.opendns.com',
    'doh.cleanbrowsing.org', 'dns.adguard-dns.com', 'dns.adguard.com', 'doh.pub',
    'dns.alidns.com', 'doh.aliyun.com',
}
ENC_STATS = {'dot': 0, 'doh': 0}
_cert_cache: dict[str, tuple[str, str]] = {}

def ensure_ca():
    """生成面板 CA 與伺服器金鑰(冪等;檔案已存在則沿用)。"""
    if DRY: return
    crt, key, skey = CA_DIR / 'ca.crt', CA_DIR / 'ca.key', CA_DIR / 'server.key'
    if crt.exists() and key.exists() and skey.exists(): return
    CA_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(CA_DIR, 0o700)
    run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '3650',
         '-keyout', str(key), '-out', str(crt), '-subj', '/CN=DNS-web Local CA/O=DNS-web',
         '-addext', 'basicConstraints=critical,CA:TRUE',
         '-addext', 'keyUsage=critical,keyCertSign,cRLSign'])
    if not skey.exists():
        run(['openssl', 'genrsa', '-out', str(skey), '2048'])
    os.chmod(key, 0o600); os.chmod(skey, 0o600)

def _san(sni):
    try:
        ipaddress.ip_address(sni); return 'IP:' + sni
    except ValueError:
        return 'DNS:' + sni

def cert_for(sni):
    """為 SNI 動態簽發證書(快取於 CA_DIR/certs);回傳 (cert, key) 路徑。"""
    sni = (sni or 'localhost').lower().strip('.')[:100]
    if sni in _cert_cache: return _cert_cache[sni]
    if DRY: return ('', '')
    ensure_ca()
    safe = re.sub(r'[^a-z0-9.\-]', '_', sni)
    crt = CA_DIR / 'certs' / (safe + '.crt')
    key = CA_DIR / 'server.key'
    if not crt.exists():
        certs = CA_DIR / 'certs'; certs.mkdir(parents=True, exist_ok=True)
        csr, ext = certs / (safe + '.csr'), certs / (safe + '.ext')
        ext.write_text('subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' % _san(sni))
        try:
            run(['openssl', 'req', '-new', '-key', str(key), '-out', str(csr), '-subj', '/CN=' + sni])
            run(['openssl', 'x509', '-req', '-in', str(csr), '-CA', str(CA_DIR / 'ca.crt'),
                 '-CAkey', str(CA_DIR / 'ca.key'), '-CAcreateserial', '-days', '825',
                 '-extfile', str(ext), '-out', str(crt)])
        finally:
            csr.unlink(missing_ok=True); ext.unlink(missing_ok=True)
    pair = (str(crt), str(key))
    _cert_cache[sni] = pair
    return pair

def parse_sni(data):
    """從 TLS ClientHello 位元組提取 SNI;不是 ClientHello 或解析失敗回 None。"""
    try:
        if len(data) < 5 or data[0] != 0x16: return None
        pos = 5
        if data[pos] != 1: return None
        pos += 4 + 2 + 32
        sid_len = data[pos]; pos += 1 + sid_len
        cs_len = struct.unpack_from('!H', data, pos)[0]; pos += 2 + cs_len
        cm_len = data[pos]; pos += 1 + cm_len
        ext_total = struct.unpack_from('!H', data, pos)[0]; pos += 2
        end = min(len(data), pos + ext_total)
        while pos + 4 <= end:
            etype, elen = struct.unpack_from('!HH', data, pos); pos += 4
            if pos + elen > end: return None
            if etype == 0:
                nlen = struct.unpack_from('!H', data, pos + 3)[0]
                return data[pos + 5:pos + 5 + nlen].decode('ascii', 'replace').lower()
            pos += elen
        return None
    except (IndexError, struct.error):
        return None

def local_resolve(packet):
    """把封包餵給本面板的解析鏈(5353),回傳回應位元組。"""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(4)
        s.sendto(packet, ('127.0.0.1', 5353))
        return s.recv(65535)

def _log_enc(route, packet, logger):
    try: name, qtype, _, _ = parse_question(packet)
    except ValueError: name, qtype = '-', '-'
    try: logger.info('%s %s %s %s', '127.0.0.1', name, qtype, route)
    except Exception: pass

class DoTHandler(socketserver.BaseRequestHandler):
    """DNS over TLS 終結:解 TLS → 解析 DNS-over-TCP 框架 → 本面板解析。"""
    def handle(self):
        sock = self.request
        sock.settimeout(10)
        try:
            head = sock.recv(4096, socket.MSG_PEEK)
            sni = parse_sni(head) or 'localhost'
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*cert_for(sni))
            def cb(sslsock, server_name, _ctx):
                if server_name:
                    try: sslsock.context.load_cert_chain(*cert_for(server_name))
                    except Exception: pass
            ctx.sni_callback = cb
            conn = ctx.wrap_socket(sock, server_side=True)
        except (OSError, ssl.SSLError):
            return
        with conn:
            conn.settimeout(10)
            while True:
                try:
                    size = struct.unpack('!H', recv_exact(conn, 2))[0]
                    packet = recv_exact(conn, size)
                    answer = local_resolve(packet)
                    conn.sendall(struct.pack('!H', len(answer)) + answer)
                    ENC_STATS['dot'] += 1
                    _log_enc('dot', packet, self.server.logger)
                except (OSError, ValueError, ConnectionError):
                    return

class DoHHandler(socketserver.BaseRequestHandler):
    """443 SNI 分流:DoH 主機名 → 解 TLS 回答 /dns-query;其他 → 原樣透傳(不碰 TLS)。"""
    def handle(self):
        sock = self.request
        sock.settimeout(10)
        try:
            head = sock.recv(4096, socket.MSG_PEEK)
            sni = parse_sni(head) if head[:1] == b'\x16' else None
        except OSError:
            return
        if sni not in DOH_HOSTS:
            return self._relay(sock)
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.set_alpn_protocols(['http/1.1'])
            ctx.load_cert_chain(*cert_for(sni))
            conn = ctx.wrap_socket(sock, server_side=True)
        except (OSError, ssl.SSLError):
            return
        with conn:
            conn.settimeout(10)
            try: self._http(conn, sni)
            except (OSError, ValueError, ConnectionError): pass

    def _relay(self, sock):
        """非 DoH 的 443 流量:連回原目的位址原樣轉發(不中斷 pinning 應用)。"""
        try:
            dst = original_destination(sock)
            if not dst:
                record_health_event('relay: 取不到原始目的位址(SO_ORIGINAL_DST 失敗)')
                return
            up = socket.socket(dst[0], socket.SOCK_STREAM)
            up.settimeout(10)
            try: up.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, 0x444e53)  # 出站不再被重導向
            except (AttributeError, OSError): pass
            up.connect(dst[1])
            def pump(a, b):
                try:
                    while True:
                        data = a.recv(65536)
                        if not data: break
                        b.sendall(data)
                except OSError: pass
                finally:
                    try: b.shutdown(socket.SHUT_WR)
                    except OSError: pass
            t = threading.Thread(target=pump, args=(sock, up), daemon=True)
            t.start()
            pump(up, sock)
            t.join(timeout=5)
            up.close()
        except OSError as error:
            record_health_event('relay 失敗:%s' % error)

    def _http(self, conn, sni):
        """極簡 HTTP/1.1:處理 POST/GET /dns-query(application/dns-message)。"""
        buf = b''
        while b'\r\n\r\n' not in buf:
            chunk = conn.recv(4096)
            if not chunk: return
            buf += chunk
            if len(buf) > 65536: return
        head, _, rest = buf.partition(b'\r\n\r\n')
        lines = head.decode('latin-1').split('\r\n')
        try: method, target, _ver = lines[0].split(' ', 2)
        except ValueError: return
        headers = {}
        for line in lines[1:]:
            k, _, v = line.partition(':')
            headers[k.strip().lower()] = v.strip()
        path, _, query = target.partition('?')
        if path != '/dns-query':
            conn.sendall(b'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            return
        if method == 'POST':
            try: length = int(headers.get('content-length', '0'))
            except ValueError: length = 0
            if length <= 0 or length > 65535: return
            body = rest
            while len(body) < length:
                chunk = conn.recv(length - len(body))
                if not chunk: return
                body += chunk
            packet = body[:length]
        elif method == 'GET':
            params = parse_qs(query)
            raw = params.get('dns', [''])[0]
            if not raw: return
            pad = '=' * (-len(raw) % 4)
            packet = base64.urlsafe_b64decode(raw + pad)
        else:
            conn.sendall(b'HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            return
        answer = local_resolve(packet)
        ENC_STATS['doh'] += 1
        _log_enc('doh', packet, self.server.logger)
        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: '
                     + str(len(answer)).encode() + b'\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n' + answer)

def original_destination(sock):
    """取回 REDIRECT 前的目的位址(SO_ORIGINAL_DST)。"""
    try:
        raw = sock.getsockopt(socket.SOL_IP, 80, 16)
        port = struct.unpack('!H', raw[2:4])[0]
        return (socket.AF_INET, (socket.inet_ntoa(raw[4:8]), port))
    except OSError:
        pass
    try:
        raw = sock.getsockopt(socket.IPPROTO_IPV6, 80, 28)
        port = struct.unpack('!H', raw[2:4])[0]
        return (socket.AF_INET6, (socket.inet_ntop(socket.AF_INET6, raw[8:24]), port, 0, 0))
    except OSError:
        return None

class _EncTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

ENC_SERVERS: list = []
APP_LOGGER = None

def start_enc_servers(logger=None):
    """啟動 DoT(8853)與 DoH(8443)監聽;僅綁 loopback(nft REDIRECT 落點)。"""
    global APP_LOGGER
    if logger is not None: APP_LOGGER = logger
    logger = APP_LOGGER
    if ENC_SERVERS: return ENC_SERVERS
    if not enc_desired(): return []
    servers = ENC_SERVERS
    try:
        ensure_ca()
    except Exception as error:
        logging.error('CA 生成失敗,加密 DNS 攔截停用:%s', error)
        return []
    for port, handler in ((8853, DoTHandler), (8443, DoHHandler)):
        try:
            srv = _EncTCPServer(('127.0.0.1', port), handler)
            srv.logger = logger
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            servers.append(srv)
        except OSError as error:
            logging.error('加密 DNS 監聽 %d 失敗:%s', port, error)
    return servers

def stop_enc_servers():
    """停止 DoT/DoH 監聽(開關關閉時)。"""
    global ENC_SERVERS
    for srv in ENC_SERVERS:
        try: srv.shutdown(); srv.server_close()
        except Exception: pass
    ENC_SERVERS = []

def status_snapshot(tail_lines=50):
    try: status = nsd_status_text()
    except subprocess.CalledProcessError as e: status = e.stderr or e.stdout or '未運行'
    enabled = nft_enabled()
    auto_disabled = (BASE / 'health-autodisabled').exists()
    log = Path(os.environ.get('DNSPANEL_LOGDIR', '/var/log/dnspanel')) / 'queries.log'
    try:
        with log.open('rb') as stream:
            stream.seek(0, 2); stream.seek(max(0, stream.tell() - 200000)); tail = stream.read().decode('utf-8', 'replace').splitlines()[-tail_lines:]
    except OSError: tail = []
    nsd_ok = 'active' in status or 'started' in status
    with DNS_CACHE_LOCK: cache_stats = dict(DNS_CACHE_STATS)
    return {'nsd': status.strip().splitlines()[-1] if status.strip() else 'unknown', 'nsd_ok': nsd_ok,
            'hijack': enabled, 'health_failed': bool(HEALTH['failed']), 'autodisabled': auto_disabled,
            'message': HEALTH.get('message', ''), 'desired': hijack_desired(),
            'enc': dict(ENC_STATS), 'enc_enabled': enc_desired(),
            'zones': len(zone_names()), 'cache': cache_stats, 'acl': _acl_spec, 'log': tail}

def layout(body, nav="status", flash=None, flash_kind="info"):
    fl = '<div class="flash ' + ('err' if flash_kind == 'err' else 'info') + '">' + esc(flash) + '</div>' if flash else ''
    def link(href, key, label):
        return '<a href="' + href + '" class="' + ('on' if nav == key else '') + '">' + label + '</a>'
    return ('<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>DNS-web</title>'
            '<style>' + CSS + '</style>'
            '<aside><h1>🛰 DNS 攔截</h1><div class="sub">hijack panel</div>'
            + link('/', 'status', '📊 總覽')
            + link('/zones', 'zones', '🗂 區域管理')
            + link('/log', 'log', '📜 查詢日誌')
            + link('/password', 'password', '🔑 修改密碼')
            + '</aside><main>' + fl + body + '</main></html>')

STATUS_JS = """
<script>
async function refreshStatus(){
  try{
    const r = await fetch('/status.json',{cache:'no-store'});
    if(!r.ok) return;
    const s = await r.json();
    const q = document.getElementById('qlog');
    if(q) q.textContent = (s.log||[]).join('\\n');
    const nsd = document.getElementById('st-nsd');
    if(nsd){ nsd.textContent = s.nsd; nsd.className = 'v ' + (s.nsd_ok?'ok':'bad'); }
    const b = document.getElementById('st-hijack-badge');
    if(b){ b.textContent = s.hijack?'已啟用':'已停用'; b.className = 'badge ' + (s.hijack?'on':'off'); }
    const h = document.getElementById('st-health');
    if(h){ const bad = s.health_failed||s.autodisabled; h.textContent = bad?'異常':'正常'; h.className = 'v ' + (bad?'bad':'ok'); }
    const m = document.getElementById('st-msg');
    if(m) m.textContent = s.message||'';
    const z = document.getElementById('st-zones');
    if(z) z.textContent = s.zones + ' 個';
    const c = document.getElementById('st-cache');
    if(c){ c.textContent = (s.cache||{}).size + ' 條';
      const hint = document.getElementById('st-cache-hint');
      if(hint) hint.textContent = '命中 ' + (s.cache||{}).hits + ' / 未中 ' + (s.cache||{}).misses; }
    const e = document.getElementById('st-enc');
    if(e && s.enc) e.textContent = 'DoT ' + s.enc.dot + ' · DoH ' + s.enc.doh;
    const eb = document.getElementById('st-enc-badge');
    if(eb){ eb.textContent = s.enc_enabled ? '已啟用' : '已停用'; eb.className = 'badge ' + (s.enc_enabled ? 'on' : 'off'); }
  }catch(e){}
}
setInterval(refreshStatus, 10000);
</script>
"""

LOG_JS = """
<script>
let paused = false;
const pre = document.getElementById('qlog');
let allLines = [];
function render(){
  const f = (document.getElementById('logfilter').value||'').toLowerCase();
  const lines = f ? allLines.filter(l=>l.toLowerCase().includes(f)) : allLines;
  pre.textContent = lines.join('\\n');
}
async function refreshLog(){
  if(paused) return;
  try{
    const r = await fetch('/log.json?n=300',{cache:'no-store'});
    if(!r.ok) return;
    const j = await r.json();
    allLines = j.log||[];
    render();
  }catch(e){}
}
document.getElementById('logfilter').addEventListener('input', render);
setInterval(refreshLog, 5000);
refreshLog();
</script>
"""

PWJS = """
<script>
document.querySelectorAll('input[type=password]').forEach(inp=>{
  const b=document.createElement('button');b.type='button';b.className='mini ghost';b.textContent='顯示';
  b.onclick=()=>{const show=inp.type==='password';inp.type=show?'text':'password';b.textContent=show?'隱藏':'顯示';};
  inp.insertAdjacentElement('afterend',b);
});
</script>
"""

# login 頁獨立(無側欄)
def login_page(err=None):
    e = '<div class="flash err">' + esc(err) + '</div>' if err else ''
    return ('<!doctype html><html lang="zh-Hant"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>登入 — DNS-web</title>'
            '<style>' + CSS + '</style><body><main style="margin:auto;max-width:360px;width:100%">'
            '<div class="card" style="text-align:center;padding:34px"><h1 style="margin:0 0 4px">🛰 DNS 攔截面板</h1>'
            '<div class="hint" style="margin-bottom:20px">輸入密碼以繼續</div>' + e +
            '<form method="post" action="/login" style="display:block">'
            '<input type="password" name="password" placeholder="密碼" required style="width:100%;box-sizing:border-box;text-align:center;margin-bottom:10px">'
            '<button style="width:100%">登 入</button></form></div>' + PWJS + '</main></body></html>')

class Web(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): logging.info('web %s', fmt % args)
    def send_page(self, body, status=200, cookie=None, raw=False):
        data = body.encode('utf-8') if raw else layout(body).encode('utf-8')
        self.send_response(status); self.send_header('Content-Type', 'text/html; charset=utf-8'); self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store'); self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('X-Frame-Options', 'DENY'); self.send_header('Referrer-Policy', 'no-referrer'); self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        if cookie: self.send_header('Set-Cookie', cookie)
        self.end_headers(); self.wfile.write(data)

    def send_json(self, obj, status=200):
        data = json.dumps(obj, ensure_ascii=False).encode('utf-8')
        self.send_response(status); self.send_header('Content-Type', 'application/json; charset=utf-8'); self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store'); self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('X-Frame-Options', 'DENY'); self.send_header('Referrer-Policy', 'no-referrer')
        self.end_headers(); self.wfile.write(data)
    def session(self):
        c = cookies.SimpleCookie()
        try: c.load(self.headers.get('Cookie', '')); token = c['session'].value
        except (KeyError, cookies.CookieError): return None
        with LOCK:
            item = SESSIONS.get(token)
            if item and item['expires'] > time.time(): return item
            SESSIONS.pop(token, None)
        return None
    def form(self, action, inner, session):
        return '<form method="post" action="' + action + '"><input type="hidden" name="csrf" value="' + esc(session['csrf']) + '">' + inner + '</form>'
    def get_data(self):
        length = int(self.headers.get('Content-Length', '0'))
        if length < 0 or length > 1048576: raise ValueError('表單過大')
        return {k: v[-1] for k,v in parse_qs(self.rfile.read(length).decode('utf-8'), keep_blank_values=True).items()}
    def do_HEAD(self):
        # 健康探測/監控用:回應與 GET 相同的頭,不送 body。
        try:
            path = urlsplit(self.path).path
            self.send_response(200 if path in ('/', '/login') else 404)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Cache-Control', 'no-store'); self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('X-Frame-Options', 'DENY'); self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.send_header('Content-Length', '0')
            self.end_headers()
        except (BrokenPipeError, ConnectionError):
            pass

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == '/login':
            self.send_page(login_page(), raw=True); return
        if path == '/ca.crt':
            try:
                data = (CA_DIR / 'ca.crt').read_bytes()
            except OSError:
                self.send_page('CA 尚未生成', 404); return
            self.send_response(200); self.send_header('Content-Type', 'application/x-x509-ca-cert')
            self.send_header('Content-Disposition', 'attachment; filename="dnspanel-ca.crt"')
            self.send_header('Content-Length', str(len(data))); self.send_header('Cache-Control', 'no-store')
            self.end_headers(); self.wfile.write(data); return
        session = self.session()
        if not session: self.send_response(303); self.send_header('Location','/login'); self.end_headers(); return
        try:
            if path == '/':
                snap = status_snapshot()
                f = self.form('/toggle', '<button name="enable" value="' + ('0' if snap['hijack'] else '1') + '">' + ('停用攔截' if snap['hijack'] else '啟用攔截') + '</button>', session)
                hi = '已啟用' if snap['hijack'] else '已停用'
                body = '<div class="grid">'
                body += '<div class="card stat"><div class="k">NSD 權威 DNS</div><div class="v ' + ('ok' if snap['nsd_ok'] else 'bad') + '" id="st-nsd">' + esc(snap['nsd']) + '</div></div>'
                body += '<div class="card stat"><div class="k">DNS 攔截</div><div class="v"><span class="badge ' + ('on' if snap['hijack'] else 'off') + '" id="st-hijack-badge">' + hi + '</span></div></div>'
                body += '<div class="card stat"><div class="k">健康檢查</div><div class="v ' + ('ok' if not (snap['health_failed'] or snap['autodisabled']) else 'bad') + '" id="st-health">' + ('正常' if not snap['health_failed'] else '異常') + '</div>'
                if snap['autodisabled']: body += '<div class="hint" style="color:var(--warn)">⚠ 曾因故障自動停用，請重新啟用</div>'
                body += '<div class="hint" id="st-msg">' + esc(snap.get('message') or '') + '</div>'
                body += '</div>'
                body += '<div class="grid">'
                body += '<div class="card stat"><div class="k">自訂區域</div><div class="v" id="st-zones">' + str(snap['zones']) + ' 個</div></div>'
                body += '<div class="card stat"><div class="k">轉發快取</div><div class="v" id="st-cache">' + str(snap['cache'].get('size', 0)) + ' 條</div><div class="hint" id="st-cache-hint">命中 ' + str(snap['cache'].get('hits', 0)) + ' / 未中 ' + str(snap['cache'].get('misses', 0)) + '</div></div>'
                enc_on = snap.get('enc_enabled', False)
                enc_form = self.form('/toggle-enc', '<button name="enable" value="' + ('0' if enc_on else '1') + '" class="mini ghost">' + ('停用加密攔截' if enc_on else '啟用加密攔截') + '</button>', session)
                body += '<div class="card stat"><div class="k">加密 DNS 攔截</div><div class="v"><span class="badge ' + ('on' if enc_on else 'off') + '" id="st-enc-badge">' + ('已啟用' if enc_on else '已停用') + '</span> <span id="st-enc" class="hint">DoT ' + str(snap['enc'].get('dot', 0)) + ' · DoH ' + str(snap['enc'].get('doh', 0)) + '</span></div><div class="hint">' + enc_form + ' CA:<a href="/ca.crt" style="color:var(--acc)">ca.crt</a>(信任後加密查詢可解密回答)</div></div>'
                body += '</div>'
                body += '<div class="card">' + f + '<span class="hint">ACL:' + esc(snap['acl']) + ' · 攔截非 loopback 明文 53 埠；DoH(443) 不在範圍。攔截狀態會被記住（重啟/自修復後自動恢復）；首次需手動啟用。</span></div>'
                body += '<h2>最近查詢 <span class="hint">(10 秒局部刷新)</span> <a href="/log" style="font-size:13px;color:var(--acc)">📜 完整日誌 →</a></h2><pre id="qlog">' + esc('\n'.join(snap['log'])) + '</pre>'
                body += STATUS_JS
            elif path == '/status.json':
                self.send_json(status_snapshot()); return
            elif path == '/log':
                body = '<h2>查詢日誌 <span class="hint">(最近 300 筆 · 5 秒自動刷新)</span></h2>' \
                    + '<div class="card"><input id="logfilter" placeholder="過濾：IP / 域名 / 路由(即時,不區分大小寫)" style="width:100%;box-sizing:border-box;margin-bottom:8px"><pre id="qlog" style="max-height:560px">載入中…</pre>' \
                    + '<div class="hint">路由說明:forwarded=轉發上游 · 區域名=自訂權威回答 · (cache)=快取命中 · acl-drop=來源被拒</div></div>' + LOG_JS
            elif path == '/log.json':
                qs = parse_qs(urlsplit(self.path).query)
                try: n = min(1000, max(10, int(qs.get('n', ['300'])[0])))
                except ValueError: n = 300
                self.send_json({'log': status_snapshot(n)['log']}); return
            elif path == '/zones':
                zs = zone_names()
                items = ''.join('<tr><td><a href="/zone?name=' + esc(z) + '" style="color:var(--acc);text-decoration:none;font-weight:600">' + esc(z) + '</a></td><td>' + str(record_count(z)) + ' 筆</td><td style="text-align:right"><a href="/zone?name=' + esc(z) + '"><button class="mini ghost">管理 →</button></a></td></tr>' for z in zs)
                body = '<h2>自訂區域</h2><div class="card"><table>' + (''.join(items) if items else '<tr><td class="hint">尚無區域 — 在下方新增第一個</td></tr>') + '</table></div>'
                body += '<h2>新增區域</h2><div class="card">' + self.form('/create', '<div class="row"><input name="zone" placeholder="example.test" required style="flex:1;min-width:220px"><button>＋ 建立區域</button></div><div class="hint">建立後自動生成 SOA/NS，立即生效</div>', session) + '</div>'
            elif path == '/zone':
                qs = parse_qs(urlsplit(self.path).query); zone = qs.get('name', [''])[0]; data = load_managed(zone); edit_i = qs.get('edit', [''])[0]
                rows = ''
                for i,r in enumerate(data['records']):
                    rows += '<tr><td class="mono">' + esc(r[0]) + '</td><td>' + esc(r[1]) + '</td><td class="mono">' + esc(r[2]) + '</td><td>' + esc(r[3]) + '</td><td style="white-space:nowrap">' + '<a href="/zone?name=' + esc(zone) + '&edit=' + str(i) + '"><button class="mini ghost" type="button">編輯</button></a> ' + self.form('/delete-record', '<input type="hidden" name="zone" value="' + esc(zone) + '"><button class="mini danger" name="index" value="' + str(i) + '" onclick="return confirm(&#39;刪除這筆記錄？&#39;)">刪除</button>', session) + '</td></tr>'
                edit_form = ''
                if edit_i.isdigit() and int(edit_i) < len(data['records']):
                    er = data['records'][int(edit_i)]
                    edit_form = '<h2>編輯紀錄 #' + esc(edit_i) + '</h2><div class="card">' + self.form('/edit-record', '<input type="hidden" name="zone" value="' + esc(zone) + '"><input type="hidden" name="index" value="' + esc(edit_i) + '"><div class="row"><input name="owner" value="' + esc(er[0]) + '" required><select name="kind">' + ''.join('<option ' + ('selected' if x == er[1] else '') + '>' + x + '</option>' for x in ('A','AAAA','TXT','CNAME','NS','MX')) + '</select><input name="value" value="' + esc(er[2]) + '" required style="flex:1;min-width:180px"><input name="ttl" value="' + esc(er[3]) + '" size="6"><button>儲存</button><a href="/zone?name=' + esc(zone) + '"><button class="ghost" type="button">取消</button></a></div>', session) + '</div>'
                body = edit_form + '<h1 class="mono">' + esc(zone) + '</h1><p class="hint">SOA serial：' + esc(data['serial']) + '；NS：ns1.' + esc(zone) + '</p><table><tr><th>名稱</th><th>類型</th><th>值</th><th>TTL</th><th style="width:130px"></th></tr>' + rows + '</table>' + self.form('/record', '<input type="hidden" name="zone" value="' + esc(zone) + '"><input name="owner" placeholder="完整名稱或 @" required><select name="kind">' + ''.join('<option>' + x + '</option>' for x in ('A','AAAA','TXT','CNAME','NS','MX')) + '</select><input name="value" placeholder="值" required><input name="ttl" value="300" size="6"><button>新增紀錄</button>', session)
                body += '<h2>修改紀錄</h2>' + self.form('/edit-record', '<input type="hidden" name="zone" value="' + esc(zone) + '"><input name="index" type="number" min="0" placeholder="紀錄序號（從 0 開始）" required><input name="owner" placeholder="完整名稱或 @" required><select name="kind">' + ''.join('<option>' + x + '</option>' for x in ('A','AAAA','TXT','CNAME','NS','MX')) + '</select><input name="value" placeholder="值" required><input name="ttl" value="300" size="6"><button>儲存</button>', session)
                raw_rows = ''
                for i, raw in enumerate(data.get('raw_records', [])):
                    raw_rows += self.form('/raw-record', '<input type="hidden" name="zone" value="' + esc(zone) + '"><input type="hidden" name="index" value="' + str(i) + '"><input name="raw" value="' + esc(raw) + '" size="80"><button name="action" value="save">儲存</button><button name="action" value="delete">刪除</button>', session)
                if raw_rows: body += '<h2>原始 DNS 記錄</h2><p>這些記錄的內容以 NSD 正規化格式保留。</p>' + raw_rows
                body += '<h2>SOA</h2>' + self.form('/soa', '<input type="hidden" name="zone" value="' + esc(zone) + '">' + ''.join('<input name="' + k + '" value="' + esc(v) + '" required>' for k,v in zip(('primary','mailbox','refresh','retry','expire','minimum'), data.get('soa', ['ns1.' + zone, 'hostmaster.' + zone, 3600, 600, 604800, 300]))) + '<button>儲存 SOA</button>', session)
                body += self.form('/delete-zone', '<input type="hidden" name="zone" value="' + esc(zone) + '"><button class="danger" onclick="return confirm(&#39;確定刪除整個區域？此操作不可恢復！&#39;)">刪除區域</button>', session)
            elif path == '/password':
                body = '<h1>修改密碼</h1>' + self.form('/password', '<div class="row"><input type="password" name="old" placeholder="目前密碼" required></div><div class="row"><input type="password" name="new" placeholder="新密碼（至少 12 字元）" required minlength="12"><button>修改</button></div>', session) + PWJS
            else: self.send_page('找不到頁面', 404); return
            self.send_page(body)
        except Exception as e: self.send_page('<p class="bad">' + esc(e) + '</p>', 400)
    def do_POST(self):
        path = urlsplit(self.path).path
        try:
            data = self.get_data()
            if path == '/login':
                ip = self.client_address[0]; now = time.time()
                def _login_fail(msg): self.send_page(login_page(msg), status=401, raw=True)
                with LOCK:
                    recent, locked = FAILURES.get(ip, ([], 0))
                    recent = [t for t in recent if t > now - 60]
                    if locked > now: _login_fail('登入暫時鎖定，請 10 分鐘後再試'); return
                    if not password_ok(data.get('password','')):
                        recent.append(now); FAILURES[ip] = (recent, now + 600 if len(recent) >= 5 else 0)
                        _login_fail('密碼錯誤'); return
                    FAILURES.pop(ip, None)
                    token = secrets.token_urlsafe(32); SESSIONS[token] = {'csrf': secrets.token_urlsafe(32), 'expires': now + 28800}
                self.send_response(303); self.send_header('Location','/'); self.send_header('Set-Cookie','session=' + token + '; HttpOnly; SameSite=Strict; Path=/'); self.end_headers(); return
            session = self.session()
            if not session or not hmac.compare_digest(session['csrf'], data.get('csrf','')): raise ValueError('認證或 CSRF 驗證失敗')
            with LOCK:
                if path == '/toggle':
                    if data.get('enable') == '1':
                        enable_nft(); set_hijack_desired(True)
                    else:
                        disable_nft(); set_hijack_desired(False)
                elif path == '/toggle-enc':
                    on = data.get('enable') == '1'
                    set_enc_desired(on)
                    if on:
                        start_enc_servers()
                        if hijack_desired(): load_nft_rules()
                    else:
                        if hijack_desired(): load_nft_rules()
                        stop_enc_servers()
                elif path == '/create':
                    create_zone(data.get('zone',''))
                elif path in ('/record','/delete-record','/edit-record','/soa','/raw-record'):
                    zone = data['zone']; obj = load_managed(zone)
                    if path in ('/record','/edit-record'):
                        record = [data['owner'], data['kind'], data['value'], int(data['ttl'])]
                        validate_record(zone, *record)
                        if path == '/record': obj['records'].append(record)
                        else:
                            index = int(data['index'])
                            if not 0 <= index < len(obj['records']): raise ValueError('記錄不存在')
                            obj['records'][index] = record
                    elif path == '/raw-record':
                        index = int(data['index']); raw_records = obj.get('raw_records', [])
                        if not 0 <= index < len(raw_records): raise ValueError('記錄不存在')
                        if data.get('action') == 'delete': raw_records.pop(index)
                        elif data.get('action') == 'save': raw_records[index] = data.get('raw', '').strip()
                        else: raise ValueError('未知操作')
                    elif path == '/soa':
                        obj['soa'] = [data[k] for k in ('primary','mailbox','refresh','retry','expire','minimum')]
                    else:
                        index = int(data['index'])
                        if not 0 <= index < len(obj['records']): raise ValueError('記錄不存在')
                        obj['records'].pop(index)
                    commit_records(zone, obj)
                elif path == '/delete-zone':
                    zone = data['zone']; load_managed(zone)
                    existing = {x.strip().rstrip('.').lower() for x in (BASE / 'existing-zones.txt').read_text(encoding='utf-8').splitlines()}
                    if zone.rstrip('.').lower() in existing:
                        delete_external_zone(zone)
                        zone_metadata_path(zone).unlink(missing_ok=True)
                    else:
                        p = zone_file(zone); old = p.read_text(encoding='utf-8'); p.unlink()
                        try: rewrite_include(); reload_nsd()
                        except Exception:
                            atomic(p, old); rewrite_include(); reload_nsd(); raise
                        zone_metadata_path(zone).unlink(missing_ok=True)
                elif path == '/password':
                    if not password_ok(data.get('old','')): raise ValueError('目前密碼錯誤')
                    if len(data.get('new','')) < 12: raise ValueError('新密碼至少 12 字元')
                    atomic(CONFIG, json.dumps(password_data(data['new'])), 0o600); SESSIONS.clear()
                else: raise ValueError('未知操作')
            self.send_response(303); self.send_header('Location', '/zones' if path in ('/create','/delete-zone') else '/zone?name=' + data['zone'] if path in ('/record','/delete-record','/edit-record','/soa','/raw-record') else '/'); self.end_headers()
        except Exception as e:
            message = e.stderr if isinstance(e, subprocess.CalledProcessError) and e.stderr else str(e)
            self.send_page('<p class="bad">' + esc(message) + '</p><a href="javascript:history.back()">返回</a>', 400)

def main():
    global NFTFILE
    parser = argparse.ArgumentParser(); parser.add_argument('--listen', default='127.0.0.1'); parser.add_argument('--init', action='store_true'); parser.add_argument('--watchdog', action='store_true'); args = parser.parse_args()
    BASE.mkdir(parents=True, exist_ok=True)
    initial = init_config()
    if initial: print('初始密碼：' + initial + '，請登入後修改', flush=True)
    if args.init: return
    if args.watchdog:
        healthcheck()
        return
    # 攔截規則不存放在 nftables 的開機 include 目錄;但「使用者要求的狀態」會被記住:
    # 曾啟用過 → 重啟後自動還原攔截(自修復),而不是每次啟動都把它關掉。
    NFTFILE = BASE / 'dnshijack.nft'
    if not hijack_desired():
        try: disable_nft()
        except Exception as e: print('停用舊攔截規則失敗：' + str(e), flush=True); raise
    logdir = Path(os.environ.get('DNSPANEL_LOGDIR', '/var/log/dnspanel')); logdir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger('dnsqueries'); logger.setLevel(logging.INFO)
    handler = RotatingFileHandler(logdir / 'queries.log', maxBytes=10*1024*1024, backupCount=1, encoding='utf-8'); handler.setFormatter(logging.Formatter('%(asctime)s %(message)s')); logger.addHandler(handler)
    try:
        proxy = Proxy('::', 5353, str(ZONES), logger)
    except OSError as error:
        if error.errno not in (socket.EAFNOSUPPORT if hasattr(socket, 'EAFNOSUPPORT') else 97, 97, 10047): raise
        proxy = Proxy('0.0.0.0', 5353, str(ZONES), logger)
    proxy.start()
    PROXY_REF.update(proxy=proxy, zone_dir=str(ZONES), logger=logger)
    if hijack_desired():
        try:
            enable_nft()
            HEALTH['message'] = '攔截已依上次狀態自動還原'
            record_health_event(HEALTH['message'])
        except Exception as e:
            HEALTH['message'] = '還原攔截失敗(將持續自動重試):' + str(e)
            record_health_event(HEALTH['message'])
    start_enc_servers(logger)
    threading.Thread(target=healthcheck, daemon=True).start()
    threading.Thread(target=session_sweeper, daemon=True).start()
    try: ThreadingHTTPServer((args.listen, 9553), Web).serve_forever()
    finally:
        try: PROXY_REF['proxy'].close()
        except Exception: pass

if __name__ == '__main__': main()
