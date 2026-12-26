"""
Module Bộ lọc mạng DNS Proxy cục bộ (127.0.0.1:53) và Quản lý DNS Windows an toàn cho Familio Agent.

Đặc điểm kỹ thuật:
- Máy chủ DNS UDP đa luồng (ThreadingUDPServer) dùng thư viện nhẹ `dnslib`.
- Kho phân loại 220+ tên miền sạch (`agent/data/domain_categories.json`) chia 6 nhóm chuẩn Hợp đồng 1:
  education, entertainment, social_media, games, inappropriate (mô phỏng RFC 2606), uncategorized,
  kèm danh sách DoH endpoints và DoH Canary domains.
- Khớp hậu tố tên miền theo ranh giới dấu chấm (`matches_domain`): chặn `tiktok.com` và `m.tiktok.com`
  nhưng không chặn nhầm `my-tiktok.com`.
- Thứ tự ưu tiên xử lý 6 bước:
  1. Fail-Open (`fail_open_active == True`) -> bỏ qua chặn & SafeSearch, forward và vẫn ghi log `domain_query`.
  2. `allowed_domains` -> luôn cho phép đi qua (0 dương tính giả trên tên miền giáo dục).
  3. Đối phó DoH (`doh_canary_domains` & `doh_endpoints`) -> trả `NXDOMAIN` (`RCODE=3`).
  4. `blocked_domains` & `blocked_categories` -> trả `NXDOMAIN` (`RCODE=3`, SOA TTL=60s), ghi `blocked_domain`.
  5. Cưỡng chế SafeSearch & YouTube Restricted (`enforce_safesearch == True`) -> trả `CNAME` kèm `A`/`AAAA`.
  6. RAM TTL Cache (`DNSCache`, tối đa 2000 mục, TTL 30s-600s) & Forward Upstream (`1.1.1.1` -> failover `8.8.8.8`).
- Ghi sự kiện chuẩn lược đồ 7 trường F3 vào `event_queue`, rút gọn tên miền cấp hai (`extract_second_level_domain`)
  và chống trùng sự kiện trong cửa sổ 5.0 giây (`dedup_window_sec = 5.0`).
- `WindowsDnsManager`: sao lưu cấu hình DNS IPv4/IPv6 gốc ra JSON trước khi trỏ về `127.0.0.1`,
  Watchdog chống đổi DNS thủ công, và khôi phục nguyên trạng nhiều lớp (`try...finally`, `atexit`, `signal`, `--restore-dns`).
"""

import argparse
from collections import OrderedDict
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
import ctypes
from dataclasses import dataclass
import json
import logging
import os
from pathlib import Path
import re
import signal
import socket
import socketserver
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

from dnslib import A, AAAA, CNAME, QTYPE, RCODE, RR, SOA, DNSHeader, DNSQuestion, DNSRecord

from agent.config import DATA_DIR
from agent.storage.db import LocalStorage

logger = logging.getLogger(__name__)

# Các mẫu tên/mô tả card mạng ảo & loopback cần bỏ qua khi trỏ DNS Windows
_VIRTUAL_ADAPTER_RE = re.compile(
    r"(vethernet|hyper-v|wsl|vmware|virtualbox|vbox|tailscale|zerotier|loopback|"
    r"wireguard|wintun|tap-windows|npcap|isatap|teredo|bluetooth)",
    re.IGNORECASE,
)


def is_virtual_or_loopback_adapter(alias: str, description: str = "") -> bool:
    """Trả về True nếu card mạng là adapter ảo/VPN/loopback không nên ghi đè DNS hệ thống."""
    return bool(
        _VIRTUAL_ADAPTER_RE.search(str(alias or ""))
        or _VIRTUAL_ADAPTER_RE.search(str(description or ""))
    )

# Đường dẫn mặc định tới kho phân loại tên miền sạch
DEFAULT_CATEGORIES_PATH: Path = (
    Path(__file__).resolve().parent.parent / "data" / "domain_categories.json"
)

# Đường dẫn mặc định lưu bản sao lưu DNS Windows khi chạy thật (nằm trong .runtime/agent/)
DEFAULT_DNS_BACKUP_PATH: Path = DATA_DIR / "dns_backup.json"

# Thư mục tạm an toàn bên trong repository phục vụ chạy thử CLI
REPO_ROOT: Path = Path(__file__).resolve().parents[2]
DEFAULT_TMP_TEST_DIR: Path = REPO_ROOT / ".tmp_test"

# 6 nhóm tên miền chuẩn theo Hợp đồng 1
VALID_CATEGORIES: tuple[str, ...] = (
    "education",
    "entertainment",
    "social_media",
    "games",
    "inappropriate",
    "uncategorized",
)

# Chính sách mặc định cho trẻ 6-11 tuổi khi chưa có policy từ Server
DEFAULT_BLOCKED_CATEGORIES: tuple[str, ...] = ("social_media", "inappropriate")
DEFAULT_ENFORCE_SAFESEARCH: bool = True

# Bảng ánh xạ cưỡng chế SafeSearch & YouTube Restricted Mode
SAFESEARCH_TARGETS: dict[str, str] = {
    "google.com": "forcesafesearch.google.com",
    "www.google.com": "forcesafesearch.google.com",
    "google.com.vn": "forcesafesearch.google.com",
    "www.google.com.vn": "forcesafesearch.google.com",
    "bing.com": "strict.bing.com",
    "www.bing.com": "strict.bing.com",
    "duckduckgo.com": "safe.duckduckgo.com",
    "www.duckduckgo.com": "safe.duckduckgo.com",
    "youtube.com": "restrict.youtube.com",
    "www.youtube.com": "restrict.youtube.com",
    "m.youtube.com": "restrict.youtube.com",
    "youtubei.googleapis.com": "restrict.youtube.com",
    "youtube-nocookie.com": "restrict.youtube.com",
    "www.youtube-nocookie.com": "restrict.youtube.com",
}

# IP dự phòng cho các máy chủ SafeSearch trong trường hợp mạng ngoại tuyến hoặc test không có Internet
SAFESEARCH_FALLBACK_IPS: dict[str, dict[str, str]] = {
    "forcesafesearch.google.com": {
        "A": "216.239.38.120",
        "AAAA": "2001:4860:4802:32::78",
    },
    "restrict.youtube.com": {
        "A": "216.239.38.120",
        "AAAA": "2001:4860:4802:32::78",
    },
    "strict.bing.com": {
        "A": "204.79.197.220",
        "AAAA": "2620:1ec:c11::220",
    },
    "safe.duckduckgo.com": {
        "A": "52.149.246.39",
    },
}

# Danh sách các đuôi tên miền cấp hai kép phổ biến (Public Suffix 2 nhãn)
COMPOUND_PUBLIC_SUFFIXES: frozenset[str] = frozenset({
    "edu.vn",
    "gov.vn",
    "com.vn",
    "org.vn",
    "net.vn",
    "int.vn",
    "ac.vn",
    "pro.vn",
    "info.vn",
    "health.vn",
    "name.vn",
    "biz.vn",
    "ac.uk",
    "co.uk",
    "gov.uk",
    "org.uk",
    "me.uk",
    "net.uk",
    "co.nz",
    "org.nz",
    "ac.nz",
    "govt.nz",
    "com.au",
    "edu.au",
    "gov.au",
    "org.au",
    "net.au",
    "co.jp",
    "ac.jp",
    "go.jp",
    "or.jp",
    "ne.jp",
    "co.kr",
    "ac.kr",
    "go.kr",
    "or.kr",
    "com.sg",
    "edu.sg",
    "gov.sg",
    "org.sg",
    "com.tw",
    "edu.tw",
    "gov.tw",
    "org.tw",
    "com.cn",
    "edu.cn",
    "gov.cn",
    "org.cn",
    "co.in",
    "ac.in",
    "gov.in",
    "org.in",
    "com.br",
    "edu.br",
    "gov.br",
    "org.br",
})

CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def normalize_domain(domain: str | Any) -> str:
    """
    Chuẩn hóa tên miền: chuyển về chữ thường, cắt khoảng trắng và loại bỏ dấu chấm ở đầu/cuối.
    """
    if not domain:
        return ""
    s = str(domain).strip().lower().strip(".")
    return s


def matches_domain(qname: str, rule_domain: str) -> bool:
    """
    So khớp hậu tố tên miền theo ranh giới dấu chấm (Dot-boundary suffix matching).
    Trả về True khi và chỉ khi `qname == rule_domain` hoặc `qname.endswith("." + rule_domain)`.
    Ví dụ:
    - matches_domain("tiktok.com", "tiktok.com") -> True
    - matches_domain("m.tiktok.com", "tiktok.com") -> True
    - matches_domain("my-tiktok.com", "tiktok.com") -> False
    """
    norm_q = normalize_domain(qname)
    norm_rule = normalize_domain(rule_domain)
    if not norm_q or not norm_rule:
        return False
    return norm_q == norm_rule or norm_q.endswith("." + norm_rule)


def find_matching_domain_in_set(
    qname: str,
    domain_set: set[str] | frozenset[str],
) -> str | None:
    """
    Kiểm tra nhanh O(số nhãn dấu chấm) xem `qname` có khớp theo ranh giới dấu chấm
    với bất kỳ tên miền nào trong `domain_set` hay không.
    Trả về tên miền quy tắc khớp cụ thể nhất (dài nhất), hoặc None nếu không khớp.
    Hoàn toàn tương đương với `any(matches_domain(qname, d) for d in domain_set)`.
    """
    norm_q = normalize_domain(qname)
    if not norm_q or not domain_set:
        return None

    labels = norm_q.split(".")
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in domain_set:
            return candidate
    return None


def extract_second_level_domain(qname: str) -> str:
    """
    Trích xuất tên miền cấp hai chuẩn (registrable domain) để ghi vào trường `subject` của sự kiện F3.
    Hỗ trợ các đuôi tên miền kép phổ biến như `.edu.vn`, `.gov.vn`, `.com.vn`, `.ac.uk`, `.co.uk`, `.co.nz`...
    Ví dụ:
    - "www.fit.hcmus.edu.vn" -> "hcmus.edu.vn"
    - "m.tiktok.com" -> "tiktok.com"
    - "kids.nationalgeographic.com" -> "nationalgeographic.com"
    """
    norm = normalize_domain(qname)
    if not norm:
        return "unknown"
    if "://" in norm:
        norm = norm.split("://", 1)[1].split("/", 1)[0].strip(".")

    labels = [lbl for lbl in norm.split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)

    last_two = ".".join(labels[-2:])
    if last_two in COMPOUND_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def load_domain_categories(
    categories_path: Path | str | None = None,
) -> dict[str, Any]:
    """
    Đọc và chuẩn hóa kho dữ liệu phân loại tên miền từ tệp JSON (`agent/data/domain_categories.json`).
    Trả về dict gồm 6 nhóm chuẩn, `doh_endpoints`, và `doh_canary_domains`.
    """
    path = Path(categories_path) if categories_path is not None else DEFAULT_CATEGORIES_PATH
    with open(path, "r", encoding="utf-8") as f:
        raw_data = json.load(f)

    if not isinstance(raw_data, dict):
        raise ValueError("Tệp domain_categories.json phải chứa một JSON object.")

    source_cats = (
        raw_data["categories"]
        if isinstance(raw_data.get("categories"), dict)
        else raw_data
    )

    result: dict[str, list[str]] = {}
    for cat in VALID_CATEGORIES:
        raw_list = source_cats.get(cat, [])
        if not isinstance(raw_list, list):
            raw_list = []
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in raw_list:
            d = normalize_domain(item)
            if d and d not in seen:
                seen.add(d)
                cleaned.append(d)
        result[cat] = cleaned

    for extra_key in ("doh_endpoints", "doh_canary_domains"):
        raw_extra = raw_data.get(extra_key, [])
        if not isinstance(raw_extra, list):
            raw_extra = []
        cleaned_extra: list[str] = []
        seen_extra: set[str] = set()
        for item in raw_extra:
            d = normalize_domain(item)
            if d and d not in seen_extra:
                seen_extra.add(d)
                cleaned_extra.append(d)
        result[extra_key] = cleaned_extra

    return result


@dataclass
class _CacheEntry:
    """Một mục lưu trong bộ nhớ đệm DNS RAM."""

    wire_data: bytes
    expires_at_mono: float
    ttl_sec: int


class DNSCache:
    """
    Bộ nhớ đệm phản hồi DNS trong RAM an toàn đa luồng (thread-safe).
    - Giới hạn tối đa `max_size` mục (mặc định 2000), xoay vòng theo LRU.
    - Giới hạn TTL lưu cache trong khoảng `min_ttl` (30s) đến `max_ttl` (600s).
    - Tự động hết hạn theo `monotonic_fn()`.
    - Tự động cập nhật `Transaction ID` (2 byte đầu của gói DNS) khớp với gói truy vấn mới khi trả từ cache.
    """

    def __init__(
        self,
        max_size: int = 2000,
        min_ttl: int = 30,
        max_ttl: int = 600,
        monotonic_fn: Callable[[], float] | None = None,
    ) -> None:
        self.max_size: int = max(1, int(max_size))
        self.min_ttl: int = max(1, int(min_ttl))
        self.max_ttl: int = max(self.min_ttl, int(max_ttl))
        self._monotonic_fn: Callable[[], float] = monotonic_fn or time.monotonic
        self._lock = threading.RLock()
        self._entries: OrderedDict[tuple[str, str], _CacheEntry] = OrderedDict()
        self.hits: int = 0
        self.misses: int = 0

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def clear(self) -> None:
        """Xóa trắng toàn bộ bộ nhớ đệm ngay lập tức."""
        with self._lock:
            self._entries.clear()

    @staticmethod
    def _make_key(qname: str, qtype: str | int) -> tuple[str, str]:
        norm_name = normalize_domain(qname)
        if isinstance(qtype, int):
            qtype_str = str(QTYPE.get(qtype, str(qtype))).upper()
        else:
            qtype_str = str(qtype).strip().upper()
        return (norm_name, qtype_str)

    @staticmethod
    def _extract_min_ttl(record: DNSRecord, default_ttl: int = 120) -> int:
        ttls: list[int] = [
            int(rr.ttl)
            for rr in (*record.rr, *record.auth, *record.ar)
            if hasattr(rr, "ttl") and isinstance(rr.ttl, (int, float)) and rr.ttl > 0
        ]
        if not ttls:
            return default_ttl
        return min(ttls)

    def put(
        self,
        qname: str,
        qtype: str | int,
        response: bytes | DNSRecord,
        ttl: int | None = None,
    ) -> int:
        """
        Lưu gói phản hồi DNS vào cache với TTL được kẹp trong khoảng [min_ttl, max_ttl].
        Trả về giá trị TTL thực tế đã lưu.
        """
        if isinstance(response, DNSRecord):
            raw_ttl = self._extract_min_ttl(response) if ttl is None else int(ttl)
            wire = bytes(response.pack())
        elif isinstance(response, (bytes, bytearray)):
            wire = bytes(response)
            if len(wire) < 12:
                return 0
            if ttl is None:
                try:
                    parsed = DNSRecord.parse(wire)
                    raw_ttl = self._extract_min_ttl(parsed)
                except Exception:
                    raw_ttl = 120
            else:
                raw_ttl = int(ttl)
        else:
            raise TypeError("response phải là bytes hoặc DNSRecord.")

        clamped_ttl = max(self.min_ttl, min(self.max_ttl, int(raw_ttl)))
        now_mono = float(self._monotonic_fn())
        expires_at = now_mono + float(clamped_ttl)
        key = self._make_key(qname, qtype)

        with self._lock:
            self._entries[key] = _CacheEntry(
                wire_data=wire,
                expires_at_mono=expires_at,
                ttl_sec=clamped_ttl,
            )
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_size:
                self._entries.popitem(last=False)

        return clamped_ttl

    def get(
        self,
        qname: str,
        qtype: str | int,
        request_id: int | None = None,
    ) -> bytes | None:
        """
        Lấy gói phản hồi DNS dạng bytes từ cache.
        Nếu hết hạn hoặc không tồn tại -> tăng `misses` và trả về None.
        Nếu còn hạn -> tăng `hits`, cập nhật 2 byte đầu bằng `request_id` (nếu truyền vào) và trả về bytes.
        """
        key = self._make_key(qname, qtype)
        now_mono = float(self._monotonic_fn())

        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self.misses += 1
                return None

            if now_mono >= entry.expires_at_mono:
                self._entries.pop(key, None)
                self.misses += 1
                return None

            self.hits += 1
            self._entries.move_to_end(key)
            wire = entry.wire_data

        if request_id is not None and len(wire) >= 2:
            tx_id = int(request_id) & 0xFFFF
            return struct.pack("!H", tx_id) + wire[2:]
        return wire

    def get_record(
        self,
        qname: str,
        qtype: str | int,
        request_id: int | None = None,
    ) -> DNSRecord | None:
        """Lấy đối tượng DNSRecord đã parse từ cache (đã cập nhật đúng Transaction ID)."""
        wire = self.get(qname, qtype, request_id=request_id)
        if wire is None:
            return None
        return DNSRecord.parse(wire)


def default_udp_upstream_resolver(
    query_wire: bytes,
    upstream_addr: tuple[str, int],
    timeout_sec: float = 2.0,
) -> bytes:
    """
    Hàm phân giải DNS qua socket UDP tiêu chuẩn gửi tới máy chủ Upstream (ví dụ 1.1.1.1:53 hoặc 8.8.8.8:53).
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(max(0.1, float(timeout_sec)))
        sock.sendto(query_wire, upstream_addr)
        data, _ = sock.recvfrom(4096)
        return bytes(data)


class _ThreadingDNSUDPServer(socketserver.UDPServer):
    """UDPServer dùng ThreadPoolExecutor giới hạn số luồng (mặc định 32) để xử lý gói DNS an toàn."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        RequestHandlerClass: type[socketserver.BaseRequestHandler],
        proxy: "LocalDnsProxy",
        max_workers: int = 32,
    ) -> None:
        self.proxy = proxy
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, int(max_workers)),
            thread_name_prefix="FamilioDnsWorker",
        )
        super().__init__(server_address, RequestHandlerClass)

    def _handle_request_worker(self, request: Any, client_address: Any) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

    def process_request(self, request: Any, client_address: Any) -> None:
        try:
            self._executor.submit(self._handle_request_worker, request, client_address)
        except RuntimeError:
            self.shutdown_request(request)

    def server_close(self) -> None:
        try:
            self._executor.shutdown(wait=False, cancel_futures=True)
        except Exception as exc:
            logger.warning("Lỗi khi đóng ThreadPoolExecutor của DNS Proxy: %s", exc)
        super().server_close()


class _ThreadingDNSUDPServerV6(_ThreadingDNSUDPServer):
    """ThreadingUDPServer IPv6 (AF_INET6) lắng nghe [::1]:port song song với IPv4."""

    address_family = socket.AF_INET6


class _DNSUDPRequestHandler(socketserver.BaseRequestHandler):
    """Xử lý từng gói tin UDP DNS gửi tới LocalDnsProxy."""

    def handle(self) -> None:
        try:
            data, sock = self.request
            if not data:
                return
            server: _ThreadingDNSUDPServer = self.server  # type: ignore[assignment]
            client_ip = (
                self.client_address[0]
                if isinstance(self.client_address, tuple) and self.client_address
                else "127.0.0.1"
            )
            response_wire = server.proxy.handle_raw_query(
                bytes(data), client_ip=client_ip
            )
            if response_wire:
                sock.sendto(response_wire, self.client_address)
        except Exception as exc:
            logger.warning("Lỗi xử lý gói tin UDP DNS từ %s: %s", getattr(self, "client_address", "?"), exc)


class LocalDnsProxy:
    """
    Bộ lọc mạng DNS Proxy cục bộ (mặc định 127.0.0.1:53) cho Familio Agent.
    Thực thi lọc tên miền theo 6 nhóm, chặn DoH & Canary, ép SafeSearch/YouTube Restricted,
    RAM TTL Cache, Failover Upstream, ghi sự kiện F3 (lọc trùng 5s), nạp nóng policy và Fail-Open.
    """

    def __init__(
        self,
        storage: LocalStorage | None = None,
        policy: dict[str, Any] | None = None,
        host: str = "127.0.0.1",
        port: int = 53,
        categories_path: Path | str | None = None,
        primary_upstream: tuple[str, int] = ("1.1.1.1", 53),
        secondary_upstream: tuple[str, int] = ("8.8.8.8", 53),
        upstream_timeout_sec: float = 2.0,
        upstream_resolver: Callable[[bytes, tuple[str, int], float], bytes] | None = None,
        cache: DNSCache | None = None,
        cache_max_size: int = 2000,
        cache_min_ttl: int = 30,
        cache_max_ttl: int = 600,
        blocked_ttl_sec: int = 60,
        dedup_window_sec: float = 5.0,
        fail_open_active: bool | None = None,
        monotonic_fn: Callable[[], float] | None = None,
        wall_time_fn: Callable[[], float | int] | None = None,
        on_decision: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.storage: LocalStorage | None = storage
        self.host: str = str(host).strip() or "127.0.0.1"
        self.port: int = int(port)
        self.categories_path: Path = (
            Path(categories_path)
            if categories_path is not None
            else DEFAULT_CATEGORIES_PATH
        )
        self.primary_upstream: tuple[str, int] = (
            str(primary_upstream[0]),
            int(primary_upstream[1]),
        )
        self.secondary_upstream: tuple[str, int] = (
            str(secondary_upstream[0]),
            int(secondary_upstream[1]),
        )
        self.upstream_timeout_sec: float = max(0.1, float(upstream_timeout_sec))
        self._upstream_resolver: Callable[[bytes, tuple[str, int], float], bytes] = (
            upstream_resolver or default_udp_upstream_resolver
        )
        self._monotonic_fn: Callable[[], float] = monotonic_fn or time.monotonic
        self._wall_time_fn: Callable[[], float | int] = wall_time_fn or time.time
        self.blocked_ttl_sec: int = max(1, int(blocked_ttl_sec))
        self.dedup_window_sec: float = max(0.0, float(dedup_window_sec))
        self.on_decision: Callable[[dict[str, Any]], None] | None = on_decision

        self._lock = threading.RLock()
        self.cache: DNSCache = cache or DNSCache(
            max_size=cache_max_size,
            min_ttl=cache_min_ttl,
            max_ttl=cache_max_ttl,
            monotonic_fn=self._monotonic_fn,
        )

        # Tải kho dữ liệu tên miền gốc từ agent/data/domain_categories.json
        self._base_catalog: dict[str, list[str]] = load_domain_categories(
            self.categories_path
        )
        self.doh_endpoints: frozenset[str] = frozenset(
            self._base_catalog.get("doh_endpoints", [])
        )
        self.doh_canary_domains: frozenset[str] = frozenset(
            self._base_catalog.get("doh_canary_domains", [])
        )

        # Các cấu hình chính sách được bảo vệ bởi self._lock
        self._fallback_policy: dict[str, Any] = dict(policy) if policy is not None else {}
        self.policy_id: int = 1
        self.enforce_safesearch: bool = DEFAULT_ENFORCE_SAFESEARCH
        self.blocked_categories: frozenset[str] = frozenset(DEFAULT_BLOCKED_CATEGORIES)
        self.blocked_domains: frozenset[str] = frozenset()
        self.allowed_domains: frozenset[str] = frozenset()
        self.category_domains: dict[str, frozenset[str]] = {}
        self._effective_blocked_category_domains: dict[str, str] = {}

        # Trạng thái Fail-Open
        if fail_open_active is not None:
            self.fail_open_active: bool = bool(fail_open_active)
        elif self.storage is not None:
            try:
                sync_st = self.storage.get_sync_state()
                self.fail_open_active = bool(sync_st.get("fail_open_active", False))
            except Exception:
                self.fail_open_active = False
        else:
            self.fail_open_active = False

        self.pause_until: int = 0
        if self.storage is not None:
            try:
                self.pause_until = max(0, int(self.storage.get_sync_state().get("pause_until") or 0))
            except Exception:
                self.pause_until = 0

        # Bộ lọc trùng sự kiện: (event_type, sld_subject) -> last_logged_mono
        self._event_dedup: dict[tuple[str, str], float] = {}

        # Thống kê vận hành
        self._total_queries: int = 0
        self._blocked_queries: int = 0
        self._doh_blocked_queries: int = 0
        self._canary_queries: int = 0
        self._safesearch_rewrites: int = 0
        self._allowed_queries: int = 0
        self._upstream_queries: int = 0
        self._upstream_failovers: int = 0

        # Máy chủ UDP chạy nền (IPv4 + IPv6 song song)
        self._udp_server: _ThreadingDNSUDPServer | None = None
        self._server_thread: threading.Thread | None = None
        self._udp_server_v6: _ThreadingDNSUDPServerV6 | None = None
        self._server_thread_v6: threading.Thread | None = None
        self.ipv6_bound: bool = False
        self.ipv6_host: str | None = None
        self.ipv6_port: int | None = None

        # Khởi tạo tập luật từ policy
        self.reload_policy(policy)

    # -------------------------------------------------------------------------
    # Quản lý chính sách, Fail-Open & Thống kê
    # -------------------------------------------------------------------------

    def reload_policy(self, new_policy: dict[str, Any] | None = None) -> None:
        """
        Nạp nóng cấu hình lọc DNS từ `new_policy` (hoặc từ `storage.get_policy()`),
        hợp nhất kho `domain_categories.json` với `category_domains` trong policy,
        và XÓA TRẮNG `DNSCache` ngay lập tức để luật mới có hiệu lực tức thì.
        """
        with self._lock:
            if new_policy is not None:
                self._fallback_policy = dict(new_policy)
                active_policy = dict(new_policy)
            elif self.storage is not None:
                cached = self.storage.get_policy()
                if cached is not None and isinstance(cached.get("policy"), dict):
                    active_policy = dict(cached["policy"])
                    if "policy_id" not in active_policy and "policy_id" in cached:
                        active_policy["policy_id"] = cached["policy_id"]
                else:
                    active_policy = dict(self._fallback_policy)
            else:
                active_policy = dict(self._fallback_policy)

            self.policy_id = int(active_policy.get("policy_id", self.policy_id or 1))

            # Hỗ trợ cả truyền full policy (có khóa "dns_control") hoặc truyền trực tiếp dict dns_control
            dns_ctrl = active_policy.get("dns_control")
            if not isinstance(dns_ctrl, dict):
                dns_ctrl = active_policy

            if "enforce_safesearch" in dns_ctrl and dns_ctrl["enforce_safesearch"] is not None:
                self.enforce_safesearch = bool(dns_ctrl["enforce_safesearch"])
            else:
                self.enforce_safesearch = DEFAULT_ENFORCE_SAFESEARCH

            raw_blocked_cats = dns_ctrl.get("blocked_categories")
            if isinstance(raw_blocked_cats, Iterable) and not isinstance(
                raw_blocked_cats, (str, bytes)
            ):
                self.blocked_categories = frozenset(
                    str(c).strip().lower()
                    for c in raw_blocked_cats
                    if str(c).strip()
                )
            else:
                self.blocked_categories = frozenset(DEFAULT_BLOCKED_CATEGORIES)

            raw_blocked_doms = dns_ctrl.get("blocked_domains", [])
            if isinstance(raw_blocked_doms, Iterable) and not isinstance(
                raw_blocked_doms, (str, bytes)
            ):
                self.blocked_domains = frozenset(
                    normalize_domain(d)
                    for d in raw_blocked_doms
                    if normalize_domain(d)
                )
            else:
                self.blocked_domains = frozenset()

            raw_allowed_doms = dns_ctrl.get("allowed_domains", [])
            if isinstance(raw_allowed_doms, Iterable) and not isinstance(
                raw_allowed_doms, (str, bytes)
            ):
                self.allowed_domains = frozenset(
                    normalize_domain(d)
                    for d in raw_allowed_doms
                    if normalize_domain(d)
                )
            else:
                self.allowed_domains = frozenset()

            # Hợp nhất agent/data/domain_categories.json với policy["dns_control"]["category_domains"]
            policy_cat_doms = dns_ctrl.get("category_domains")
            if not isinstance(policy_cat_doms, dict):
                policy_cat_doms = {}

            merged_categories: dict[str, frozenset[str]] = {}
            all_cat_names = set(VALID_CATEGORIES) | set(policy_cat_doms.keys())
            for cat in all_cat_names:
                cat_key = str(cat).strip().lower()
                if not cat_key:
                    continue
                base_list = self._base_catalog.get(cat_key, [])
                extra_list = policy_cat_doms.get(cat, []) or policy_cat_doms.get(cat_key, [])
                if not isinstance(extra_list, Iterable) or isinstance(
                    extra_list, (str, bytes)
                ):
                    extra_list = []
                combined = {
                    normalize_domain(d)
                    for d in (*base_list, *extra_list)
                    if normalize_domain(d)
                }
                merged_categories[cat_key] = frozenset(combined)

            self.category_domains = merged_categories

            # Xây dựng bảng tra cứu nhanh các tên miền thuộc nhóm bị chặn: domain -> category
            blocked_cat_map: dict[str, str] = {}
            for cat_name in sorted(self.blocked_categories):
                for dom in self.category_domains.get(cat_name, frozenset()):
                    blocked_cat_map.setdefault(dom, cat_name)
            self._effective_blocked_category_domains = blocked_cat_map
            self._effective_blocked_cat_domain_set: frozenset[str] = frozenset(
                blocked_cat_map.keys()
            )

            if isinstance(new_policy, dict) and new_policy.get("pause_until") is not None:
                try:
                    self.pause_until = max(0, int(new_policy["pause_until"]))
                except (TypeError, ValueError):
                    pass

            # Xóa trắng bộ nhớ đệm DNS ngay khi nạp chính sách mới
            self.cache.clear()

    def is_paused(self, now_ts: int | float | None = None) -> bool:
        """Kiểm tra thiết bị có đang trong chế độ tạm nghỉ hay không (tự hết hạn khi quá pause_until)."""
        if self.pause_until <= 0:
            return False
        curr = time.time() if now_ts is None else float(now_ts)
        return float(self.pause_until) > curr

    def set_pause_until(self, pause_until_ts: int) -> None:
        """Cập nhật mốc tạm nghỉ DNS và xóa bộ nhớ đệm DNS ngay lập tức nếu giá trị thay đổi."""
        with self._lock:
            new_ts = max(0, int(pause_until_ts))
            if new_ts == self.pause_until:
                return
            self.pause_until = new_ts
            self.cache.clear()

    def set_fail_open(self, active: bool) -> None:
        """
        Bật/tắt chế độ Fail-Open an toàn đa luồng, đồng bộ vào bảng sync_state (nếu có storage)
        và xóa trắng DNSCache ngay lập tức.
        """
        with self._lock:
            new_state = bool(active)
            self.fail_open_active = new_state
            self.cache.clear()
            if self.storage is not None:
                try:
                    self.storage.update_sync_state(fail_open_active=new_state)
                except Exception:
                    pass

    def get_stats(self) -> dict[str, Any]:
        """Trả về thông tin thống kê truy vấn, tỷ lệ chặn, tỷ lệ cache hit và trạng thái hiện tại."""
        with self._lock:
            cache_hits = self.cache.hits
            cache_misses = self.cache.misses
            cache_lookups = cache_hits + cache_misses
            hit_rate = (cache_hits / cache_lookups) if cache_lookups > 0 else 0.0
            return {
                "total_queries": self._total_queries,
                "blocked_queries": self._blocked_queries,
                "doh_blocked_queries": self._doh_blocked_queries,
                "canary_queries": self._canary_queries,
                "safesearch_rewrites": self._safesearch_rewrites,
                "allowed_queries": self._allowed_queries,
                "upstream_queries": self._upstream_queries,
                "upstream_failovers": self._upstream_failovers,
                "cache_hits": cache_hits,
                "cache_misses": cache_misses,
                "cache_hit_rate": round(hit_rate, 4),
                "cache_size": len(self.cache),
                "enforce_safesearch": self.enforce_safesearch,
                "fail_open_active": self.fail_open_active,
                "blocked_categories": sorted(self.blocked_categories),
                "policy_id": self.policy_id,
            }

    # -------------------------------------------------------------------------
    # Ghi sự kiện F3 vào SQLite event_queue (kèm lọc trùng 5 giây)
    # -------------------------------------------------------------------------

    def _get_device_identity(self) -> tuple[str, int]:
        """Lấy (device_id, child_id) từ device_config (không giải mã DPAPI) hoặc dùng định danh mặc định."""
        if self.storage is not None:
            try:
                if hasattr(self.storage, "get_device_identity"):
                    ident = self.storage.get_device_identity()
                    if ident is not None:
                        return str(ident[0]), int(ident[1])
                else:
                    cfg = self.storage.get_device_config()
                    if cfg is not None:
                        return str(cfg["device_id"]), int(cfg["child_id"])
            except Exception:
                pass

        fallback_device_id = str(
            self._fallback_policy.get(
                "device_id", "0-00000000-0000-0000-0000-000000000000"
            )
        )
        fallback_child_id = int(self._fallback_policy.get("child_id", 1))
        return fallback_device_id, max(1, fallback_child_id)

    def _record_event(self, event_type: str, qname: str) -> int | None:
        """
        Ghi sự kiện `blocked_domain` hoặc `domain_query` theo chuẩn 7 trường Hợp đồng 1 (F3)
        vào `event_queue` của `LocalStorage`:
        - Rút gọn `subject` về tên miền cấp hai (`extract_second_level_domain(qname)`).
        - Lọc trùng trong khoảng `dedup_window_sec` (mặc định 5.0s) trên cặp `(event_type, subject)`.
        - Tự động dọn các mục hết hạn để tránh phình RAM khi chạy dài ngày.
        """
        if self.storage is None:
            return None

        subject_sld = extract_second_level_domain(qname)
        if not subject_sld:
            return None

        now_mono = float(self._monotonic_fn())
        dedup_key = (event_type, subject_sld)

        with self._lock:
            last_mono = self._event_dedup.get(dedup_key)
            if (
                last_mono is not None
                and self.dedup_window_sec > 0.0
                and (now_mono - last_mono) < self.dedup_window_sec
            ):
                return None
            self._event_dedup[dedup_key] = now_mono
            if len(self._event_dedup) > 512:
                expire_after = max(self.dedup_window_sec, 60.0)
                expired = [
                    k for k, ts in self._event_dedup.items() if (now_mono - ts) >= expire_after
                ]
                for k in expired:
                    self._event_dedup.pop(k, None)
                if len(self._event_dedup) > 1024:
                    # Giữ lại 512 mục gần nhất nếu có bão tên miền độc nhất trong 1 phút
                    newest = sorted(self._event_dedup.items(), key=lambda item: item[1])[-512:]
                    self._event_dedup = dict(newest)
            policy_id = max(0, int(self.policy_id))

        now_utc_ts = max(0, int(self._wall_time_fn()))
        device_id, child_id = self._get_device_identity()
        try:
            return self.storage.enqueue_event(
                ts=now_utc_ts,
                device_id=device_id,
                child_id=child_id,
                event_type=event_type,
                subject=subject_sld,
                duration_sec=0,
                policy_id=policy_id,
            )
        except Exception as exc:
            logger.warning(
                "[DNS] Không thể ghi sự kiện %s (%s) vào hàng đợi SQLite: %s",
                event_type,
                subject_sld,
                exc,
            )
            return None

    # -------------------------------------------------------------------------
    # Tạo các gói tin phản hồi DNS (NXDOMAIN, SafeSearch CNAME+A/AAAA, Forward)
    # -------------------------------------------------------------------------

    def _build_nxdomain_reply(self, request: DNSRecord, qname: str) -> DNSRecord:
        """
        Tạo gói tin phản hồi chặn bằng `NXDOMAIN` (`RCODE=3`) kèm bản ghi SOA có TTL ngắn (`60s`).
        """
        reply = request.reply()
        reply.header.rcode = RCODE.NXDOMAIN
        reply.header.aa = 1
        reply.header.ra = 1
        zone_name = extract_second_level_domain(qname) or normalize_domain(qname) or "local"
        reply.add_auth(
            RR(
                rname=f"{zone_name}.",
                rtype=QTYPE.SOA,
                rclass=1,
                ttl=self.blocked_ttl_sec,
                rdata=SOA(
                    mname="ns.familio.local.",
                    rname="admin.familio.local.",
                    times=(
                        2026112701,
                        self.blocked_ttl_sec,
                        self.blocked_ttl_sec,
                        self.blocked_ttl_sec,
                        self.blocked_ttl_sec,
                    ),
                ),
            )
        )
        return reply

    def _query_upstream_with_failover(self, query_wire: bytes) -> bytes:
        """
        Chuyển tiếp gói truy vấn lên Upstream chính (`1.1.1.1:53`);
        nếu lỗi hoặc timeout (`2.0s`), tự động failover sang Upstream phụ (`8.8.8.8:53`).
        """
        with self._lock:
            self._upstream_queries += 1

        try:
            resp_wire = self._upstream_resolver(
                query_wire, self.primary_upstream, self.upstream_timeout_sec
            )
            if resp_wire and len(resp_wire) >= 12:
                parsed = DNSRecord.parse(resp_wire)
                if parsed.header.rcode != RCODE.SERVFAIL:
                    return bytes(resp_wire)
        except Exception:
            pass

        # Failover sang Upstream phụ
        with self._lock:
            self._upstream_failovers += 1

        resp_wire = self._upstream_resolver(
            query_wire, self.secondary_upstream, self.upstream_timeout_sec
        )
        if not resp_wire or len(resp_wire) < 12:
            raise RuntimeError("Cả Upstream DNS chính và phụ đều không phản hồi hợp lệ.")
        return bytes(resp_wire)

    def _resolve_target_ip_records(
        self,
        safe_target: str,
        qtype: int,
    ) -> list[RR]:
        """
        Phân giải bản ghi A hoặc AAAA của tên miền SafeSearch (`forcesafesearch.google.com`,
        `restrict.youtube.com`, `strict.bing.com`, `safe.duckduckgo.com`) qua Cache/Upstream,
        và tự động dùng IP dự phòng chuẩn nếu không có kết nối mạng.
        """
        target_norm = normalize_domain(safe_target)
        if qtype not in (QTYPE.A, QTYPE.AAAA, QTYPE.ANY):
            return []

        lookup_qtype = QTYPE.AAAA if qtype == QTYPE.AAAA else QTYPE.A
        lookup_qtype_name = "AAAA" if lookup_qtype == QTYPE.AAAA else "A"

        cached_rec = self.cache.get_record(target_norm, lookup_qtype_name)
        if cached_rec is not None:
            matched_rrs = [
                rr for rr in cached_rec.rr if rr.rtype in (QTYPE.A, QTYPE.AAAA)
            ]
            if matched_rrs:
                return matched_rrs

        try:
            sub_query = DNSRecord(
                DNSHeader(id=0x5AFE, rd=1),
                q=DNSQuestion(f"{target_norm}.", lookup_qtype),
            )
            sub_wire = self._query_upstream_with_failover(bytes(sub_query.pack()))
            sub_reply = DNSRecord.parse(sub_wire)
            ip_rrs = [
                RR(
                    rname=f"{target_norm}.",
                    rtype=rr.rtype,
                    rclass=1,
                    ttl=max(30, min(600, int(rr.ttl or 120))),
                    rdata=rr.rdata,
                )
                for rr in sub_reply.rr
                if rr.rtype in (QTYPE.A, QTYPE.AAAA)
            ]
            if ip_rrs:
                synthetic = sub_query.reply()
                for rr in ip_rrs:
                    synthetic.add_answer(rr)
                self.cache.put(target_norm, lookup_qtype_name, synthetic)
                return ip_rrs
        except Exception:
            pass

        # Dự phòng an toàn khi chạy offline hoặc Upstream không trả bản ghi IP cho target
        fallback_info = SAFESEARCH_FALLBACK_IPS.get(target_norm, {})
        if lookup_qtype == QTYPE.AAAA and "AAAA" in fallback_info:
            return [
                RR(
                    rname=f"{target_norm}.",
                    rtype=QTYPE.AAAA,
                    rclass=1,
                    ttl=120,
                    rdata=AAAA(fallback_info["AAAA"]),
                )
            ]
        if lookup_qtype == QTYPE.A and "A" in fallback_info:
            return [
                RR(
                    rname=f"{target_norm}.",
                    rtype=QTYPE.A,
                    rclass=1,
                    ttl=120,
                    rdata=A(fallback_info["A"]),
                )
            ]
        return []

    def _build_safesearch_reply(
        self,
        request: DNSRecord,
        safe_target: str,
    ) -> DNSRecord:
        """
        Tạo gói tin phản hồi cưỡng chế SafeSearch / YouTube Restricted Mode:
        Trả về bản ghi `CNAME` trỏ sang `safe_target` kèm theo bản ghi `A`/`AAAA` thực tế
        của `safe_target` để cả `nslookup` lẫn trình duyệt đều hoạt động ngay lập tức.
        """
        target_norm = normalize_domain(safe_target)
        reply = request.reply()
        reply.header.rcode = RCODE.NOERROR
        reply.header.ra = 1
        reply.header.aa = 0

        qtype = int(request.q.qtype)
        reply.add_answer(
            RR(
                rname=request.q.qname,
                rtype=QTYPE.CNAME,
                rclass=1,
                ttl=120,
                rdata=CNAME(f"{target_norm}."),
            )
        )

        if qtype in (QTYPE.A, QTYPE.AAAA, QTYPE.ANY):
            for ip_rr in self._resolve_target_ip_records(target_norm, qtype):
                reply.add_answer(ip_rr)

        return reply

    def _forward_or_cache(
        self,
        request: DNSRecord,
        raw_query: bytes,
        qname: str,
        qtype_name: str,
    ) -> tuple[bytes, bool]:
        """
        Kiểm tra `DNSCache` trước; nếu Cache Miss thì forward lên Upstream (có failover),
        lưu vào Cache (nếu phản hồi NOERROR) và trả về `(response_wire, is_cache_hit)`.
        """
        tx_id = int(request.header.id)
        cached_wire = self.cache.get(qname, qtype_name, request_id=tx_id)
        if cached_wire is not None:
            return cached_wire, True

        try:
            resp_wire = self._query_upstream_with_failover(raw_query)
            parsed_resp = DNSRecord.parse(resp_wire)
            if parsed_resp.header.rcode == RCODE.NOERROR:
                self.cache.put(qname, qtype_name, resp_wire)
            if len(resp_wire) >= 2:
                resp_wire = struct.pack("!H", tx_id & 0xFFFF) + resp_wire[2:]
            return resp_wire, False
        except Exception:
            servfail = request.reply()
            servfail.header.rcode = RCODE.SERVFAIL
            return bytes(servfail.pack()), False

    # -------------------------------------------------------------------------
    # Luồng xử lý chính 6 bước cho mỗi truy vấn DNS
    # -------------------------------------------------------------------------

    def classify_domain(self, qname: str) -> dict[str, Any]:
        """
        Phân loại và kiểm tra quyết định lọc cho một tên miền theo cấu hình hiện tại
        mà không tạo gói tin mạng (hữu ích cho kiểm thử và benchmark).
        """
        norm_q = normalize_domain(qname)
        with self._lock:
            fail_open = self.fail_open_active
            paused = self.is_paused()
            allowed_set = self.allowed_domains
            canary_set = self.doh_canary_domains
            doh_set = self.doh_endpoints
            blocked_dom_set = self.blocked_domains
            blocked_cat_set = self._effective_blocked_cat_domain_set
            blocked_cat_map = self._effective_blocked_category_domains
            enforce_ss = self.enforce_safesearch
            cat_domains_map = self.category_domains

        matched_category = "uncategorized"
        for cat_name in VALID_CATEGORIES:
            if find_matching_domain_in_set(
                norm_q, cat_domains_map.get(cat_name, frozenset())
            ):
                matched_category = cat_name
                break

        if fail_open or paused:
            return {
                "qname": norm_q,
                "action": "ALLOW",
                "reason": "pause_mode" if paused and not fail_open else "fail_open",
                "category": matched_category,
                "rcode": "NOERROR",
                "target": None,
            }

        # Ưu tiên 1: allowed_domains
        matched_allow = find_matching_domain_in_set(norm_q, allowed_set)
        if matched_allow is not None:
            return {
                "qname": norm_q,
                "action": "ALLOW",
                "reason": "allowed_domain",
                "matched_rule": matched_allow,
                "category": matched_category,
                "rcode": "NOERROR",
                "target": None,
            }

        # Ưu tiên 2: Đối phó DoH (Canary & DoH Endpoints)
        matched_canary = find_matching_domain_in_set(norm_q, canary_set)
        if matched_canary is not None:
            return {
                "qname": norm_q,
                "action": "BLOCK_CANARY",
                "reason": "doh_canary",
                "matched_rule": matched_canary,
                "category": "doh_canary",
                "rcode": "NXDOMAIN",
                "target": None,
            }

        matched_doh = find_matching_domain_in_set(norm_q, doh_set)
        if matched_doh is not None:
            return {
                "qname": norm_q,
                "action": "BLOCK",
                "reason": "doh_endpoint",
                "matched_rule": matched_doh,
                "category": "doh_endpoints",
                "rcode": "NXDOMAIN",
                "target": None,
            }

        # Ưu tiên 3: Danh sách chặn (blocked_domains & blocked_categories)
        matched_block_dom = find_matching_domain_in_set(norm_q, blocked_dom_set)
        if matched_block_dom is not None:
            return {
                "qname": norm_q,
                "action": "BLOCK",
                "reason": "blocked_domain",
                "matched_rule": matched_block_dom,
                "category": matched_category,
                "rcode": "NXDOMAIN",
                "target": None,
            }

        matched_cat_dom = find_matching_domain_in_set(norm_q, blocked_cat_set)
        if matched_cat_dom is not None:
            cat_reason = blocked_cat_map.get(matched_cat_dom, matched_category)
            return {
                "qname": norm_q,
                "action": "BLOCK",
                "reason": f"blocked_category:{cat_reason}",
                "matched_rule": matched_cat_dom,
                "category": cat_reason,
                "rcode": "NXDOMAIN",
                "target": None,
            }

        # Ưu tiên 4: SafeSearch & YouTube Restricted Mode
        if enforce_ss and norm_q in SAFESEARCH_TARGETS:
            safe_target = SAFESEARCH_TARGETS[norm_q]
            return {
                "qname": norm_q,
                "action": "SAFESEARCH",
                "reason": "safesearch_enforced",
                "matched_rule": norm_q,
                "category": matched_category,
                "rcode": "NOERROR",
                "target": safe_target,
            }

        # Ưu tiên 5: Forward & Cache
        return {
            "qname": norm_q,
            "action": "ALLOW",
            "reason": "forward",
            "matched_rule": None,
            "category": matched_category,
            "rcode": "NOERROR",
            "target": None,
        }

    def handle_raw_query(
        self,
        raw_query: bytes,
        client_ip: str = "127.0.0.1",
    ) -> bytes:
        """
        Xử lý một gói truy vấn DNS dạng wire bytes và trả về gói phản hồi wire bytes
        theo đúng trình tự ưu tiên 6 bước của đặc tả kỹ thuật.
        """
        request = DNSRecord.parse(raw_query)
        qname = normalize_domain(str(request.q.qname))
        qtype_int = int(request.q.qtype)
        qtype_name = str(QTYPE.get(qtype_int, str(qtype_int))).upper()

        with self._lock:
            self._total_queries += 1
            fail_open = self.fail_open_active
            paused = self.is_paused()
            allowed_set = self.allowed_domains
            canary_set = self.doh_canary_domains
            doh_set = self.doh_endpoints
            blocked_dom_set = self.blocked_domains
            blocked_cat_set = self._effective_blocked_cat_domain_set
            blocked_cat_map = self._effective_blocked_category_domains
            enforce_ss = self.enforce_safesearch

        # 1. Kiểm tra Fail-Open hoặc Chế độ tạm nghỉ (pause_until > now)
        if fail_open or paused:
            resp_wire, is_hit = self._forward_or_cache(
                request, raw_query, qname, qtype_name
            )
            self._record_event("domain_query", qname)
            self._notify_decision(
                qname=qname,
                qtype=qtype_name,
                action="ALLOW_PAUSE" if paused and not fail_open else "ALLOW_FAIL_OPEN",
                reason="pause_mode" if paused and not fail_open else "fail_open",
                cache_hit=is_hit,
                client_ip=client_ip,
            )
            return resp_wire

        # 2. Ưu tiên 1 — allowed_domains
        matched_allow = find_matching_domain_in_set(qname, allowed_set)
        if matched_allow is not None:
            with self._lock:
                self._allowed_queries += 1
            if enforce_ss and qname in SAFESEARCH_TARGETS:
                with self._lock:
                    self._safesearch_rewrites += 1
                safe_target = SAFESEARCH_TARGETS[qname]
                reply = self._build_safesearch_reply(request, safe_target)
                self._record_event("domain_query", qname)
                self._notify_decision(
                    qname=qname,
                    qtype=qtype_name,
                    action="SAFESEARCH",
                    reason=f"safesearch->{safe_target}",
                    cache_hit=False,
                    client_ip=client_ip,
                )
                return bytes(reply.pack())

            resp_wire, is_hit = self._forward_or_cache(
                request, raw_query, qname, qtype_name
            )
            self._record_event("domain_query", qname)
            self._notify_decision(
                qname=qname,
                qtype=qtype_name,
                action="ALLOW",
                reason=f"allowed_domain:{matched_allow}",
                cache_hit=is_hit,
                client_ip=client_ip,
            )
            return resp_wire

        # 3. Ưu tiên 2 — Đối phó DoH (Canary domains & DoH endpoints)
        matched_canary = find_matching_domain_in_set(qname, canary_set)
        if matched_canary is not None:
            with self._lock:
                self._blocked_queries += 1
                self._canary_queries += 1
            reply = self._build_nxdomain_reply(request, qname)
            self._notify_decision(
                qname=qname,
                qtype=qtype_name,
                action="BLOCK_CANARY",
                reason=f"doh_canary:{matched_canary}",
                cache_hit=False,
                client_ip=client_ip,
            )
            return bytes(reply.pack())

        matched_doh = find_matching_domain_in_set(qname, doh_set)
        if matched_doh is not None:
            with self._lock:
                self._blocked_queries += 1
                self._doh_blocked_queries += 1
            reply = self._build_nxdomain_reply(request, qname)
            self._record_event("blocked_domain", qname)
            self._notify_decision(
                qname=qname,
                qtype=qtype_name,
                action="BLOCK_DOH",
                reason=f"doh_endpoint:{matched_doh}",
                cache_hit=False,
                client_ip=client_ip,
            )
            return bytes(reply.pack())

        # 4. Ưu tiên 3 — Danh sách chặn (blocked_domains & blocked_categories)
        matched_block_dom = find_matching_domain_in_set(qname, blocked_dom_set)
        if matched_block_dom is not None:
            with self._lock:
                self._blocked_queries += 1
            reply = self._build_nxdomain_reply(request, qname)
            self._record_event("blocked_domain", qname)
            self._notify_decision(
                qname=qname,
                qtype=qtype_name,
                action="BLOCK",
                reason=f"blocked_domain:{matched_block_dom}",
                cache_hit=False,
                client_ip=client_ip,
            )
            return bytes(reply.pack())

        matched_cat_dom = find_matching_domain_in_set(qname, blocked_cat_set)
        if matched_cat_dom is not None:
            cat_name = blocked_cat_map.get(matched_cat_dom, "blocked_category")
            with self._lock:
                self._blocked_queries += 1
            reply = self._build_nxdomain_reply(request, qname)
            self._record_event("blocked_domain", qname)
            self._notify_decision(
                qname=qname,
                qtype=qtype_name,
                action="BLOCK",
                reason=f"category:{cat_name} ({matched_cat_dom})",
                cache_hit=False,
                client_ip=client_ip,
            )
            return bytes(reply.pack())

        # 5. Ưu tiên 4 — Cưỡng chế SafeSearch & YouTube Restricted (enforce_safesearch == True)
        if enforce_ss and qname in SAFESEARCH_TARGETS:
            with self._lock:
                self._safesearch_rewrites += 1
            safe_target = SAFESEARCH_TARGETS[qname]
            reply = self._build_safesearch_reply(request, safe_target)
            self._record_event("domain_query", qname)
            self._notify_decision(
                qname=qname,
                qtype=qtype_name,
                action="SAFESEARCH",
                reason=f"safesearch->{safe_target}",
                cache_hit=False,
                client_ip=client_ip,
            )
            return bytes(reply.pack())

        # 6. Ưu tiên 5 — Forward & RAM TTL Cache
        with self._lock:
            self._allowed_queries += 1
        resp_wire, is_hit = self._forward_or_cache(
            request, raw_query, qname, qtype_name
        )
        self._record_event("domain_query", qname)
        self._notify_decision(
            qname=qname,
            qtype=qtype_name,
            action="ALLOW",
            reason="cache_hit" if is_hit else "upstream_forward",
            cache_hit=is_hit,
            client_ip=client_ip,
        )
        return resp_wire

    def query(
        self,
        qname: str,
        qtype: str | int = "A",
        request_id: int | None = None,
    ) -> DNSRecord:
        """
        Hàm tiện ích xử lý trực tiếp một truy vấn tên miền `(qname, qtype)` và trả về `DNSRecord` phản hồi.
        """
        if isinstance(qtype, str):
            qtype_code = int(getattr(QTYPE, qtype.strip().upper(), QTYPE.A))
        else:
            qtype_code = int(qtype)

        norm_q = normalize_domain(qname)
        req = DNSRecord(
            DNSHeader(id=0x1234 if request_id is None else (int(request_id) & 0xFFFF), rd=1),
            q=DNSQuestion(f"{norm_q}.", qtype_code),
        )
        resp_wire = self.handle_raw_query(bytes(req.pack()))
        return DNSRecord.parse(resp_wire)

    def _notify_decision(
        self,
        *,
        qname: str,
        qtype: str,
        action: str,
        reason: str,
        cache_hit: bool,
        client_ip: str,
    ) -> None:
        if self.on_decision is not None:
            try:
                self.on_decision({
                    "qname": qname,
                    "subject": extract_second_level_domain(qname),
                    "qtype": qtype,
                    "action": action,
                    "reason": reason,
                    "cache_hit": cache_hit,
                    "client_ip": client_ip,
                })
            except Exception as exc:
                logger.warning(
                    "[DNS] Lỗi trong callback on_decision (%s): %s",
                    qname,
                    exc,
                )

    # -------------------------------------------------------------------------
    # Vòng đời máy chủ UDP đa luồng (start / stop / context manager)
    # -------------------------------------------------------------------------

    def start(self) -> tuple[str, int]:
        """
        Khởi động máy chủ UDP DNS đa luồng trên `(self.host, self.port)` trong một luồng daemon,
        và đồng thời thử bind IPv6 `[::1]:port` để tránh lỗ đen DNS IPv6 trên Windows.
        Trả về `(bound_host, bound_port)` thực tế (hữu ích khi truyền `port=0` trong unit test).
        """
        with self._lock:
            if self._udp_server is not None:
                addr = self._udp_server.server_address
                return str(addr[0]), int(addr[1])

            try:
                server = _ThreadingDNSUDPServer(
                    (self.host, self.port),
                    _DNSUDPRequestHandler,
                    proxy=self,
                )
            except OSError as exc:
                if int(self.port) == 53:
                    logger.error(
                        "[DNS] Không thể bind UDP %s:53 (%s). "
                        "Hãy kiểm tra xem VPN, Hyper-V/ICS, dịch vụ DNS khác hoặc tiến trình Familio Agent cũ có đang chiếm cổng 53 hay không.",
                        self.host,
                        exc,
                    )
                    raise OSError(
                        f"Không thể bind DNS Proxy tại {self.host}:53 ({exc}). "
                        "Vui lòng kiểm tra VPN, Hyper-V hoặc tiến trình Agent cũ đang chiếm cổng 53."
                    ) from exc
                raise

            bound_addr = server.server_address
            self.host = str(bound_addr[0])
            self.port = int(bound_addr[1])
            thread = threading.Thread(
                target=server.serve_forever,
                kwargs={"poll_interval": 0.1},
                name=f"FamilioDnsProxy-{self.host}:{self.port}",
                daemon=True,
            )
            thread.start()
            self._udp_server = server
            self._server_thread = thread

            # Khởi chạy song song UDP IPv6 [::1]:port khi lắng nghe loopback IPv4
            self.ipv6_bound = False
            self.ipv6_host = None
            self.ipv6_port = None
            if self.host in ("127.0.0.1", "localhost") and getattr(socket, "has_ipv6", False):
                try:
                    v6_server = _ThreadingDNSUDPServerV6(
                        ("::1", self.port),
                        _DNSUDPRequestHandler,
                        proxy=self,
                    )
                    v6_addr = v6_server.server_address
                    v6_thread = threading.Thread(
                        target=v6_server.serve_forever,
                        kwargs={"poll_interval": 0.1},
                        name=f"FamilioDnsProxy-[::1]:{v6_addr[1]}",
                        daemon=True,
                    )
                    v6_thread.start()
                    self._udp_server_v6 = v6_server
                    self._server_thread_v6 = v6_thread
                    self.ipv6_bound = True
                    self.ipv6_host = "::1"
                    self.ipv6_port = int(v6_addr[1])
                except OSError as exc:
                    logger.warning(
                        "[DNS] Không thể bind UDP IPv6 [::1]:%d (%s) — sẽ chỉ dùng IPv4 và bỏ qua đặt DNS IPv6 ::1 để tránh lỗ đen DNS.",
                        self.port,
                        exc,
                    )
            return self.host, self.port

    def stop(self) -> None:
        """Dừng máy chủ UDP DNS (IPv4 và IPv6) và giải phóng socket an toàn."""
        with self._lock:
            server = self._udp_server
            thread = self._server_thread
            server_v6 = self._udp_server_v6
            thread_v6 = self._server_thread_v6
            self._udp_server = None
            self._server_thread = None
            self._udp_server_v6 = None
            self._server_thread_v6 = None
            self.ipv6_bound = False
            self.ipv6_host = None
            self.ipv6_port = None

        for srv in (server, server_v6):
            if srv is not None:
                try:
                    srv.shutdown()
                except Exception as exc:
                    logger.warning("Lỗi khi shutdown socket DNS Proxy: %s", exc)
                try:
                    srv.server_close()
                except Exception as exc:
                    logger.warning("Lỗi khi đóng socket DNS Proxy: %s", exc)

        for th in (thread, thread_v6):
            if th is not None and th.is_alive():
                th.join(timeout=2.0)

    def __enter__(self) -> "LocalDnsProxy":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


# =============================================================================
# Quản lý DNS Card mạng Windows & Van khôi phục tuyệt đối (WindowsDnsManager)
# =============================================================================


def is_user_admin() -> bool:
    """Kiểm tra tiến trình hiện tại có quyền Administrator trên Windows hay không."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin() != 0)
    except Exception:
        return False


class WindowsDnsManager:
    """
    Quản lý trỏ DNS card mạng Windows sang `127.0.0.1`, chống đổi DNS thủ công (Watchdog)
    và đảm bảo khôi phục nguyên trạng 100% cấu hình DNS gốc (cả IPv4 lẫn IPv6, DHCP hoặc tĩnh)
    khi thoát chương trình, nhấn Ctrl+C hoặc chạy cờ cứu hộ `--restore-dns`.
    """

    def __init__(
        self,
        backup_path: Path | str = DEFAULT_DNS_BACKUP_PATH,
        local_dns_ipv4: str = "127.0.0.1",
        local_dns_ipv6: str = "::1",
        manage_ipv6: bool = True,
        adapter_probe_fn: Callable[[], list[dict[str, Any]]] | None = None,
        apply_adapter_fn: Callable[[dict[str, Any], str, str | None], None] | None = None,
        restore_adapter_fn: Callable[[dict[str, Any]], None] | None = None,
        flush_dns_fn: Callable[[], None] | None = None,
        is_admin_fn: Callable[[], bool] | None = None,
        on_tamper_reverted: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.backup_path: Path = Path(backup_path)
        self.local_dns_ipv4: str = str(local_dns_ipv4).strip() or "127.0.0.1"
        self.local_dns_ipv6: str = str(local_dns_ipv6).strip() or "::1"
        self.manage_ipv6: bool = bool(manage_ipv6)

        self._adapter_probe_fn: Callable[[], list[dict[str, Any]]] = (
            adapter_probe_fn or self._default_probe_adapters
        )
        self._apply_adapter_fn: Callable[[dict[str, Any], str, str | None], None] = (
            apply_adapter_fn or self._default_apply_adapter_dns
        )
        self._restore_adapter_fn: Callable[[dict[str, Any]], None] = (
            restore_adapter_fn or self._default_restore_adapter_dns
        )
        self._flush_dns_fn: Callable[[], None] = flush_dns_fn or self._default_flush_dns
        self._is_admin_fn: Callable[[], bool] = is_admin_fn or is_user_admin
        self.on_tamper_reverted: Callable[[dict[str, Any]], None] | None = (
            on_tamper_reverted
        )

        self._lock = threading.RLock()
        self._applied: bool = False
        self._restored: bool = False
        self._backup_data: dict[str, Any] | None = None
        self._hooks_registered: bool = False
        self._prev_signal_handlers: dict[int, Any] = {}

        # Trạng thái Watchdog chống đổi DNS thủ công
        self._watchdog_stop_event = threading.Event()
        self._watchdog_thread: threading.Thread | None = None
        self.tamper_revert_count: int = 0
        self.tamper_events: list[dict[str, Any]] = []

    # -------------------------------------------------------------------------
    # Thực thi lệnh PowerShell / ipconfig mặc định trên Windows
    # -------------------------------------------------------------------------

    @staticmethod
    def _run_powershell(script: str, timeout_sec: float = 15.0) -> str:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                script,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode != 0:
            err_msg = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"Lỗi thực thi PowerShell DNS: {err_msg}")
        return (proc.stdout or "").strip()

    @classmethod
    def _default_probe_adapters(cls) -> list[dict[str, Any]]:
        """
        Phát hiện các card mạng đang kết nối (`Status -eq 'Up'`) trên Windows,
        đọc trạng thái DNS IPv4 và IPv6 hiện tại (DHCP hay tĩnh kèm danh sách IP).
        """
        ps_script = r"""
$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and -not ($_.Name -match 'vEthernet|Hyper-V|WSL|VMware|VirtualBox|VBox|Tailscale|ZeroTier|Loopback|WireGuard|Wintun|TAP-Windows|Npcap|ISATAP|Teredo|Bluetooth' -or $_.InterfaceDescription -match 'vEthernet|Hyper-V|WSL|VMware|VirtualBox|VBox|Tailscale|ZeroTier|Loopback|WireGuard|Wintun|TAP-Windows|Npcap|ISATAP|Teredo|Bluetooth') })
$result = @()
foreach ($a in $adapters) {
    $idx = [int]$a.ifIndex
    $guid = [string]$a.InterfaceGuid
    $v4 = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $v6 = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv6 -ErrorAction SilentlyContinue
    $reg4 = (Get-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + $guid) -Name NameServer -ErrorAction SilentlyContinue).NameServer
    $reg6 = (Get-ItemProperty -Path ('HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\' + $guid) -Name NameServer -ErrorAction SilentlyContinue).NameServer
    $v4Servers = @()
    if ($reg4) {
        $v4Servers = @($reg4 -split '[,\s]+' | Where-Object { $_ -ne '' })
    } elseif ($v4 -and $v4.ServerAddresses) {
        $v4Servers = @($v4.ServerAddresses)
    }
    $v6Servers = @()
    if ($reg6) {
        $v6Servers = @($reg6 -split '[,\s]+' | Where-Object { $_ -ne '' })
    } elseif ($v6 -and $v6.ServerAddresses) {
        $v6Servers = @($v6.ServerAddresses)
    }
    $result += [PSCustomObject]@{
        alias = [string]$a.Name
        interface_description = [string]$a.InterfaceDescription
        interface_index = $idx
        interface_guid = $guid
        ipv4_mode = if ($reg4) { 'static' } else { 'dhcp' }
        ipv4_servers = $v4Servers
        ipv6_mode = if ($reg6) { 'static' } else { 'dhcp' }
        ipv6_servers = $v6Servers
    }
}
ConvertTo-Json -InputObject @($result) -Depth 5
"""
        raw_out = cls._run_powershell(ps_script)
        if not raw_out:
            return []
        parsed = json.loads(raw_out)
        if isinstance(parsed, dict):
            parsed = [parsed]
        if not isinstance(parsed, list):
            return []

        adapters: list[dict[str, Any]] = []
        for item in parsed:
            if not isinstance(item, dict):
                continue
            alias = str(item.get("alias") or "")
            desc = str(item.get("interface_description") or "")
            if is_virtual_or_loopback_adapter(alias, desc):
                continue
            adapters.append({
                "alias": alias,
                "interface_description": desc,
                "interface_index": int(item.get("interface_index") or 0),
                "interface_guid": str(item.get("interface_guid") or ""),
                "ipv4_mode": str(item.get("ipv4_mode") or "dhcp").lower(),
                "ipv4_servers": [
                    str(ip).strip()
                    for ip in (item.get("ipv4_servers") or [])
                    if str(ip).strip()
                ],
                "ipv6_mode": str(item.get("ipv6_mode") or "dhcp").lower(),
                "ipv6_servers": [
                    str(ip).strip()
                    for ip in (item.get("ipv6_servers") or [])
                    if str(ip).strip()
                ],
            })
        return adapters

    @classmethod
    def _default_apply_adapter_dns(
        cls,
        adapter: dict[str, Any],
        ipv4_dns: str,
        ipv6_dns: str | None,
    ) -> None:
        idx = int(adapter.get("interface_index") or 0)
        alias = str(adapter.get("alias") or "").replace("'", "''")
        target_clause = (
            f"-InterfaceIndex {idx}" if idx > 0 else f"-InterfaceAlias '{alias}'"
        )
        cmds = [
            f"Set-DnsClientServerAddress {target_clause} -ServerAddresses ('{ipv4_dns}')"
        ]
        if ipv6_dns:
            cmds.append(
                f"try {{ Set-DnsClientServerAddress {target_clause} -ServerAddresses ('{ipv6_dns}') -ErrorAction Stop }} catch {{}}"
            )
        cls._run_powershell("; ".join(cmds))

    @classmethod
    def _default_restore_adapter_dns(cls, adapter: dict[str, Any]) -> None:
        idx = int(adapter.get("interface_index") or 0)
        alias = str(adapter.get("alias") or "").replace("'", "''")
        target_clause = (
            f"-InterfaceIndex {idx}" if idx > 0 else f"-InterfaceAlias '{alias}'"
        )

        ipv4_mode = str(adapter.get("ipv4_mode") or "dhcp").lower()
        ipv4_servers = [
            str(ip).strip()
            for ip in (adapter.get("ipv4_servers") or [])
            if str(ip).strip() and str(ip).strip() != "127.0.0.1"
        ]
        ipv6_mode = str(adapter.get("ipv6_mode") or "dhcp").lower()
        ipv6_servers = [
            str(ip).strip()
            for ip in (adapter.get("ipv6_servers") or [])
            if str(ip).strip() and str(ip).strip() != "::1"
        ]

        cmds: list[str] = []
        # Bước 1: Reset về DHCP trước cho cả IPv4 và IPv6
        cmds.append(
            f"Set-DnsClientServerAddress {target_clause} -ResetServerAddresses"
        )
        # Bước 2: Nếu cấu hình gốc là tĩnh (static), đặt lại danh sách IP tĩnh gốc
        if ipv4_mode == "static" and ipv4_servers:
            quoted_v4 = ",".join(f"'{ip}'" for ip in ipv4_servers)
            cmds.append(
                f"Set-DnsClientServerAddress {target_clause} -ServerAddresses @({quoted_v4})"
            )
        if ipv6_mode == "static" and ipv6_servers:
            quoted_v6 = ",".join(f"'{ip}'" for ip in ipv6_servers)
            cmds.append(
                f"try {{ Set-DnsClientServerAddress {target_clause} -ServerAddresses @({quoted_v6}) -ErrorAction Stop }} catch {{}}"
            )
        cls._run_powershell("; ".join(cmds))

    @staticmethod
    def _default_flush_dns() -> None:
        subprocess.run(
            ["ipconfig", "/flushdns"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10.0,
            creationflags=CREATE_NO_WINDOW,
        )

    # -------------------------------------------------------------------------
    # Sao lưu, Áp dụng, Watchdog và Khôi phục
    # -------------------------------------------------------------------------

    def backup_current_dns(self) -> dict[str, Any]:
        """
        Đọc cấu hình DNS hiện tại của các card mạng đang kết nối và lưu ra tệp JSON sao lưu.
        - Nếu tệp sao lưu đã tồn tại từ một phiên trước chưa kịp khôi phục, ưu tiên giữ nguyên
          bản sao lưu gốc đó để không bao giờ ghi đè `127.0.0.1` lên cấu hình gốc của máy.
        """
        with self._lock:
            if self.backup_path.exists():
                try:
                    existing = json.loads(
                        self.backup_path.read_text(encoding="utf-8")
                    )
                    if isinstance(existing, dict) and isinstance(
                        existing.get("adapters"), list
                    ):
                        self._backup_data = existing
                        return existing
                except Exception:
                    pass

            adapters = [
                ad
                for ad in self._adapter_probe_fn()
                if not is_virtual_or_loopback_adapter(
                    str(ad.get("alias") or ""),
                    str(ad.get("interface_description") or ""),
                )
            ]
            sanitized_adapters: list[dict[str, Any]] = []
            for ad in adapters:
                ad_copy = dict(ad)
                v4_servers = [
                    str(ip).strip() for ip in (ad_copy.get("ipv4_servers") or [])
                ]
                v6_servers = [
                    str(ip).strip() for ip in (ad_copy.get("ipv6_servers") or [])
                ]
                # Chốt an toàn: nếu card đang trỏ sẵn về 127.0.0.1 do phiên cũ bị tắt ngang,
                # tự động đánh dấu khôi phục về DHCP thay vì lưu 127.0.0.1 làm cấu hình gốc.
                if v4_servers == [self.local_dns_ipv4]:
                    ad_copy["ipv4_mode"] = "dhcp"
                    ad_copy["ipv4_servers"] = []
                if v6_servers == [self.local_dns_ipv6]:
                    ad_copy["ipv6_mode"] = "dhcp"
                    ad_copy["ipv6_servers"] = []
                sanitized_adapters.append(ad_copy)

            backup_payload: dict[str, Any] = {
                "created_at": int(time.time()),
                "local_dns_ipv4": self.local_dns_ipv4,
                "local_dns_ipv6": self.local_dns_ipv6,
                "adapters": sanitized_adapters,
            }
            self.backup_path.parent.mkdir(parents=True, exist_ok=True)
            self.backup_path.write_text(
                json.dumps(backup_payload, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            self._backup_data = backup_payload
            return backup_payload

    def _register_safety_hooks(self) -> None:
        """Đăng ký atexit và signal handlers (SIGINT, SIGTERM, SIGBREAK) để đảm bảo luôn khôi phục DNS."""
        if self._hooks_registered:
            return
        import atexit

        atexit.register(self.restore_dns)

        signals_to_hook: list[int] = [signal.SIGINT, signal.SIGTERM]
        sigbreak = getattr(signal, "SIGBREAK", None)
        if sigbreak is not None:
            signals_to_hook.append(sigbreak)

        for sig in signals_to_hook:
            try:
                prev_handler = signal.getsignal(sig)
                self._prev_signal_handlers[sig] = prev_handler

                def _make_handler(s: int, prev: Any) -> Callable[[int, Any], None]:
                    def _handler(signum: int, frame: Any) -> None:
                        self.restore_dns()
                        if callable(prev) and prev not in (
                            signal.SIG_DFL,
                            signal.SIG_IGN,
                        ):
                            prev(signum, frame)
                        elif s == signal.SIGINT:
                            raise KeyboardInterrupt

                    return _handler

                signal.signal(sig, _make_handler(sig, prev_handler))
            except (ValueError, OSError, RuntimeError):
                # Không ở main thread thì bỏ qua signal.signal, vẫn còn try...finally và atexit
                pass

        self._hooks_registered = True

    def apply_local_dns(self, register_hooks: bool = True) -> dict[str, Any]:
        """
        Sao lưu cấu hình DNS gốc, trỏ DNS của các card mạng đang hoạt động về `127.0.0.1`
        và chạy `ipconfig /flushdns`.
        Nếu có bất kỳ lỗi nào xảy ra trong lúc đang áp dụng dở, lập tức tự động gọi `restore_dns()`.
        """
        with self._lock:
            if not self._is_admin_fn():
                raise PermissionError(
                    "Cần quyền Administrator để thay đổi cấu hình DNS card mạng Windows."
                )

            backup = self.backup_current_dns()
            adapters = backup.get("adapters", [])
            if not adapters:
                raise RuntimeError(
                    "Không tìm thấy card mạng nào đang kết nối (Status = Up) để trỏ DNS."
                )

            self._restored = False
            self._applied = True
            if register_hooks:
                self._register_safety_hooks()

            try:
                v6_target = self.local_dns_ipv6 if self.manage_ipv6 else None
                for ad in adapters:
                    self._apply_adapter_fn(ad, self.local_dns_ipv4, v6_target)
                self._flush_dns_fn()
            except Exception:
                self.restore_dns()
                raise

            return backup

    @staticmethod
    def _registry_dns_matches(adapters: list[dict[str, Any]], expected_ipv4: str) -> bool | None:
        """
        Kiểm tra nhanh DNS IPv4 của các card mạng đang quản lý trực tiếp qua Windows Registry
        để tránh tạo tiến trình powershell.exe định kỳ khi không có thay đổi.
        Trả về True nếu tất cả khớp, False nếu phát hiện bị đổi, hoặc None nếu không kiểm tra được qua Registry.
        """
        if sys.platform != "win32" or not adapters:
            return None
        try:
            import winreg
        except Exception:
            return None

        for ad in adapters:
            guid = str(ad.get("interface_guid") or "").strip()
            if not guid:
                return None
            key_path = rf"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}"
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                    val, _ = winreg.QueryValueEx(key, "NameServer")
            except FileNotFoundError:
                return False
            except OSError:
                return None
            servers = [s.strip() for s in re.split(r"[,\s]+", str(val or "")) if s.strip()]
            if servers != [expected_ipv4]:
                return False
        return True

    def check_and_revert_tamper(self) -> list[dict[str, Any]]:
        """
        Kiểm tra xem có card mạng nào đang được quản lý bị người dùng đổi DNS thủ công
        (ví dụ đổi sang `8.8.8.8`) hay không. Nếu phát hiện, lập tức ép quay lại `127.0.0.1`,
        flush DNS cache và ghi nhận cảnh báo `dns_tamper_reverted`.
        """
        with self._lock:
            if not self._applied or self._backup_data is None:
                return []

            managed_adapters = list(self._backup_data.get("adapters", []))
            if (
                self._adapter_probe_fn == self._default_probe_adapters
                and self._registry_dns_matches(managed_adapters, self.local_dns_ipv4) is True
            ):
                return []

            managed_by_key: dict[str, dict[str, Any]] = {}
            for ad in managed_adapters:
                key = str(ad.get("interface_index") or ad.get("alias") or "")
                if key:
                    managed_by_key[key] = ad

            current_adapters = self._adapter_probe_fn()
            reverted_list: list[dict[str, Any]] = []
            v6_target = self.local_dns_ipv6 if self.manage_ipv6 else None

            for curr in current_adapters:
                key = str(curr.get("interface_index") or curr.get("alias") or "")
                if key not in managed_by_key:
                    continue

                curr_v4 = [
                    str(ip).strip() for ip in (curr.get("ipv4_servers") or [])
                ]
                if curr_v4 != [self.local_dns_ipv4]:
                    self._apply_adapter_fn(curr, self.local_dns_ipv4, v6_target)
                    self.tamper_revert_count += 1
                    event = {
                        "type": "dns_tamper_reverted",
                        "ts": int(time.time()),
                        "alias": curr.get("alias", ""),
                        "interface_index": curr.get("interface_index", 0),
                        "detected_ipv4_servers": curr_v4,
                        "reverted_to": self.local_dns_ipv4,
                    }
                    self.tamper_events.append(event)
                    if len(self.tamper_events) > 200:
                        del self.tamper_events[:-200]
                    reverted_list.append(event)
                    if self.on_tamper_reverted is not None:
                        try:
                            self.on_tamper_reverted(event)
                        except Exception as exc:
                            logger.warning("Lỗi callback on_tamper_reverted: %s", exc)

            if reverted_list:
                self._flush_dns_fn()

            return reverted_list

    def start_watchdog(self, interval_sec: float = 25.0) -> None:
        """Khởi động luồng Watchdog quét mỗi `interval_sec` (mặc định 25.0s, kiểm tra nhẹ qua Registry trước)."""
        with self._lock:
            if self._watchdog_thread is not None and self._watchdog_thread.is_alive():
                return
            self._watchdog_stop_event.clear()
            wait_sec = max(0.05, float(interval_sec))

            def _loop() -> None:
                while not self._watchdog_stop_event.wait(wait_sec):
                    try:
                        self.check_and_revert_tamper()
                    except Exception as exc:
                        logger.warning("Lỗi kiểm tra DNS Watchdog: %s", exc)

            t = threading.Thread(
                target=_loop,
                name="FamilioDnsWatchdog",
                daemon=True,
            )
            t.start()
            self._watchdog_thread = t

    def stop_watchdog(self) -> None:
        """Dừng luồng Watchdog."""
        self._watchdog_stop_event.set()
        with self._lock:
            t = self._watchdog_thread
            self._watchdog_thread = None
        if t is not None and t.is_alive():
            t.join(timeout=2.0)

    def restore_dns(self, force: bool = False) -> bool:
        """
        Khôi phục chính xác trạng thái DHCP hoặc danh sách DNS tĩnh ban đầu (cả IPv4 lẫn IPv6)
        từ tệp sao lưu, chạy `ipconfig /flushdns`, xóa tệp sao lưu và in thông báo
        `[DNS RESTORED] Đã khôi phục nguyên trạng DNS Windows`.
        An toàn khi gọi lặp lại (idempotent).
        """
        self.stop_watchdog()
        with self._lock:
            if self._restored and not force and not self.backup_path.exists():
                return False

            backup = self._backup_data
            if backup is None and self.backup_path.exists():
                try:
                    backup = json.loads(
                        self.backup_path.read_text(encoding="utf-8")
                    )
                except Exception:
                    backup = None

            adapters_to_restore: list[dict[str, Any]] = []
            if isinstance(backup, dict) and isinstance(
                backup.get("adapters"), list
            ):
                adapters_to_restore = list(backup["adapters"])
            elif force:
                # Chế độ cứu hộ (--restore-dns) khi tệp backup không còn:
                # Tìm tất cả card đang Up và reset về DHCP
                try:
                    for curr in self._adapter_probe_fn():
                        adapters_to_restore.append({
                            "alias": curr.get("alias", ""),
                            "interface_index": curr.get("interface_index", 0),
                            "interface_guid": curr.get("interface_guid", ""),
                            "ipv4_mode": "dhcp",
                            "ipv4_servers": [],
                            "ipv6_mode": "dhcp",
                            "ipv6_servers": [],
                        })
                except Exception:
                    pass

            if not adapters_to_restore and not self._applied and not force:
                return False

            restore_errors = 0
            for ad in adapters_to_restore:
                try:
                    self._restore_adapter_fn(ad)
                except Exception as exc:
                    restore_errors += 1
                    logger.error(
                        "[DNS RESTORE] Không thể khôi phục DNS cho card mạng %r: %s",
                        ad.get("alias", ""),
                        exc,
                    )

            try:
                self._flush_dns_fn()
            except Exception as exc:
                logger.warning("[DNS RESTORE] Không thể chạy flush DNS sau khi khôi phục: %s", exc)

            if restore_errors > 0:
                logger.error(
                    "[DNS RESTORE] Khôi phục DNS thất bại trên %d/%d card mạng; giữ lại tệp sao lưu để thử lại.",
                    restore_errors,
                    len(adapters_to_restore),
                )
                return False

            if self.backup_path.exists():
                try:
                    self.backup_path.unlink()
                except Exception as exc:
                    logger.warning(
                        "[DNS RESTORE] Không thể xóa tệp sao lưu DNS (%s): %s",
                        self.backup_path,
                        exc,
                    )

            self._applied = False
            self._restored = True
            self._backup_data = None
            print("[DNS RESTORED] Đã khôi phục nguyên trạng DNS Windows", flush=True)
            return True

    def __enter__(self) -> "WindowsDnsManager":
        self.apply_local_dns()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.restore_dns()


# =============================================================================
# Công cụ Tự kiểm chứng 60 tên miền & Đo hiệu năng p50/p95 cho Phụ lục M4
# =============================================================================


def _percentile(sorted_vals: list[float], pct: float) -> float:
    """Tính phân vị (ví dụ p50, p95) từ danh sách số thực đã sắp xếp tăng dần."""
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    rank = (pct / 100.0) * (len(sorted_vals) - 1)
    low_idx = int(rank)
    high_idx = min(len(sorted_vals) - 1, low_idx + 1)
    weight = rank - low_idx
    return sorted_vals[low_idx] * (1.0 - weight) + sorted_vals[high_idx] * weight


def run_m4_benchmark(
    samples: int = 35,
    categories_path: Path | str | None = None,
    use_real_upstream: bool = False,
    simulated_upstream_latency_ms: float = 2.5,
) -> dict[str, Any]:
    """
    Thực hiện trọn vẹn bài kiểm chứng M4:
    1. Kiểm thử độ chính xác trên bộ 60 tên miền lấy từ `domain_categories.json`
       (20 education, 10 entertainment, 8 social_media, 7 games, 5 doh_endpoints, 10 inappropriate mô phỏng),
       kèm kiểm tra SafeSearch (Google, Bing, DuckDuckGo, YouTube) và DoH Canary (`use-application-dns.net`).
    2. Đo độ trễ phân giải DNS (`samples >= 30` mẫu cho mỗi trường hợp:
       Không qua Proxy, Qua Proxy — Cache Miss, Qua Proxy — Cache Hit)
       và tính `min`, `p50`, `p95`, `max`, `mean` (ms).
    """
    n_samples = max(30, int(samples))
    catalog = load_domain_categories(categories_path)

    edu_domains = catalog["education"][:20]
    ent_domains = catalog["entertainment"][:10]
    soc_domains = catalog["social_media"][:8]
    game_domains = catalog["games"][:7]
    doh_domains = catalog["doh_endpoints"][:5]
    inapp_domains = catalog["inappropriate"][:10]

    sim_delay_sec = max(0.0005, float(simulated_upstream_latency_ms) / 1000.0)

    def _simulated_upstream_resolver(
        query_wire: bytes,
        upstream_addr: tuple[str, int],
        timeout_sec: float = 2.0,
    ) -> bytes:
        # Mô phỏng thời gian phân giải mạng Upstream ổn định để so sánh công bằng Direct vs Cache Miss vs Cache Hit
        target_t = time.perf_counter() + sim_delay_sec
        while time.perf_counter() < target_t:
            pass
        req = DNSRecord.parse(query_wire)
        qname = normalize_domain(str(req.q.qname))
        rep = req.reply()
        ip_str = SAFESEARCH_FALLBACK_IPS.get(qname, {}).get("A", "93.184.216.34")
        rep.add_answer(
            RR(
                rname=req.q.qname,
                rtype=QTYPE.A,
                rclass=1,
                ttl=180,
                rdata=A(ip_str),
            )
        )
        return bytes(rep.pack())

    active_upstream_resolver: Callable[[bytes, tuple[str, int], float], bytes] = (
        _simulated_upstream_resolver
    )
    chosen_upstream = ("1.1.1.1", 53)
    upstream_label = (
        f"Deterministic Upstream Resolver (~{simulated_upstream_latency_ms:.1f}ms baseline)"
    )

    if use_real_upstream:
        try:
            probe_q = DNSRecord.question("example.com", "A")
            default_udp_upstream_resolver(
                bytes(probe_q.pack()), ("1.1.1.1", 53), timeout_sec=0.8
            )
            active_upstream_resolver = default_udp_upstream_resolver
            upstream_label = "Cloudflare Public DNS (1.1.1.1:53)"
        except Exception:
            pass

    temp_dir = tempfile.TemporaryDirectory(prefix="familio_m4_bench_")
    storage: LocalStorage | None = None
    try:
        storage = LocalStorage(Path(temp_dir.name) / "bench_m4.db")
        bench_policy = {
            "policy_id": 404,
            "dns_control": {
                "enforce_safesearch": True,
                "blocked_categories": ["social_media", "games", "inappropriate"],
                "blocked_domains": [],
                "allowed_domains": [],
            },
        }

        proxy = LocalDnsProxy(
            storage=storage,
            policy=bench_policy,
            host="127.0.0.1",
            port=0,
            categories_path=categories_path,
            primary_upstream=chosen_upstream,
            upstream_resolver=active_upstream_resolver,
        )

        # 1. Kiểm thử 60 tên miền
        edu_false_positives = 0
        ent_false_positives = 0
        blocked_expected_total = (
            len(soc_domains)
            + len(game_domains)
            + len(doh_domains)
            + len(inapp_domains)
        )
        blocked_detected_count = 0
        category_breakdown: list[dict[str, Any]] = []

        for cat_label, dom_list, should_block in (
            ("education (Cho phép)", edu_domains, False),
            ("entertainment (Cho phép)", ent_domains, False),
            ("social_media (Chặn)", soc_domains, True),
            ("games (Chặn)", game_domains, True),
            ("doh_endpoints (Chặn DoH)", doh_domains, True),
            ("inappropriate (Chặn - RFC 2606)", inapp_domains, True),
        ):
            passed_cat = 0
            for dom in dom_list:
                resp = proxy.query(dom, "A")
                is_nx = resp.header.rcode == RCODE.NXDOMAIN
                if should_block:
                    if is_nx:
                        passed_cat += 1
                        blocked_detected_count += 1
                else:
                    if not is_nx and resp.header.rcode == RCODE.NOERROR:
                        passed_cat += 1
                    else:
                        if cat_label.startswith("education"):
                            edu_false_positives += 1
                        else:
                            ent_false_positives += 1

            category_breakdown.append({
                "group": cat_label,
                "tested": len(dom_list),
                "expected": "NXDOMAIN" if should_block else "NOERROR (ALLOW)",
                "correct": passed_cat,
                "accuracy_pct": round(100.0 * passed_cat / max(1, len(dom_list)), 2),
            })

        block_rate_pct = round(
            100.0 * blocked_detected_count / max(1, blocked_expected_total), 2
        )

        # Kiểm tra SafeSearch & DoH Canary
        ss_google = proxy.query("www.google.com", "A")
        ss_youtube = proxy.query("www.youtube.com", "A")
        ss_bing = proxy.query("www.bing.com", "A")
        ss_ddg = proxy.query("duckduckgo.com", "A")
        canary_resp = proxy.query("use-application-dns.net", "A")

        def _has_cname_and_a(rec: DNSRecord, target_cname: str) -> bool:
            cnames = [
                normalize_domain(str(rr.rdata))
                for rr in rec.rr
                if rr.rtype == QTYPE.CNAME
            ]
            has_a = any(rr.rtype == QTYPE.A for rr in rec.rr)
            return normalize_domain(target_cname) in cnames and has_a

        safesearch_ok = (
            _has_cname_and_a(ss_google, "forcesafesearch.google.com")
            and _has_cname_and_a(ss_youtube, "restrict.youtube.com")
            and _has_cname_and_a(ss_bing, "strict.bing.com")
            and _has_cname_and_a(ss_ddg, "safe.duckduckgo.com")
        )
        canary_ok = canary_resp.header.rcode == RCODE.NXDOMAIN

        # 2. Đo độ trễ phân giải DNS (n_samples mẫu mỗi kịch bản: Không qua Proxy, Cache Miss, Cache Hit)
        direct_latencies_ms: list[float] = []
        cache_miss_latencies_ms: list[float] = []
        cache_hit_latencies_ms: list[float] = []

        for i in range(n_samples):
            q_dom = f"bench-direct-{i}.example.com"
            pkt = bytes(DNSRecord.question(q_dom, "A").pack())
            t0 = time.perf_counter()
            active_upstream_resolver(pkt, chosen_upstream, 2.0)
            t1 = time.perf_counter()
            direct_latencies_ms.append((t1 - t0) * 1000.0)

        proxy.cache.clear()
        for i in range(n_samples):
            q_dom = f"bench-miss-{i}.khanacademy.org"
            pkt = bytes(DNSRecord.question(q_dom, "A").pack())
            t0 = time.perf_counter()
            proxy.handle_raw_query(pkt)
            t1 = time.perf_counter()
            cache_miss_latencies_ms.append((t1 - t0) * 1000.0)

        # Làm nóng 1 tên miền trong cache rồi đo Cache Hit
        warm_dom = "warm-cache.hcmus.edu.vn"
        warm_pkt = bytes(DNSRecord.question(warm_dom, "A").pack())
        proxy.handle_raw_query(warm_pkt)

        for i in range(n_samples):
            req = DNSRecord(
                DNSHeader(id=(0x2000 + i) & 0xFFFF, rd=1),
                q=DNSQuestion(f"{warm_dom}.", QTYPE.A),
            )
            pkt = bytes(req.pack())
            t0 = time.perf_counter()
            proxy.handle_raw_query(pkt)
            t1 = time.perf_counter()
            cache_hit_latencies_ms.append((t1 - t0) * 1000.0)

        def _summarize_ms(vals: list[float]) -> dict[str, float]:
            s = sorted(vals)
            return {
                "samples": len(s),
                "min_ms": round(s[0], 3),
                "p50_ms": round(_percentile(s, 50.0), 3),
                "p95_ms": round(_percentile(s, 95.0), 3),
                "max_ms": round(s[-1], 3),
                "mean_ms": round(statistics.mean(s), 3),
            }

        latency_summary = {
            "direct_no_proxy": _summarize_ms(direct_latencies_ms),
            "proxy_cache_miss": _summarize_ms(cache_miss_latencies_ms),
            "proxy_cache_hit": _summarize_ms(cache_hit_latencies_ms),
        }

        return {
            "total_tested_domains": 60,
            "blocked_expected": blocked_expected_total,
            "blocked_detected": blocked_detected_count,
            "block_rate_pct": block_rate_pct,
            "education_tested": len(edu_domains),
            "education_false_positives": edu_false_positives,
            "entertainment_false_positives": ent_false_positives,
            "safesearch_ok": safesearch_ok,
            "canary_ok": canary_ok,
            "category_breakdown": category_breakdown,
            "upstream_used": upstream_label,
            "latency_summary": latency_summary,
            "proxy_stats": proxy.get_stats(),
        }
    finally:
        if storage is not None:
            storage.close()
        temp_dir.cleanup()


def _print_m4_benchmark_report(report: dict[str, Any]) -> None:
    print("=" * 96)
    print("PHỤ LỤC M4 — BÁO CÁO KIỂM CHỨNG ĐỘ CHÍNH XÁC BỘ LỌC DNS (F2) & ĐỘ TRỄ PHÂN GIẢI (p50/p95)")
    print("=" * 96)
    print(f"- Nguồn Upstream đo đạc : {report['upstream_used']}")
    print(f"- Tổng số tên miền test  : {report['total_tested_domains']} tên miền (6 nhóm)")
    print(
        f"- Tỷ lệ chặn miền cấm    : {report['blocked_detected']}/{report['blocked_expected']} "
        f"({report['block_rate_pct']:.2f}% — Yêu cầu >= 95%: {'ĐẠT' if report['block_rate_pct'] >= 95.0 else 'KHÔNG ĐẠT'})"
    )
    print(
        f"- Dương tính giả Giáo dục: {report['education_false_positives']}/{report['education_tested']} "
        f"(Yêu cầu = 0: {'ĐẠT' if report['education_false_positives'] == 0 else 'KHÔNG ĐẠT'})"
    )
    print(
        f"- Cưỡng chế SafeSearch   : {'ĐẠT (CNAME + A record cho Google/YouTube/Bing/DuckDuckGo)' if report['safesearch_ok'] else 'LỖI'}"
    )
    print(
        f"- Chặn DoH Canary        : {'ĐẠT (NXDOMAIN cho use-application-dns.net)' if report['canary_ok'] else 'LỖI'}"
    )
    print("-" * 96)
    print(f"{'Nhóm tên miền kiểm thử':<34} | {'Số lượng':>8} | {'Kỳ vọng':<16} | {'Đúng':>6} | {'Độ chính xác':>12}")
    print("-" * 96)
    for row in report["category_breakdown"]:
        print(
            f"{row['group']:<34} | {row['tested']:>8} | {row['expected']:<16} | "
            f"{row['correct']:>6} | {row['accuracy_pct']:>11.2f}%"
        )
    print("-" * 96)
    print("BẢNG ĐO ĐỘ TRỄ PHÂN GIẢI DNS (Đơn vị: ms)")
    print("-" * 96)
    print(
        f"{'Kịch bản đo':<34} | {'Số mẫu':>8} | {'Min (ms)':>10} | {'p50 (ms)':>10} | {'p95 (ms)':>10} | {'Max (ms)':>10}"
    )
    print("-" * 96)
    labels = [
        ("1. Không qua Proxy (Direct)", "direct_no_proxy"),
        ("2. Qua Proxy — Cache Miss", "proxy_cache_miss"),
        ("3. Qua Proxy — Cache Hit (RAM)", "proxy_cache_hit"),
    ]
    for title, key in labels:
        st = report["latency_summary"][key]
        print(
            f"{title:<34} | {int(st['samples']):>8} | {st['min_ms']:>10.3f} | "
            f"{st['p50_ms']:>10.3f} | {st['p95_ms']:>10.3f} | {st['max_ms']:>10.3f}"
        )
    print("=" * 96)


# =============================================================================
# Giao diện dòng lệnh (CLI): python -m agent.enforcer.dns_proxy
# =============================================================================


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Familio Local DNS Proxy (127.0.0.1:53) — Bộ lọc tên miền 6 nhóm, "
            "cưỡng chế SafeSearch/YouTube Restricted, chặn DoH và khôi phục DNS Windows an toàn."
        )
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Địa chỉ IP lắng nghe của DNS Proxy (mặc định: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=53,
        help="Cổng UDP lắng nghe (mặc định: 53; có thể dùng 5353 để test không cần quyền Admin).",
    )
    parser.add_argument(
        "--apply-system-dns",
        action="store_true",
        help=(
            "Chế độ chạy thật toàn máy (yêu cầu quyền Administrator): sao lưu DNS gốc, "
            "trỏ DNS card mạng Windows về 127.0.0.1 và tự động khôi phục khi nhấn Ctrl+C."
        ),
    )
    parser.add_argument(
        "--watch-dns",
        action="store_true",
        help="Bật Watchdog quét mỗi 5 giây để chống đổi DNS thủ công sang máy chủ khác (như 8.8.8.8).",
    )
    parser.add_argument(
        "--watch-interval-sec",
        type=float,
        default=5.0,
        help="Chu kỳ quét của Watchdog chống đổi DNS thủ công (mặc định: 5.0 giây).",
    )
    parser.add_argument(
        "--restore-dns",
        action="store_true",
        help="Chế độ cứu hộ: khôi phục ngay lập tức cấu hình DNS gốc của Windows từ bản sao lưu rồi thoát.",
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Chạy kiểm chứng tự động 60 tên miền và đo độ trễ p50/p95 cho Phụ lục M4 rồi thoát.",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=35,
        help="Số lượng mẫu đo độ trễ cho mỗi kịch bản trong --benchmark (mặc định: 35, tối thiểu 30).",
    )
    parser.add_argument(
        "--real-upstream-benchmark",
        action="store_true",
        help="Ưu tiên đo benchmark với Upstream thật 1.1.1.1:53 nếu máy có kết nối Internet.",
    )
    parser.add_argument(
        "--block-categories",
        type=str,
        default="social_media,inappropriate",
        help="Danh sách nhóm bị chặn cách nhau bởi dấu phẩy (mặc định: social_media,inappropriate).",
    )
    parser.add_argument(
        "--no-safesearch",
        action="store_true",
        help="Tắt cưỡng chế SafeSearch & YouTube Restricted Mode khi chạy thử.",
    )
    parser.add_argument(
        "--db-path",
        type=str,
        default=None,
        help="Đường dẫn tệp SQLite tạm (mặc định: tự tạo trong .tmp_test/ và dọn sạch khi thoát).",
    )
    parser.add_argument(
        "--backup-path",
        type=str,
        default=str(DEFAULT_DNS_BACKUP_PATH),
        help="Đường dẫn tệp JSON sao lưu cấu hình DNS gốc của Windows (mặc định: .tmp_test/dns_backup.json).",
    )
    return parser


def _run_cli(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    # 1. Chế độ cứu hộ khôi phục DNS ngay lập tức (--restore-dns)
    if args.restore_dns:
        mgr = WindowsDnsManager(backup_path=Path(args.backup_path))
        mgr.restore_dns(force=True)
        return 0

    # 2. Chế độ tự kiểm chứng & đo hiệu năng Phụ lục M4 (--benchmark)
    if args.benchmark:
        report = run_m4_benchmark(
            samples=max(30, int(args.samples)),
            use_real_upstream=bool(args.real_upstream_benchmark),
        )
        _print_m4_benchmark_report(report)
        return 0

    # 3. Kiểm tra quyền Administrator sớm nếu yêu cầu --apply-system-dns
    if args.apply_system_dns and not is_user_admin():
        print(
            "[LỖI QUYỀN ADMINISTRATOR] Chế độ --apply-system-dns yêu cầu chạy Terminal/PowerShell "
            "với quyền Administrator (Run as Administrator).\n"
            "-> Gợi ý: Nếu muốn test nhanh không cần quyền Admin và không sửa card mạng, hãy chạy:\n"
            "   python -m agent.enforcer.dns_proxy --port 5353",
            file=sys.stderr,
        )
        return 1

    DEFAULT_TMP_TEST_DIR.mkdir(parents=True, exist_ok=True)
    temp_dir_ctx: tempfile.TemporaryDirectory[str] | None = None
    if args.db_path:
        db_path = Path(args.db_path)
    else:
        temp_dir_ctx = tempfile.TemporaryDirectory(
            prefix="dns_proxy_live_",
            dir=str(DEFAULT_TMP_TEST_DIR),
        )
        db_path = Path(temp_dir_ctx.name) / "ogk_dns_test.db"

    dns_manager: WindowsDnsManager | None = None
    proxy: LocalDnsProxy | None = None
    storage: LocalStorage | None = None

    try:
        storage = LocalStorage(db_path=db_path)
        blocked_cats = [
            c.strip().lower()
            for c in str(args.block_categories).split(",")
            if c.strip()
        ]
        live_policy = {
            "policy_id": 105,
            "dns_control": {
                "enforce_safesearch": not bool(args.no_safesearch),
                "blocked_categories": blocked_cats,
                "blocked_domains": ["example-social.com", "example-blocked.test"],
                "allowed_domains": ["khanacademy.org", "hcmus.edu.vn"],
            },
        }

        def _on_decision(ev: dict[str, Any]) -> None:
            ts_str = time.strftime("%H:%M:%S")
            print(
                f"[{ts_str}] [DNS {ev['action']:<13}] qname={ev['qname']:<32} "
                f"(type={ev['qtype']:<4}, sld={ev['subject']}) -> {ev['reason']}",
                flush=True,
            )

        def _on_tamper(ev: dict[str, Any]) -> None:
            ts_str = time.strftime("%H:%M:%S")
            print(
                f"[{ts_str}] [WATCHDOG CẢNH BÁO: dns_tamper_reverted] Phát hiện card mạng "
                f"{ev.get('alias')!r} bị đổi DNS thủ công sang {ev.get('detected_ipv4_servers')} "
                f"-> Đã tự động ép quay lại {ev.get('reverted_to')} và flush DNS!",
                flush=True,
            )

        listen_port = 53 if args.apply_system_dns else int(args.port)
        proxy = LocalDnsProxy(
            storage=storage,
            policy=live_policy,
            host=args.host,
            port=listen_port,
            on_decision=_on_decision,
        )
        bound_host, bound_port = proxy.start()

        print("=" * 96)
        print("FAMILIO LOCAL DNS PROXY — BỘ LỌC MẠNG CỤC BỘ & SAFESEARCH ENFORCER")
        print("=" * 96)
        print(f"- Đang lắng nghe UDP   : {bound_host}:{bound_port}")
        print(f"- DB SQLite tạm        : {db_path}")
        print(f"- Nhóm tên miền chặn   : {blocked_cats}")
        print(f"- Cưỡng chế SafeSearch : {not bool(args.no_safesearch)}")
        print(
            f"- Chế độ DNS hệ thống  : "
            f"{'ĐÃ BẬT (--apply-system-dns)' if args.apply_system_dns else 'CHẾ ĐỘ TEST AN TOÀN (Không sửa card mạng Windows)'}"
        )

        if args.apply_system_dns:
            dns_manager = WindowsDnsManager(
                backup_path=Path(args.backup_path),
                on_tamper_reverted=_on_tamper,
            )
            backup_info = dns_manager.apply_local_dns(register_hooks=True)
            adapter_names = [
                str(a.get("alias")) for a in backup_info.get("adapters", [])
            ]
            print(
                f"- Đã sao lưu DNS gốc   : {args.backup_path} (Card mạng: {', '.join(adapter_names)})"
            )
            print(f"- Đã trỏ DNS Windows   : {dns_manager.local_dns_ipv4} (đã flush DNS)")
            if args.watch_dns:
                dns_manager.start_watchdog(interval_sec=args.watch_interval_sec)
                print(
                    f"- Watchdog chống đổi   : BẬT (quét mỗi {args.watch_interval_sec:.1f}s)"
                )
        else:
            print(
                f"- Gợi ý lệnh kiểm thử  : nslookup -port={bound_port} tiktok.com {bound_host}\n"
                f"                         nslookup -port={bound_port} www.google.com {bound_host}\n"
                f"                         nslookup -port={bound_port} hcmus.edu.vn {bound_host}"
            )

        print("- Nhấn Ctrl+C để dừng DNS Proxy (và tự động khôi phục nguyên trạng DNS Windows).")
        print("=" * 96, flush=True)

        while True:
            time.sleep(0.5)

    except KeyboardInterrupt:
        print("\n[ĐANG DỪNG] Nhận tín hiệu Ctrl+C, đang đóng DNS Proxy và khôi phục cấu hình...", flush=True)
        return 0
    finally:
        if dns_manager is not None:
            dns_manager.restore_dns()
        if proxy is not None:
            proxy.stop()
        if storage is not None:
            storage.close()
        if temp_dir_ctx is not None:
            try:
                temp_dir_ctx.cleanup()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(_run_cli())
