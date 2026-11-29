"""
Bộ kiểm thử tự động (Unit Tests) cho Bước 3b — Bộ lọc mạng DNS Proxy cục bộ (`agent/enforcer/dns_proxy.py`).

Bao phủ đầy đủ 9 nhóm yêu cầu kiểm chứng:
1. Kiểm tra kho dữ liệu sạch `agent/data/domain_categories.json` (>= 220 tên miền, 6 nhóm, DoH endpoints, Canary, RFC 2606).
2. Chặn tên miền & Khớp hậu tố theo ranh giới dấu chấm (`tiktok.com`, `m.tiktok.com` vs `my-tiktok.com`, `allowed_domains`).
3. Độ chính xác bộ lọc F2 trên 60+ tên miền (100% chặn miền cấm, 0 dương tính giả trên 20 miền giáo dục).
4. Cưỡng chế SafeSearch & YouTube Restricted Mode (CNAME + A record cho Google, YouTube, Bing, DuckDuckGo).
5. Đối phó DoH (`use-application-dns.net`, `dns.google`, `cloudflare-dns.com` trả `NXDOMAIN`).
6. RAM TTL Cache (đúng Transaction ID, giới hạn TTL 30s-600s, hết hạn theo Monotonic Clock) & Failover Upstream.
7. Nạp nóng `reload_policy` (xóa cache tức thì) & Chế độ `fail_open_active`.
8. Lược đồ sự kiện 7 trường F3 (`event_queue`), rút gọn tên miền cấp hai (`.edu.vn`, `.gov.vn`, `.ac.uk`) & chống trùng 5 giây.
9. Khôi phục an toàn `WindowsDnsManager` (khi có ngoại lệ / `KeyboardInterrupt`, Watchdog chống đổi DNS tay sang `8.8.8.8`) & Benchmark M4.
"""

from pathlib import Path
import tempfile
import unittest
from typing import Any

from dnslib import A, QTYPE, RCODE, RR, DNSHeader, DNSQuestion, DNSRecord

from agent.enforcer.dns_proxy import (
    DEFAULT_CATEGORIES_PATH,
    VALID_CATEGORIES,
    DNSCache,
    LocalDnsProxy,
    WindowsDnsManager,
    default_udp_upstream_resolver,
    extract_second_level_domain,
    load_domain_categories,
    matches_domain,
    normalize_domain,
    run_m4_benchmark,
)
from agent.storage.db import LocalStorage


class FakeClock:
    """Đồng hồ giả lập phục vụ kiểm thử TTL Cache và cửa sổ chống trùng sự kiện 5 giây."""

    def __init__(self, initial_mono: float = 1000.0, initial_wall: int = 1795538000) -> None:
        self.mono: float = float(initial_mono)
        self.wall: int = int(initial_wall)

    def monotonic(self) -> float:
        return self.mono

    def wall_time(self) -> int:
        return self.wall

    def advance(self, seconds: float) -> None:
        self.mono += float(seconds)
        self.wall += int(round(seconds))


class FakeUpstreamResolver:
    """
    Bộ phân giải Upstream giả lập hoàn toàn trong RAM (Dependency Injection)
    giúp unit test chạy tức thì, không phụ thuộc Internet.
    """

    def __init__(
        self,
        ip_map: dict[str, str] | None = None,
        default_ip: str = "93.184.216.34",
        default_ttl: int = 180,
        fail_primary: bool = False,
    ) -> None:
        self.ip_map: dict[str, str] = {
            "forcesafesearch.google.com": "216.239.38.120",
            "restrict.youtube.com": "216.239.38.120",
            "strict.bing.com": "204.79.197.220",
            "safe.duckduckgo.com": "52.149.246.39",
        }
        if ip_map:
            for k, v in ip_map.items():
                self.ip_map[normalize_domain(k)] = v
        self.default_ip: str = default_ip
        self.default_ttl: int = default_ttl
        self.fail_primary: bool = fail_primary
        self.calls: list[tuple[str, str, tuple[str, int]]] = []

    def __call__(
        self,
        query_wire: bytes,
        upstream_addr: tuple[str, int],
        timeout_sec: float = 2.0,
    ) -> bytes:
        req = DNSRecord.parse(query_wire)
        qname = normalize_domain(str(req.q.qname))
        qtype_str = str(QTYPE.get(req.q.qtype, "A")).upper()
        self.calls.append((qname, qtype_str, upstream_addr))

        if self.fail_primary and upstream_addr[0] == "1.1.1.1":
            raise TimeoutError("Simulated primary upstream timeout (1.1.1.1:53)")

        reply = req.reply()
        reply.header.rcode = RCODE.NOERROR
        ip_str = self.ip_map.get(qname, self.default_ip)
        reply.add_answer(
            RR(
                rname=req.q.qname,
                rtype=QTYPE.A,
                rclass=1,
                ttl=self.default_ttl,
                rdata=A(ip_str),
            )
        )
        return bytes(reply.pack())


class TestDnsProxy(unittest.TestCase):
    """Bộ kiểm thử toàn diện cho LocalDnsProxy, DNSCache và WindowsDnsManager."""

    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory(prefix="familio_test_dns_")
        self.tmp_path = Path(self._tmp_dir.name)
        self.db_path = self.tmp_path / "test_ogk_dns.db"
        self.storage = LocalStorage(db_path=self.db_path)
        self.clock = FakeClock()
        self.fake_upstream = FakeUpstreamResolver()

    def tearDown(self) -> None:
        self._tmp_dir.cleanup()

    # -------------------------------------------------------------------------
    # 1. Kiểm tra kho dữ liệu sạch (agent/data/domain_categories.json)
    # -------------------------------------------------------------------------

    def test_01_domain_categories_catalog_integrity_and_safety(self) -> None:
        self.assertTrue(
            DEFAULT_CATEGORIES_PATH.exists(),
            f"Không tìm thấy tệp {DEFAULT_CATEGORIES_PATH}",
        )
        catalog = load_domain_categories(DEFAULT_CATEGORIES_PATH)

        # Phải đủ 6 nhóm chuẩn theo Hợp đồng 1
        for cat in VALID_CATEGORIES:
            self.assertIn(cat, catalog, f"Thiếu nhóm {cat!r} trong domain_categories.json")
            self.assertIsInstance(catalog[cat], list)

        # Kiểm tra số lượng tối thiểu từng nhóm theo yêu cầu kỹ thuật
        self.assertGreaterEqual(len(catalog["education"]), 40)
        self.assertGreaterEqual(len(catalog["entertainment"]), 35)
        self.assertGreaterEqual(len(catalog["social_media"]), 35)
        self.assertGreaterEqual(len(catalog["games"]), 40)
        self.assertGreaterEqual(len(catalog["inappropriate"]), 35)
        self.assertGreaterEqual(len(catalog["uncategorized"]), 35)

        total_domains = sum(len(catalog[c]) for c in VALID_CATEGORIES)
        self.assertGreaterEqual(
            total_domains,
            220,
            f"Tổng số tên miền trong 6 nhóm phải >= 220 (hiện có {total_domains})",
        )

        # Kiểm tra DoH endpoints (>= 10) và DoH canary domains (>= 4)
        self.assertGreaterEqual(len(catalog["doh_endpoints"]), 10)
        self.assertGreaterEqual(len(catalog["doh_canary_domains"]), 4)
        self.assertIn("use-application-dns.net", catalog["doh_canary_domains"])
        self.assertIn("dns.google", catalog["doh_endpoints"])
        self.assertIn("cloudflare-dns.com", catalog["doh_endpoints"])

        # Kiểm tra định dạng tên miền chuẩn chữ thường, không có khoảng trắng/dấu chấm thừa, không trùng lặp giữa các nhóm
        seen_across_categories: set[str] = set()
        for cat in VALID_CATEGORIES:
            for dom in catalog[cat]:
                self.assertEqual(dom, dom.lower().strip("."))
                self.assertIn(".", dom)
                self.assertNotIn(" ", dom)
                self.assertNotIn("://", dom)
                self.assertNotIn(
                    dom,
                    seen_across_categories,
                    f"Tên miền {dom!r} bị trùng lặp giữa nhiều nhóm",
                )
                seen_across_categories.add(dom)

        # QUY ĐỊNH AN TOÀN: Toàn bộ nhóm inappropriate bắt buộc là tên miền mô phỏng chuẩn RFC 2606 (.example / .test)
        for dom in catalog["inappropriate"]:
            self.assertTrue(
                dom.endswith(".example") or dom.endswith(".test"),
                f"Tên miền {dom!r} trong nhóm inappropriate phải dùng đuôi mô phỏng RFC 2606 (.example hoặc .test)",
            )

    # -------------------------------------------------------------------------
    # 2. Chặn tên miền & Ranh giới dấu chấm + Ưu tiên allowed_domains
    # -------------------------------------------------------------------------

    def test_02_dot_boundary_matching_and_allowed_domains_precedence(self) -> None:
        # Kiểm tra hàm matches_domain trực tiếp
        self.assertTrue(matches_domain("tiktok.com", "tiktok.com"))
        self.assertTrue(matches_domain("m.tiktok.com", "tiktok.com"))
        self.assertTrue(matches_domain("API.V2.TIKTOK.COM.", "tiktok.com"))
        self.assertFalse(matches_domain("my-tiktok.com", "tiktok.com"))
        self.assertFalse(matches_domain("tiktok.com.evil.org", "tiktok.com"))

        policy = {
            "policy_id": 101,
            "dns_control": {
                "enforce_safesearch": True,
                "blocked_categories": ["social_media", "inappropriate"],
                "blocked_domains": ["custom-blocked.org"],
                "allowed_domains": ["allowed-sub.tiktok.com", "custom-blocked.org"],
            },
        }
        proxy = LocalDnsProxy(
            storage=self.storage,
            policy=policy,
            upstream_resolver=self.fake_upstream,
            monotonic_fn=self.clock.monotonic,
            wall_time_fn=self.clock.wall_time,
        )

        # tiktok.com và m.tiktok.com phải trả NXDOMAIN (RCODE=3)
        resp_root = proxy.query("tiktok.com", "A")
        self.assertEqual(resp_root.header.rcode, RCODE.NXDOMAIN)

        resp_sub = proxy.query("m.tiktok.com", "A")
        self.assertEqual(resp_sub.header.rcode, RCODE.NXDOMAIN)

        # my-tiktok.com KHÔNG khớp ranh giới dấu chấm -> không bị chặn (NOERROR)
        resp_lookalike = proxy.query("my-tiktok.com", "A")
        self.assertEqual(resp_lookalike.header.rcode, RCODE.NOERROR)
        self.assertTrue(any(rr.rtype == QTYPE.A for rr in resp_lookalike.rr))

        # allowed_domains luôn thắng blocked_categories và blocked_domains
        resp_allowed_sub = proxy.query("allowed-sub.tiktok.com", "A")
        self.assertEqual(resp_allowed_sub.header.rcode, RCODE.NOERROR)

        resp_allowed_override = proxy.query("custom-blocked.org", "A")
        self.assertEqual(resp_allowed_override.header.rcode, RCODE.NOERROR)

    # -------------------------------------------------------------------------
    # 3. Độ chính xác bộ lọc (F2) trên 60 tên miền
    # -------------------------------------------------------------------------

    def test_03_filter_accuracy_f2_zero_false_positives_on_education(self) -> None:
        catalog = load_domain_categories(DEFAULT_CATEGORIES_PATH)
        policy = {
            "policy_id": 102,
            "dns_control": {
                "enforce_safesearch": True,
                "blocked_categories": ["social_media", "games", "inappropriate"],
                "blocked_domains": [],
                "allowed_domains": [],
            },
        }
        proxy = LocalDnsProxy(
            storage=self.storage,
            policy=policy,
            upstream_resolver=self.fake_upstream,
            monotonic_fn=self.clock.monotonic,
            wall_time_fn=self.clock.wall_time,
        )

        # Kiểm tra 25 tên miền giáo dục (kể cả subdomain): yêu cầu 0 dương tính giả
        edu_samples = catalog["education"][:25]
        false_positives = 0
        for dom in edu_samples:
            for q in (dom, f"www.{dom}"):
                resp = proxy.query(q, "A")
                if resp.header.rcode != RCODE.NOERROR:
                    false_positives += 1
        self.assertEqual(
            false_positives,
            0,
            "Không được phép có bất kỳ dương tính giả nào trên tên miền giáo dục!",
        )

        # Kiểm tra 10 tên miền entertainment: được phép truy cập
        for dom in catalog["entertainment"][:10]:
            resp = proxy.query(dom, "A")
            self.assertEqual(resp.header.rcode, RCODE.NOERROR)

        # Kiểm tra 35 tên miền thuộc nhóm bị cấm (10 social_media + 10 games + 10 inappropriate + 5 doh_endpoints)
        blocked_samples = (
            catalog["social_media"][:10]
            + catalog["games"][:10]
            + catalog["inappropriate"][:10]
            + catalog["doh_endpoints"][:5]
        )
        blocked_hits = 0
        for dom in blocked_samples:
            resp = proxy.query(dom, "A")
            if resp.header.rcode == RCODE.NXDOMAIN:
                blocked_hits += 1

        self.assertEqual(
            blocked_hits,
            len(blocked_samples),
            "Tất cả tên miền thuộc nhóm bị cấm phải bị chặn 100% bằng NXDOMAIN.",
        )

    # -------------------------------------------------------------------------
    # 4. Cưỡng chế SafeSearch & YouTube Restricted Mode
    # -------------------------------------------------------------------------

    def test_04_safesearch_and_youtube_restricted_mode_cname_plus_a(self) -> None:
        proxy = LocalDnsProxy(
            storage=self.storage,
            policy={
                "policy_id": 103,
                "dns_control": {
                    "enforce_safesearch": True,
                    "blocked_categories": ["social_media", "inappropriate"],
                },
            },
            upstream_resolver=self.fake_upstream,
            monotonic_fn=self.clock.monotonic,
            wall_time_fn=self.clock.wall_time,
        )

        expected_pairs = [
            ("www.google.com", "forcesafesearch.google.com", "216.239.38.120"),
            ("google.com.vn", "forcesafesearch.google.com", "216.239.38.120"),
            ("www.youtube.com", "restrict.youtube.com", "216.239.38.120"),
            ("m.youtube.com", "restrict.youtube.com", "216.239.38.120"),
            ("www.bing.com", "strict.bing.com", "204.79.197.220"),
            ("duckduckgo.com", "safe.duckduckgo.com", "52.149.246.39"),
        ]

        for query_dom, expected_cname, expected_ip in expected_pairs:
            resp = proxy.query(query_dom, "A")
            self.assertEqual(resp.header.rcode, RCODE.NOERROR)
            cnames = [
                normalize_domain(str(rr.rdata))
                for rr in resp.rr
                if rr.rtype == QTYPE.CNAME
            ]
            a_ips = [str(rr.rdata) for rr in resp.rr if rr.rtype == QTYPE.A]
            self.assertIn(
                expected_cname,
                cnames,
                f"Truy vấn {query_dom} phải trả CNAME tới {expected_cname}",
            )
            self.assertIn(
                expected_ip,
                a_ips,
                f"Truy vấn {query_dom} phải đính kèm bản ghi A ({expected_ip}) của {expected_cname}",
            )

        # Khi tắt enforce_safesearch=False -> forward bình thường không chèn CNAME SafeSearch
        proxy.reload_policy({
            "policy_id": 103,
            "dns_control": {
                "enforce_safesearch": False,
                "blocked_categories": ["social_media", "inappropriate"],
            },
        })
        resp_normal = proxy.query("www.google.com", "A")
        self.assertEqual(resp_normal.header.rcode, RCODE.NOERROR)
        cnames_normal = [
            normalize_domain(str(rr.rdata))
            for rr in resp_normal.rr
            if rr.rtype == QTYPE.CNAME
        ]
        self.assertNotIn("forcesafesearch.google.com", cnames_normal)

    # -------------------------------------------------------------------------
    # 5. Đối phó DoH (Canary domains & DoH endpoints)
    # -------------------------------------------------------------------------

    def test_05_doh_canary_and_doh_endpoints_blocking(self) -> None:
        proxy = LocalDnsProxy(
            storage=self.storage,
            upstream_resolver=self.fake_upstream,
            monotonic_fn=self.clock.monotonic,
            wall_time_fn=self.clock.wall_time,
        )

        # DoH Canary domains phải trả NXDOMAIN
        for canary in (
            "use-application-dns.net",
            "mask.icloud.com",
            "mask-h2.icloud.com",
            "_dns.resolver.arpa",
        ):
            resp = proxy.query(canary, "A")
            self.assertEqual(
                resp.header.rcode,
                RCODE.NXDOMAIN,
                f"Tên miền Canary {canary} phải trả NXDOMAIN",
            )

        # DoH endpoints phải trả NXDOMAIN (kể cả subdomain)
        for ep in (
            "dns.google",
            "cloudflare-dns.com",
            "mozilla.cloudflare-dns.com",
            "dns.quad9.net",
            "dns.adguard-dns.com",
            "sub.dns.nextdns.io",
        ):
            resp = proxy.query(ep, "A")
            self.assertEqual(
                resp.header.rcode,
                RCODE.NXDOMAIN,
                f"Điểm cuối DoH {ep} phải trả NXDOMAIN",
            )

    # -------------------------------------------------------------------------
    # 6. RAM TTL Cache & Failover Upstream
    # -------------------------------------------------------------------------

    def test_06_ttl_cache_transaction_id_and_upstream_failover(self) -> None:
        proxy = LocalDnsProxy(
            storage=self.storage,
            upstream_resolver=self.fake_upstream,
            monotonic_fn=self.clock.monotonic,
            wall_time_fn=self.clock.wall_time,
        )

        # Truy vấn lần 1 (Cache Miss): gọi upstream
        resp1 = proxy.query("khanacademy.org", "A", request_id=0x1111)
        self.assertEqual(resp1.header.rcode, RCODE.NOERROR)
        self.assertEqual(resp1.header.id, 0x1111)
        self.assertEqual(len(self.fake_upstream.calls), 1)

        # Truy vấn lần 2 với Transaction ID khác (Cache Hit): không gọi lại upstream, trả đúng ID 0x2222
        resp2 = proxy.query("khanacademy.org", "A", request_id=0x2222)
        self.assertEqual(resp2.header.rcode, RCODE.NOERROR)
        self.assertEqual(resp2.header.id, 0x2222)
        self.assertEqual(
            len(self.fake_upstream.calls),
            1,
            "Cache Hit không được phép gọi lại Upstream!",
        )
        self.assertEqual(proxy.get_stats()["cache_hits"], 1)

        # Sau khi thời gian trôi qua vượt TTL (180s) -> Cache hết hạn -> gọi lại upstream
        self.clock.advance(185.0)
        resp3 = proxy.query("khanacademy.org", "A", request_id=0x3333)
        self.assertEqual(resp3.header.id, 0x3333)
        self.assertEqual(len(self.fake_upstream.calls), 2)

        # Kiểm tra Failover: khi Upstream chính (1.1.1.1) timeout/lỗi -> tự động chuyển sang Upstream phụ (8.8.8.8)
        self.fake_upstream.fail_primary = True
        resp_failover = proxy.query("wikipedia.org", "A", request_id=0x4444)
        self.assertEqual(resp_failover.header.rcode, RCODE.NOERROR)
        self.assertEqual(resp_failover.header.id, 0x4444)
        self.assertEqual(proxy.get_stats()["upstream_failovers"], 1)
        self.assertEqual(self.fake_upstream.calls[-1][2], ("8.8.8.8", 53))

    # -------------------------------------------------------------------------
    # 7. Nạp nóng (reload_policy) & Fail-Open
    # -------------------------------------------------------------------------

    def test_07_hot_reload_policy_clears_cache_and_fail_open_mode(self) -> None:
        proxy = LocalDnsProxy(
            storage=self.storage,
            policy={
                "policy_id": 105,
                "dns_control": {
                    "enforce_safesearch": True,
                    "blocked_categories": ["social_media"],
                    "blocked_domains": [],
                },
            },
            upstream_resolver=self.fake_upstream,
            monotonic_fn=self.clock.monotonic,
            wall_time_fn=self.clock.wall_time,
        )

        # Ban đầu roblox.com (nhóm games) chưa bị chặn -> được lưu vào cache
        resp_before = proxy.query("roblox.com", "A")
        self.assertEqual(resp_before.header.rcode, RCODE.NOERROR)
        self.assertGreater(len(proxy.cache), 0)

        # Nạp nóng policy mới chặn thêm nhóm "games" -> cache phải bị xóa trắng ngay và roblox.com bị chặn tức thì
        proxy.reload_policy({
            "policy_id": 106,
            "dns_control": {
                "enforce_safesearch": True,
                "blocked_categories": ["social_media", "games"],
                "blocked_domains": [],
            },
        })
        self.assertEqual(len(proxy.cache), 0, "reload_policy phải xóa trắng DNSCache ngay lập tức")
        resp_after_block = proxy.query("roblox.com", "A")
        self.assertEqual(resp_after_block.header.rcode, RCODE.NXDOMAIN)

        # Khi bật Fail-Open (mất kết nối Server > 4 ngày): bỏ qua mọi quy tắc chặn & SafeSearch
        proxy.set_fail_open(True)
        self.assertTrue(proxy.fail_open_active)
        resp_fail_open_tiktok = proxy.query("tiktok.com", "A")
        self.assertEqual(resp_fail_open_tiktok.header.rcode, RCODE.NOERROR)

        # Tắt Fail-Open -> chặn lại ngay lập tức
        proxy.set_fail_open(False)
        self.assertFalse(proxy.fail_open_active)
        resp_restored_block = proxy.query("tiktok.com", "A")
        self.assertEqual(resp_restored_block.header.rcode, RCODE.NXDOMAIN)

    # -------------------------------------------------------------------------
    # 8. Lược đồ sự kiện F3 (7 trường), rút gọn SLD & chống trùng 5 giây
    # -------------------------------------------------------------------------

    def test_08_f3_event_schema_sld_extraction_and_5s_deduplication(self) -> None:
        # Kiểm tra hàm rút gọn tên miền cấp hai (SLD)
        self.assertEqual(extract_second_level_domain("www.fit.hcmus.edu.vn"), "hcmus.edu.vn")
        self.assertEqual(extract_second_level_domain("portal.moet.gov.vn"), "moet.gov.vn")
        self.assertEqual(extract_second_level_domain("news.dantri.com.vn"), "dantri.com.vn")
        self.assertEqual(extract_second_level_domain("cs.ox.ac.uk"), "ox.ac.uk")
        self.assertEqual(extract_second_level_domain("m.tiktok.com."), "tiktok.com")
        self.assertEqual(extract_second_level_domain("tiktok.com"), "tiktok.com")

        proxy = LocalDnsProxy(
            storage=self.storage,
            policy={
                "policy_id": 202,
                "dns_control": {
                    "enforce_safesearch": True,
                    "blocked_categories": ["social_media"],
                },
            },
            dedup_window_sec=5.0,
            upstream_resolver=self.fake_upstream,
            monotonic_fn=self.clock.monotonic,
            wall_time_fn=self.clock.wall_time,
        )

        # Gửi 5 truy vấn liên tiếp tới các subdomain của tiktok.com trong vòng 2 giây (< 5.0s)
        proxy.query("tiktok.com", "A")
        self.clock.advance(0.5)
        proxy.query("m.tiktok.com", "A")
        self.clock.advance(0.5)
        proxy.query("api.tiktok.com", "AAAA")
        self.clock.advance(1.0)
        proxy.query("cdn.tiktok.com", "A")

        # Gửi 3 truy vấn liên tiếp tới các subdomain của hcmus.edu.vn trong vòng 1 giây
        proxy.query("www.fit.hcmus.edu.vn", "A")
        proxy.query("courses.hcmus.edu.vn", "A")
        proxy.query("hcmus.edu.vn", "AAAA")

        batch_1 = self.storage.get_unsynced_batch(limit=200)
        self.assertIsNotNone(batch_1)
        _, events_1 = batch_1  # type: ignore[misc]

        # Nhờ lọc trùng 5.0s theo (type, sld), chỉ có đúng 2 sự kiện được ghi:
        # 1 sự kiện blocked_domain cho "tiktok.com" và 1 sự kiện domain_query cho "hcmus.edu.vn"
        self.assertEqual(len(events_1), 2)

        expected_keys = {
            "ts",
            "device_id",
            "child_id",
            "type",
            "subject",
            "duration_sec",
            "policy_id",
        }
        for ev in events_1:
            self.assertEqual(
                set(ev.keys()),
                expected_keys,
                "Sự kiện F3 bắt buộc chỉ gồm đúng 7 trường theo Hợp đồng 1",
            )
            self.assertEqual(ev["duration_sec"], 0)
            self.assertEqual(ev["policy_id"], 202)

        self.assertEqual(events_1[0]["type"], "blocked_domain")
        self.assertEqual(events_1[0]["subject"], "tiktok.com")
        self.assertEqual(events_1[1]["type"], "domain_query")
        self.assertEqual(events_1[1]["subject"], "hcmus.edu.vn")

        # Sau khi thời gian trôi qua > 5.0 giây, truy vấn lại sẽ được ghi sự kiện mới
        self.storage.mark_batch_synced(batch_1[0])  # type: ignore[index]
        self.clock.advance(5.5)
        proxy.query("m.tiktok.com", "A")
        batch_2 = self.storage.get_unsynced_batch(limit=200)
        self.assertIsNotNone(batch_2)
        self.assertEqual(len(batch_2[1]), 1)  # type: ignore[index]
        self.assertEqual(batch_2[1][0]["subject"], "tiktok.com")  # type: ignore[index]

    # -------------------------------------------------------------------------
    # 9. Khôi phục an toàn WindowsDnsManager, Watchdog & Benchmark M4
    # -------------------------------------------------------------------------

    def test_09_windows_dns_manager_safe_restore_on_interrupt_and_watchdog(self) -> None:
        backup_file = self.tmp_path / "dns_backup.json"

        # Trạng thái card mạng giả lập ban đầu: 1 card DHCP (Wi-Fi) và 1 card Static (Ethernet)
        adapter_state: dict[str, dict[str, Any]] = {
            "Wi-Fi": {
                "alias": "Wi-Fi",
                "interface_index": 11,
                "interface_guid": "{11111111-2222-3333-4444-555555555555}",
                "ipv4_mode": "dhcp",
                "ipv4_servers": ["192.168.1.1"],
                "ipv6_mode": "dhcp",
                "ipv6_servers": [],
            },
            "Ethernet": {
                "alias": "Ethernet",
                "interface_index": 12,
                "interface_guid": "{66666666-7777-8888-9999-000000000000}",
                "ipv4_mode": "static",
                "ipv4_servers": ["1.1.1.1", "8.8.4.4"],
                "ipv6_mode": "static",
                "ipv6_servers": ["2606:4700:4700::1111"],
            },
        }
        applied_history: list[tuple[str, str, str | None]] = []
        restored_history: list[dict[str, Any]] = []
        flush_count = 0

        def fake_probe() -> list[dict[str, Any]]:
            return [dict(v) for v in adapter_state.values()]

        def fake_apply(ad: dict[str, Any], v4: str, v6: str | None) -> None:
            alias = str(ad["alias"])
            applied_history.append((alias, v4, v6))
            adapter_state[alias]["ipv4_mode"] = "static"
            adapter_state[alias]["ipv4_servers"] = [v4]
            if v6:
                adapter_state[alias]["ipv6_mode"] = "static"
                adapter_state[alias]["ipv6_servers"] = [v6]

        def fake_restore(ad: dict[str, Any]) -> None:
            alias = str(ad["alias"])
            restored_history.append(dict(ad))
            adapter_state[alias]["ipv4_mode"] = ad["ipv4_mode"]
            adapter_state[alias]["ipv4_servers"] = list(ad["ipv4_servers"])
            adapter_state[alias]["ipv6_mode"] = ad["ipv6_mode"]
            adapter_state[alias]["ipv6_servers"] = list(ad["ipv6_servers"])

        def fake_flush() -> None:
            nonlocal flush_count
            flush_count += 1

        mgr = WindowsDnsManager(
            backup_path=backup_file,
            adapter_probe_fn=fake_probe,
            apply_adapter_fn=fake_apply,
            restore_adapter_fn=fake_restore,
            flush_dns_fn=fake_flush,
            is_admin_fn=lambda: True,
        )

        # Giả lập chạy trong context manager -> bị đổi DNS tay sang 8.8.8.8 -> Watchdog bắt được -> sau đó bấm Ctrl+C (KeyboardInterrupt)
        with self.assertRaises(KeyboardInterrupt):
            with mgr:
                self.assertTrue(backup_file.exists(), "Phải tạo tệp dns_backup.json trước khi sửa DNS")
                self.assertEqual(adapter_state["Wi-Fi"]["ipv4_servers"], ["127.0.0.1"])
                self.assertEqual(adapter_state["Ethernet"]["ipv4_servers"], ["127.0.0.1"])

                # Giả lập người dùng mở cài đặt mạng đổi DNS card Wi-Fi sang 8.8.8.8
                adapter_state["Wi-Fi"]["ipv4_servers"] = ["8.8.8.8"]
                reverted = mgr.check_and_revert_tamper()
                self.assertEqual(len(reverted), 1)
                self.assertEqual(reverted[0]["type"], "dns_tamper_reverted")
                self.assertEqual(adapter_state["Wi-Fi"]["ipv4_servers"], ["127.0.0.1"])
                self.assertEqual(mgr.tamper_revert_count, 1)

                # Giả lập nhấn Ctrl+C
                raise KeyboardInterrupt("User pressed Ctrl+C")

        # Xác nhận sau khi thoát bằng KeyboardInterrupt, restore_dns() ĐÃ ĐƯỢC GỌI tự động:
        self.assertFalse(backup_file.exists(), "Tệp backup phải được xóa sau khi khôi phục")
        self.assertEqual(len(restored_history), 2)
        self.assertEqual(adapter_state["Wi-Fi"]["ipv4_mode"], "dhcp")
        self.assertEqual(adapter_state["Wi-Fi"]["ipv4_servers"], ["192.168.1.1"])
        self.assertEqual(adapter_state["Ethernet"]["ipv4_mode"], "static")
        self.assertEqual(adapter_state["Ethernet"]["ipv4_servers"], ["1.1.1.1", "8.8.4.4"])
        self.assertGreaterEqual(flush_count, 3)

    def test_10_udp_server_and_m4_benchmark_execution(self) -> None:
        # Kiểm chứng công cụ đo benchmark Phụ lục M4 trên 60 tên miền và >= 30 mẫu độ trễ
        report = run_m4_benchmark(samples=30, use_real_upstream=False)
        self.assertEqual(report["total_tested_domains"], 60)
        self.assertGreaterEqual(report["block_rate_pct"], 95.0)
        self.assertEqual(report["block_rate_pct"], 100.0)
        self.assertEqual(report["education_false_positives"], 0)
        self.assertTrue(report["safesearch_ok"])
        self.assertTrue(report["canary_ok"])

        for key in ("direct_no_proxy", "proxy_cache_miss", "proxy_cache_hit"):
            metrics = report["latency_summary"][key]
            self.assertEqual(metrics["samples"], 30)
            self.assertGreaterEqual(metrics["p50_ms"], 0.0)
            self.assertGreaterEqual(metrics["p95_ms"], metrics["p50_ms"])
            self.assertGreaterEqual(metrics["max_ms"], metrics["p95_ms"])


if __name__ == "__main__":
    unittest.main()
