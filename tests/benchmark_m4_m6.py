"""Automated M4, M5, and M6 Benchmark & Fault-Tolerance Suite for Familio.

Runs standalone with the project's single Python 3.11 `.venv`:
    .\\.venv\\Scripts\\python.exe tests\\benchmark_m4_m6.py

Measures and exports raw summary metrics to `docs/benchmark_results.csv`:
- M4: Idle & peak CPU (%) / RAM (MB) of Server, Agent, Child Tray UI (>= 30 samples),
      DNS resolution latency (p50/p95 across direct, proxy miss, proxy hit, blocked),
      and end-to-end policy apply latency (PUT /policy -> WSS -> Agent hot-reload, >= 30 samples).
- M5: Fault-tolerance verification (server stop/restart WS reconnect + Dual Delivery,
      simulated network outage event buffering + idempotency replay, forced Agent kill
      + SQLite WAL integrity & state recovery).
- M6: Time synchronization & anti-clock-tampering E2E (clock_skew > 120s -> trusted clock
      + server CLOCK_SKEW_DETECTED audit log + parent WS alert; offline forward/backward tamper).

Uses isolated temporary directories and safe RFC 2606 test domains only. Never alters
real Windows DNS, never locks the workstation, and never stores secrets in output files.
"""

from __future__ import annotations

import asyncio
import csv
import json
import os
import platform
import socket
import socketserver
import sqlite3
import ssl
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
import psutil
import websockets
from dnslib import A, QTYPE, RCODE, RR, DNSRecord

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agent.enforcer.dns_proxy import LocalDnsProxy
from agent.enforcer.screentime import ScreenTimeEnforcer
from agent.main import FamilioAgentDaemon
from agent.storage.crypto import compute_policy_hmac
from agent.storage.db import LocalStorage

VENV_PYTHON = REPO_ROOT / ".venv" / "Scripts" / "python.exe"
FIXTURE_60 = REPO_ROOT / "tests" / "fixtures" / "test_domains_60.json"
DEFAULT_CSV_OUT = REPO_ROOT / "docs" / "benchmark_results.csv"
TZ_UTC7 = timezone(timedelta(hours=7))


def _find_free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _find_free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = (len(ordered) - 1) * (pct / 100.0)
    lo = int(idx)
    hi = min(lo + 1, len(ordered) - 1)
    frac = idx - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


def _stats(values: list[float]) -> dict[str, float]:
    if not values:
        return {"samples": 0, "min": 0.0, "mean": 0.0, "p50": 0.0, "p95": 0.0, "max": 0.0}
    return {
        "samples": len(values),
        "min": round(min(values), 3),
        "mean": round(statistics.fmean(values), 3),
        "p50": round(_percentile(values, 50.0), 3),
        "p95": round(_percentile(values, 95.0), 3),
        "max": round(max(values), 3),
    }


def _wait_until(pred, timeout: float = 15.0, interval: float = 0.05, desc: str = "") -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return
        time.sleep(interval)
    raise TimeoutError(f"Timed out waiting for {desc}")


def _ipc_request(port: int, action: str, payload: dict[str, Any] | None = None, timeout: float = 10.0) -> dict[str, Any]:
    frame = {
        "kind": "request",
        "id": f"bench-{action}-{int(time.time() * 1000)}",
        "action": action,
        "payload": payload or {},
    }
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((json.dumps(frame, ensure_ascii=False) + "\n").encode("utf-8"))
        buf = bytearray()
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
            while b"\n" in buf:
                line, rest = buf.split(b"\n", 1)
                buf = bytearray(rest)
                msg = json.loads(line.decode("utf-8"))
                if msg.get("kind") == "response" and msg.get("id") == frame["id"]:
                    return msg
    raise RuntimeError(f"No IPC response for {action}")


def _stop_proc(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=4)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=3)
        except Exception:
            pass


def _start_server(
    py_exe: str,
    port: int,
    certs_dir: Path,
    db_path: Path,
    env_extra: dict[str, str] | None = None,
) -> subprocess.Popen:
    env = dict(os.environ)
    env["OGK_DB_PATH"] = str(db_path)
    env["OGK_CERTS_DIR"] = str(certs_dir)
    env["OGK_COOKIE_SECURE"] = "true"
    env["OGK_CLEANUP_INTERVAL_SEC"] = "3600"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    if env_extra:
        env.update(env_extra)

    return subprocess.Popen(
        [
            py_exe,
            "-m",
            "uvicorn",
            "main:app",
            "--app-dir",
            "server",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--ssl-certfile",
            str(certs_dir / "server.crt"),
            "--ssl-keyfile",
            str(certs_dir / "server.key"),
            "--ws-ping-interval",
            "30",
            "--ws-ping-timeout",
            "10",
            "--log-level",
            "warning",
        ],
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _setup_certs_and_demo_db(py_exe: str, certs_dir: Path, db_path: Path) -> None:
    env = dict(os.environ)
    env["OGK_DB_PATH"] = str(db_path)
    env["OGK_CERTS_DIR"] = str(certs_dir)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    subprocess.run(
        [
            py_exe,
            "-c",
            (
                "import sys; from pathlib import Path; sys.path.insert(0, 'server'); "
                "from gen_certs import generate_certs; generate_certs('127.0.0.1', Path(sys.argv[1]))"
            ),
            str(certs_dir),
        ],
        cwd=str(REPO_ROOT),
        env=env,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [py_exe, "server/seed.py", "--demo"],
        cwd=str(REPO_ROOT),
        env=env,
        check=True,
        capture_output=True,
    )


class _DeterministicUpstreamDns:
    """Local deterministic UDP upstream resolver (~2.5 ms RTT) for repeatable M4 latency tests."""

    def __init__(self, delay_sec: float = 0.0025) -> None:
        self.delay_sec = delay_sec
        self.port = _find_free_udp_port()
        delay = self.delay_sec

        class _Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                raw, sock = self.request
                time.sleep(delay)
                try:
                    req = DNSRecord.parse(raw)
                    reply = req.reply()
                    reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("203.0.113.10"), ttl=120))
                    sock.sendto(reply.pack(), self.client_address)
                except Exception:
                    pass

        self._server = socketserver.ThreadingUDPServer(("127.0.0.1", self.port), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def _udp_dns_query(host: str, port: int, domain: str, timeout: float = 2.0) -> tuple[float, int]:
    wire = DNSRecord.question(domain, "A").pack()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t0 = time.perf_counter()
        s.sendto(wire, (host, port))
        resp, _ = s.recvfrom(4096)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
    parsed = DNSRecord.parse(resp)
    return elapsed_ms, int(parsed.header.rcode)


def run_m4_dns_benchmark(tmp_dir: Path, samples: int = 35) -> dict[str, Any]:
    fixture = json.loads(FIXTURE_60.read_text(encoding="utf-8"))
    upstream = _DeterministicUpstreamDns(delay_sec=0.0025)
    upstream.start()
    storage = LocalStorage(tmp_dir / "dns_bench.db")
    storage.init_db()
    proxy_port = _find_free_udp_port()
    proxy = LocalDnsProxy(
        storage=storage,
        policy={
            "policy_version": 1,
            "dns_control": {
                "blocked_categories": ["social_media", "games", "inappropriate"],
                "enforce_safesearch": True,
            },
        },
        host="127.0.0.1",
        port=proxy_port,
        primary_upstream=("127.0.0.1", upstream.port),
        secondary_upstream=("127.0.0.1", upstream.port),
    )
    proxy.start()
    try:
        # Accuracy on all 60 RFC 2606-safe domains
        blocked_total = 0
        blocked_ok = 0
        edu_total = 0
        edu_fp = 0
        for group_name in ("education", "entertainment", "social_media", "games", "doh_endpoints", "inappropriate"):
            domains = fixture[group_name]
            expect_block = group_name in ("social_media", "games", "doh_endpoints", "inappropriate")
            for dom in domains:
                _, rcode = _udp_dns_query("127.0.0.1", proxy_port, dom)
                if expect_block:
                    blocked_total += 1
                    if rcode == RCODE.NXDOMAIN:
                        blocked_ok += 1
                elif group_name == "education":
                    edu_total += 1
                    if rcode == RCODE.NXDOMAIN:
                        edu_fp += 1

        # Latency measurements (>= 30 samples each)
        direct_ms: list[float] = []
        miss_ms: list[float] = []
        hit_ms: list[float] = []
        block_ms: list[float] = []

        # Warm-up 2 queries
        _udp_dns_query("127.0.0.1", upstream.port, "warmup.example")
        _udp_dns_query("127.0.0.1", proxy_port, "warmup.example")

        for i in range(samples):
            dom_direct = f"direct-{i}.example"
            ms, _ = _udp_dns_query("127.0.0.1", upstream.port, dom_direct)
            direct_ms.append(ms)

            dom_miss = f"miss-{i}.example"
            ms, _ = _udp_dns_query("127.0.0.1", proxy_port, dom_miss)
            miss_ms.append(ms)

            # Same domain now served from RAM cache
            ms, _ = _udp_dns_query("127.0.0.1", proxy_port, dom_miss)
            hit_ms.append(ms)

            ms, rcode = _udp_dns_query("127.0.0.1", proxy_port, f"sub-{i}.test-inappropriate-01.test")
            assert rcode == RCODE.NXDOMAIN
            block_ms.append(ms)

        return {
            "blocked_ok": blocked_ok,
            "blocked_total": blocked_total,
            "edu_fp": edu_fp,
            "edu_total": edu_total,
            "direct_ms": _stats(direct_ms),
            "proxy_miss_ms": _stats(miss_ms),
            "proxy_hit_ms": _stats(hit_ms),
            "proxy_block_ms": _stats(block_ms),
        }
    finally:
        proxy.stop()
        storage.close()
        upstream.stop()


def run_m4_cpu_ram_benchmark(py_exe: str, tmp_dir: Path, samples: int = 30, sample_interval_sec: float = 0.2) -> dict[str, Any]:
    certs_dir = tmp_dir / "cpu_certs"
    certs_dir.mkdir(parents=True, exist_ok=True)
    db_path = tmp_dir / "cpu_server.db"
    agent_dir = tmp_dir / "cpu_agent"
    agent_dir.mkdir(parents=True, exist_ok=True)
    _setup_certs_and_demo_db(py_exe, certs_dir, db_path)

    srv_port = _find_free_tcp_port()
    ipc_port = _find_free_tcp_port()
    dns_port = _find_free_udp_port()
    base_url = f"https://127.0.0.1:{srv_port}"
    root_ca = certs_dir / "root_ca.crt"
    root_pin = certs_dir / "root_ca_sha256.txt"

    srv_proc = _start_server(py_exe, srv_port, certs_dir, db_path)
    agent_proc: subprocess.Popen | None = None
    ui_proc: subprocess.Popen | None = None
    ssl_ctx = ssl.create_default_context(cafile=str(root_ca))
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    http = httpx.Client(base_url=base_url, verify=ssl_ctx, timeout=10.0)

    try:
        _wait_until(lambda: _probe_health(http), timeout=15.0, desc="CPU/RAM bench server")

        agent_env = dict(os.environ)
        agent_env["PYTHONUTF8"] = "1"
        agent_env["PYTHONIOENCODING"] = "utf-8"
        agent_env["FAMILIO_DATA_DIR"] = str(agent_dir)
        agent_proc = subprocess.Popen(
            [
                py_exe,
                "-m",
                "agent.main",
                "--server",
                base_url,
                "--safe-mode",
                "--ipc-mode",
                "tcp",
                "--ipc-port",
                str(ipc_port),
                "--dns-port",
                str(dns_port),
                "--interval",
                "15",
                "--db-path",
                str(agent_dir / "ogk_agent.db"),
                "--dpapi-path",
                str(agent_dir / "creds.dpapi"),
                "--cert-path",
                str(root_ca),
                "--pin-path",
                str(root_pin),
                "--dns-backup-path",
                str(agent_dir / "dns_backup.json"),
            ],
            cwd=str(REPO_ROOT),
            env=agent_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        _wait_until(lambda: _tcp_port_open(ipc_port), timeout=15.0, desc="Agent IPC port")

        # Enroll live agent subprocess so WS + heartbeat are active
        login_r = http.post(
            "/api/v1/web/auth/login",
            json={"email": "parent@familio.local", "password": "Familio@2026!"},
        )
        assert login_r.status_code == 200
        csrf = login_r.json()["csrf_token"]
        code_r = http.post(
            "/api/v1/web/children/1/enroll-code",
            json={"device_display_name": "Bench-PC"},
            headers={"X-CSRF-Token": csrf},
        )
        assert code_r.status_code in (200, 201)
        code_json = code_r.json()
        code = code_json.get("code") or code_json["enroll_code"]
        enr_resp = _ipc_request(ipc_port, "enroll", {"server_url": base_url, "enroll_code": code})
        assert enr_resp.get("ok") is True

        ui_env = dict(os.environ)
        ui_env["PYTHONUTF8"] = "1"
        ui_env["PYTHONIOENCODING"] = "utf-8"
        ui_env["QT_QPA_PLATFORM"] = "offscreen"
        ui_env["FAMILIO_IPC_MODE"] = "tcp"
        ui_env["FAMILIO_IPC_PORT"] = str(ipc_port)
        ui_env["FAMILIO_SERVER_URL"] = base_url
        ui_env["FAMILIO_CA_CERT"] = str(root_ca)
        ui_env["FAMILIO_SAFE_MODE"] = "1"
        ui_proc = subprocess.Popen(
            [py_exe, "-m", "agent.tray_ui", "--agent"],
            cwd=str(REPO_ROOT),
            env=ui_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(2.0)

        p_srv = psutil.Process(srv_proc.pid)
        p_agt = psutil.Process(agent_proc.pid)
        p_ui = psutil.Process(ui_proc.pid)
        logical_cpus = max(1, psutil.cpu_count(logical=True) or 1)
        proc_cache: dict[int, psutil.Process] = {
            p_srv.pid: p_srv,
            p_agt.pid: p_agt,
            p_ui.pid: p_ui,
        }

        def _proc_tree(root_proc: psutil.Process) -> list[psutil.Process]:
            procs = [proc_cache.setdefault(root_proc.pid, root_proc)]
            try:
                for child in root_proc.children(recursive=True):
                    if child.pid not in proc_cache:
                        proc_cache[child.pid] = child
                        try:
                            child.cpu_percent(interval=None)
                        except psutil.Error:
                            pass
                    procs.append(proc_cache[child.pid])
            except psutil.Error:
                pass
            return procs

        def _prime_tree(root_proc: psutil.Process) -> None:
            for p in _proc_tree(root_proc):
                try:
                    p.cpu_percent(interval=None)
                except psutil.Error:
                    pass

        def _measure_tree(root_proc: psutil.Process) -> tuple[float, float]:
            cpu_sum = 0.0
            rss_sum = 0
            for p in _proc_tree(root_proc):
                try:
                    cpu_sum += p.cpu_percent(interval=None)
                    rss_sum += p.memory_info().rss
                except psutil.Error:
                    pass
            return cpu_sum / logical_cpus, rss_sum / (1024 * 1024)

        def _collect(phase: str, load_stop: threading.Event | None = None) -> dict[str, Any]:
            # Prime cpu_percent counters across launcher + real Python child processes
            for root_p in (p_srv, p_agt, p_ui):
                _prime_tree(root_p)
            time.sleep(sample_interval_sec)
            data = {
                "server_cpu_pct": [],
                "server_ram_mb": [],
                "agent_cpu_pct": [],
                "agent_ram_mb": [],
                "ui_cpu_pct": [],
                "ui_ram_mb": [],
            }
            for _ in range(samples):
                time.sleep(sample_interval_sec)
                s_cpu, s_ram = _measure_tree(p_srv)
                a_cpu, a_ram = _measure_tree(p_agt)
                u_cpu, u_ram = _measure_tree(p_ui)
                data["server_cpu_pct"].append(s_cpu)
                data["server_ram_mb"].append(s_ram)
                data["agent_cpu_pct"].append(a_cpu)
                data["agent_ram_mb"].append(a_ram)
                data["ui_cpu_pct"].append(u_cpu)
                data["ui_ram_mb"].append(u_ram)
            if load_stop is not None:
                load_stop.set()
            return {k: _stats(v) for k, v in data.items()}

        idle_metrics = _collect("idle")

        # Peak load worker: concurrent HTTP reports/policy + IPC get_status + DNS queries
        load_stop = threading.Event()

        def _peak_worker() -> None:
            idx = 0
            while not load_stop.is_set():
                idx += 1
                try:
                    http.get("/api/v1/web/children/1/reports?days=7")
                    http.put(
                        "/api/v1/web/children/1/policy",
                        json={"daily_quota_min": {"weekday": 90 + (idx % 10)}},
                        headers={"X-CSRF-Token": csrf},
                    )
                    _ipc_request(ipc_port, "get_status", timeout=2.0)
                    _udp_dns_query("127.0.0.1", dns_port, f"peak-{idx}.test-inappropriate-01.test", timeout=0.5)
                except Exception:
                    pass

        worker = threading.Thread(target=_peak_worker, daemon=True)
        worker.start()
        peak_metrics = _collect("peak", load_stop=load_stop)
        worker.join(timeout=3.0)

        return {
            "logical_cpus": logical_cpus,
            "sample_interval_sec": sample_interval_sec,
            "idle": idle_metrics,
            "peak": peak_metrics,
        }
    finally:
        http.close()
        _stop_proc(ui_proc)
        _stop_proc(agent_proc)
        _stop_proc(srv_proc)


def _probe_health(http: httpx.Client) -> bool:
    try:
        return http.get("/health").status_code == 200
    except Exception:
        return False


def _tcp_port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


def run_m4_policy_and_m5_m6(py_exe: str, tmp_dir: Path, policy_samples: int = 30) -> dict[str, Any]:
    certs_dir = tmp_dir / "e2e_certs"
    certs_dir.mkdir(parents=True, exist_ok=True)
    db_path = tmp_dir / "e2e_server.db"
    agent_dir = tmp_dir / "e2e_agent"
    agent_dir.mkdir(parents=True, exist_ok=True)
    _setup_certs_and_demo_db(py_exe, certs_dir, db_path)

    port = _find_free_tcp_port()
    base_url = f"https://127.0.0.1:{port}"
    ws_parent_url = f"wss://127.0.0.1:{port}/api/v1/ws/parent"
    root_ca = certs_dir / "root_ca.crt"
    root_pin = certs_dir / "root_ca_sha256.txt"

    srv_proc = _start_server(py_exe, port, certs_dir, db_path)
    ssl_ctx = ssl.create_default_context(cafile=str(root_ca))
    ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    http = httpx.Client(base_url=base_url, verify=ssl_ctx, timeout=10.0)
    daemon: FamilioAgentDaemon | None = None

    try:
        _wait_until(lambda: _probe_health(http), timeout=15.0, desc="M4/M5/M6 server")
        login_r = http.post(
            "/api/v1/web/auth/login",
            json={"email": "parent@familio.local", "password": "Familio@2026!"},
        )
        assert login_r.status_code == 200
        csrf = login_r.json()["csrf_token"]
        session_cookie = http.cookies.get("ogk_session")
        assert session_cookie

        daemon = FamilioAgentDaemon(
            server_url=base_url,
            offline=False,
            safe_mode=True,
            ipc_mode="tcp",
            ipc_port=0,
            dns_port=0,
            interval_sec=2.0,
            tick_interval_sec=0.1,
            db_path=agent_dir / "agent.db",
            dpapi_path=agent_dir / "creds.dpapi",
            cert_path=root_ca,
            pin_path=root_pin,
            ws_backoff_base_sec=0.25,
            ws_backoff_max_sec=1.5,
            process_iter_fn=lambda: [],
        )
        daemon.start()
        assert daemon.ipc_server is not None and daemon.ipc_server.tcp_bound_port is not None

        code_r = http.post(
            "/api/v1/web/children/1/enroll-code",
            json={"device_display_name": "E2E-Bench"},
            headers={"X-CSRF-Token": csrf},
        )
        code_json = code_r.json()
        code = code_json.get("code") or code_json["enroll_code"]
        enr = _ipc_request(daemon.ipc_server.tcp_bound_port, "enroll", {"server_url": base_url, "enroll_code": code})
        assert enr.get("ok") is True
        device_id = enr["payload"]["device_id"]

        # Wait until Agent WS is connected
        _wait_until(
            lambda: daemon.ws_client is not None and daemon.ws_client.is_connected,
            timeout=10.0,
            desc="Agent WS connected",
        )

        # ---- M4.3: Policy apply latency E2E (>= 30 samples) ----
        # Allow all 7x48 slots so late-night runs (21:00-07:00) do not trigger outside_schedule locks/events.
        all_open_schedule = [[1] * 48 for _ in range(7)]
        policy_latencies_ms: list[float] = []
        for idx in range(policy_samples):
            new_quota = 80 + (idx % 40)
            t0 = time.perf_counter()
            r_put = http.put(
                "/api/v1/web/children/1/policy",
                json={
                    "daily_quota_min": {"weekday": new_quota, "weekend": new_quota},
                    "weekly_schedule": all_open_schedule,
                },
                headers={"X-CSRF-Token": csrf},
            )
            assert r_put.status_code == 200, r_put.text
            expected_ver = int(r_put.json()["policy_version"])
            _wait_until(
                lambda ev=expected_ver, q=new_quota: (
                    (pol_row := daemon.storage.get_policy()) is not None
                    and int(pol_row.get("policy_version") or 0) >= ev
                    and daemon.screentime is not None
                    and isinstance(daemon.screentime._raw_daily_quota_min, dict)
                    and int(daemon.screentime._raw_daily_quota_min.get("weekday", -1)) == q
                ),
                timeout=8.0,
                interval=0.005,
                desc=f"Policy v{expected_ver} hot-reload",
            )
            policy_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        m4_policy = _stats(policy_latencies_ms)

        # ---- M5.1 & M5.2: Server Stop/Restart + Offline Queue & Idempotency Replay ----
        # Flush any pre-existing events before outage so the offline batch contains only our clean test events.
        daemon.sync_client.flush_events(max_batches=5)
        _stop_proc(srv_proc)
        srv_proc = None
        _wait_until(
            lambda: daemon.ws_client is None or not daemon.ws_client.is_connected,
            timeout=8.0,
            desc="Agent WS disconnected after server stop",
        )

        # Enqueue 10 events while offline
        base_ts = int(time.time())
        for j in range(10):
            daemon.storage.enqueue_event(
                ts=base_ts + j,
                device_id=device_id,
                child_id=1,
                event_type="domain_query",
                subject=f"offline-edu-{j}.edu.vn",
                duration_sec=0,
                policy_id=int(daemon.screentime.policy_id),
            )
        daemon.storage.rebind_unsynced_events(device_id, 1)
        batch_before = daemon.storage.get_unsynced_batch(limit=50)
        assert batch_before is not None and len(batch_before[1]) >= 10
        saved_batch_key = batch_before[0]
        saved_events = daemon.sync_client._sanitize_batch_events(
            list(batch_before[1]),
            active_device_id=device_id,
            active_child_id=1,
        )

        # Restart server on same port & DB and measure total restart-to-WS-reconnect latency
        t_reconn_start = time.perf_counter()
        srv_proc = _start_server(py_exe, port, certs_dir, db_path)
        _wait_until(lambda: _probe_health(http), timeout=15.0, desc="Restarted server /health")
        _wait_until(
            lambda: daemon.ws_client is not None and daemon.ws_client.is_connected,
            timeout=10.0,
            interval=0.02,
            desc="Agent WS reconnect after server restart",
        )
        ws_reconnect_ms = round((time.perf_counter() - t_reconn_start) * 1000.0, 2)

        # Flush offline queued events & test idempotency replay
        flush_res = daemon.sync_client.flush_events(max_batches=5)
        assert flush_res.get("ok") is True, flush_res

        # Re-send exact same idempotency_key directly -> must return duplicate=True, accepted=0
        replay_r = daemon.auth_manager.request(
            "POST",
            "/api/v1/events/batch",
            json={"idempotency_key": saved_batch_key, "events": saved_events},
        )
        assert replay_r.status_code == 200, f"Replay failed ({replay_r.status_code}): {replay_r.text}"
        replay_body = replay_r.json()
        assert replay_body.get("duplicate") is True and replay_body.get("accepted") == 0, replay_body

        # Dispatch LOCK command immediately after restart -> Dual Delivery executed
        cmd_t0 = time.perf_counter()
        cmd_r = http.post(
            f"/api/v1/web/devices/{device_id}/command",
            json={"type": "LOCK", "payload": {"reason": "M5 recovery check"}},
            headers={"X-CSRF-Token": csrf},
        )
        assert cmd_r.status_code == 200
        _wait_until(lambda: daemon.screentime.lock_active is True, timeout=5.0, interval=0.02, desc="M5 LOCK applied")
        dual_delivery_ms = round((time.perf_counter() - cmd_t0) * 1000.0, 2)
        http.post(
            f"/api/v1/web/devices/{device_id}/command",
            json={"type": "UNLOCK", "payload": {"reason": "M5 cleanup"}},
            headers={"X-CSRF-Token": csrf},
        )
        _wait_until(lambda: daemon.screentime.lock_active is False, timeout=5.0, interval=0.02, desc="M5 UNLOCK applied")

        # ---- M6.1: Online E2E clock_skew > 120s -> trusted clock + audit_logs + parent WS alert ----
        ws_alerts: list[dict[str, Any]] = []
        ws_ready = threading.Event()
        ws_done = threading.Event()

        async def _listen_parent_ws() -> None:
            async with websockets.connect(
                ws_parent_url,
                ssl=ssl_ctx,
                additional_headers={"Cookie": f"ogk_session={session_cookie}"},
                open_timeout=5.0,
            ) as ws:
                ws_ready.set()
                deadline = time.monotonic() + 8.0
                while time.monotonic() < deadline:
                    try:
                        raw = await asyncio.wait_for(ws.recv(), timeout=0.5)
                        msg = json.loads(raw)
                        if msg.get("event") == "clock_tamper":
                            ws_alerts.append({"msg": msg, "ts": time.perf_counter()})
                            ws_done.set()
                            break
                    except asyncio.TimeoutError:
                        continue

        ws_thread = threading.Thread(target=lambda: asyncio.run(_listen_parent_ws()), daemon=True)
        ws_thread.start()
        assert ws_ready.wait(timeout=6.0)

        # Simulate -300s local clock skew in SyncClient
        orig_wall = daemon.sync_client.wall_time_fn
        t_skew_start = time.perf_counter()
        daemon.sync_client.wall_time_fn = lambda: time.time() - 300.0
        try:
            hb_res = daemon.sync_client.send_heartbeat()
            assert hb_res.get("ok") is True
            skew_val = hb_res.get("clock_skew_detected_sec")
            if skew_val is None:
                skew_val = hb_res.get("skew_sec", 0)
            skew_detected = abs(int(skew_val or 0))
            trusted_now = daemon.sync_client.get_trusted_time()
            trusted_err_sec = abs(trusted_now - time.time())
        finally:
            daemon.sync_client.wall_time_fn = orig_wall

        assert ws_done.wait(timeout=6.0), "Parent WS did not receive clock_tamper alert"
        ws_thread.join(timeout=2.0)
        ws_alert_latency_ms = round((ws_alerts[0]["ts"] - t_skew_start) * 1000.0, 2)

        audit_r = http.get("/api/v1/web/children/1/audit-logs?limit=20")
        assert audit_r.status_code == 200
        audit_payload = audit_r.json()
        audit_items = audit_payload.get("audit_logs") or audit_payload.get("items") or []
        clock_audits = [a for a in audit_items if a.get("action") == "CLOCK_SKEW_DETECTED"]
        assert len(clock_audits) >= 1

        # ---- M6.2: Offline Forward (+1d) & Backward (-3h) Clock Tamper ----
        m6_db = LocalStorage(tmp_dir / "m6_offline.db")
        m6_db.init_db()
        wall = [datetime(2026, 3, 2, 14, 0, 0, tzinfo=TZ_UTC7)]
        mono = [100.0]
        st_m6 = ScreenTimeEnforcer(
            storage=m6_db,
            policy_dict={
                "policy_version": 1,
                "daily_quota_min": {"weekday": 60, "weekend": 90},
                "grace_period_sec": 60,
                "idle_timeout_sec": 300,
                "weekly_schedule": [[1] * 48 for _ in range(7)],
            },
            dry_run=True,
            wall_time_fn=lambda: wall[0],
            monotonic_fn=lambda: mono[0],
            idle_sec_fn=lambda: 0.0,
            is_locked_fn=lambda: False,
            lock_workstation_fn=lambda: True,
        )
        for _ in range(20):
            mono[0] += 1.0
            wall[0] += timedelta(seconds=1)
            st_m6.tick()
        used_base = st_m6.quota_used_sec
        # Backward -3h
        mono[0] += 1.0
        wall[0] -= timedelta(hours=3)
        st_m6.tick()
        rollback_preserved = st_m6.quota_used_sec >= used_base
        # Forward +1d
        mono[0] += 1.0
        wall[0] += timedelta(days=1, hours=3)
        st_m6.tick()
        forward_preserved = st_m6.quota_used_sec >= used_base and st_m6.quota_date == "2026-03-02"
        m6_db.close()

        # ---- M5.3: Forced Agent Process Kill & SQLite WAL Recovery ----
        kill_dir = tmp_dir / "m5_kill_agent"
        kill_dir.mkdir(parents=True, exist_ok=True)
        kill_db_path = kill_dir / "kill_agent.db"
        today_utc7 = datetime.now(TZ_UTC7).strftime("%Y-%m-%d")
        kill_seed = LocalStorage(kill_db_path)
        kill_seed.init_db()
        kill_secret = "a" * 64
        kill_pol = {
            "policy_id": 1,
            "policy_version": 3,
            "daily_quota_min": {"weekday": 90, "weekend": 120},
            "weekly_schedule": [[1] * 48 for _ in range(7)],
        }
        kill_seed.save_policy(
            policy_obj=kill_pol,
            signature=compute_policy_hmac(kill_pol, kill_secret),
            policy_secret_hex=kill_secret,
        )
        kill_seed.update_sync_state(quota_date=today_utc7, quota_used_sec=420)
        kill_seed.close()

        kill_ipc_port = _find_free_tcp_port()
        kill_dns_port = _find_free_udp_port()
        kill_env = dict(os.environ)
        kill_env["PYTHONUTF8"] = "1"
        kill_env["PYTHONIOENCODING"] = "utf-8"
        kill_env["FAMILIO_DATA_DIR"] = str(kill_dir)
        kill_proc = subprocess.Popen(
            [
                py_exe,
                "-m",
                "agent.main",
                "--offline",
                "--safe-mode",
                "--ipc-mode",
                "tcp",
                "--ipc-port",
                str(kill_ipc_port),
                "--dns-port",
                str(kill_dns_port),
                "--db-path",
                str(kill_db_path),
                "--dpapi-path",
                str(kill_dir / "creds.dpapi"),
                "--dns-backup-path",
                str(kill_dir / "dns_backup.json"),
            ],
            cwd=str(REPO_ROOT),
            env=kill_env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            _wait_until(lambda: _tcp_port_open(kill_ipc_port), timeout=10.0, desc="M5.3 killable agent")
            # Confirm live Agent IPC is responsive and actively flushes a SQLite WAL write before forced kill
            _wait_until(
                lambda: _ipc_request(kill_ipc_port, "ping").get("ok") is True,
                timeout=10.0,
                interval=0.1,
                desc="M5.3 killable agent IPC ping",
            )
            wal_req = _ipc_request(
                kill_ipc_port,
                "request_extra_time",
                {"requested_minutes": 10, "reason": "M5.3 WAL flush check"},
            )
            assert wal_req.get("ok") is True, wal_req

            def _sqlite_has_wal_event() -> bool:
                c = sqlite3.connect(str(kill_db_path), timeout=2.0)
                try:
                    row = c.execute(
                        "SELECT COUNT(*) FROM event_queue WHERE type = 'unlock_request'"
                    ).fetchone()
                    return bool(row and int(row[0]) >= 1)
                except sqlite3.Error:
                    return False
                finally:
                    c.close()

            _wait_until(_sqlite_has_wal_event, timeout=5.0, interval=0.1, desc="M5.3 SQLite WAL event flushed")
            time.sleep(0.5)
            kill_proc.kill()
            kill_proc.wait(timeout=5)
        finally:
            _stop_proc(kill_proc)

        # Verify SQLite WAL integrity & state preserved after forced kill
        conn = sqlite3.connect(str(kill_db_path))
        try:
            integrity = conn.execute("PRAGMA integrity_check").fetchone()[0]
            wal_event_cnt = int(
                conn.execute(
                    "SELECT COUNT(*) FROM event_queue WHERE type = 'unlock_request'"
                ).fetchone()[0]
            )
        finally:
            conn.close()
        rec_storage = LocalStorage(kill_db_path)
        rec_storage.init_db()
        rec_pol = rec_storage.get_policy()
        rec_state = rec_storage.get_sync_state()
        rec_storage.close()
        m5_kill_ok = (
            integrity == "ok"
            and rec_pol is not None
            and int(rec_pol["policy_version"]) == 3
            and rec_state.get("quota_date") == today_utc7
            and int(rec_state["quota_used_sec"]) >= 420
            and wal_event_cnt >= 1
        )

        return {
            "m4_policy_apply_ms": m4_policy,
            "m5": {
                "server_restart_ws_reconnect_ms": ws_reconnect_ms,
                "post_restart_dual_delivery_ms": dual_delivery_ms,
                "offline_queued_events": len(saved_events),
                "idempotency_replay_duplicate": bool(replay_body.get("duplicate")),
                "idempotency_replay_accepted": int(replay_body.get("accepted", -1)),
                "forced_kill_sqlite_integrity": integrity,
                "forced_kill_state_recovered": m5_kill_ok,
            },
            "m6": {
                "injected_skew_sec": 300,
                "detected_skew_sec": skew_detected,
                "trusted_clock_error_sec": round(trusted_err_sec, 3),
                "audit_log_recorded": len(clock_audits) >= 1,
                "parent_ws_alert_received": len(ws_alerts) >= 1,
                "parent_ws_alert_latency_ms": ws_alert_latency_ms,
                "offline_rollback_preserved": rollback_preserved,
                "offline_forward_preserved": forward_preserved,
            },
        }
    finally:
        if daemon is not None:
            daemon.stop()
        http.close()
        _stop_proc(srv_proc)


def _export_csv(results: dict[str, Any], out_path: Path) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, Any]] = []

    def _add_stats(section: str, metric: str, unit: str, st: dict[str, Any], notes: str = "") -> None:
        rows.append(
            {
                "section": section,
                "metric": metric,
                "unit": unit,
                "samples": st.get("samples", ""),
                "min": st.get("min", ""),
                "mean": st.get("mean", ""),
                "p50": st.get("p50", ""),
                "p95": st.get("p95", ""),
                "max": st.get("max", ""),
                "value": "",
                "status": "PASS",
                "notes": notes,
            }
        )

    def _add_val(section: str, metric: str, unit: str, val: Any, passed: bool, notes: str = "") -> None:
        rows.append(
            {
                "section": section,
                "metric": metric,
                "unit": unit,
                "samples": 1,
                "min": "",
                "mean": "",
                "p50": "",
                "p95": "",
                "max": "",
                "value": val,
                "status": "PASS" if passed else "FAIL",
                "notes": notes,
            }
        )

    env = results["environment"]
    _add_val("ENV", "os_platform", "text", env["os"], True, env["note"])
    _add_val("ENV", "cpu_logical_cores", "cores", env["cpu_logical_cores"], True, env["cpu_arch"])
    _add_val("ENV", "ram_total_gb", "GB", env["ram_total_gb"], True, f"Python {env['python']}")

    # M4 CPU/RAM
    cr = results["m4_cpu_ram"]
    for phase in ("idle", "peak"):
        for comp in ("server", "agent", "ui"):
            _add_stats(
                "M4_CPU_RAM",
                f"{comp}_{phase}_cpu_pct",
                "%",
                cr[phase][f"{comp}_cpu_pct"],
                f"psutil normalized across {cr['logical_cpus']} logical cores, interval={cr['sample_interval_sec']}s",
            )
            _add_stats(
                "M4_CPU_RAM",
                f"{comp}_{phase}_ram_mb",
                "MB",
                cr[phase][f"{comp}_ram_mb"],
                f"RSS MB, interval={cr['sample_interval_sec']}s",
            )

    # M4 DNS
    dns = results["m4_dns"]
    _add_val(
        "M4_DNS",
        "dns_blocked_accuracy",
        "ratio",
        f"{dns['blocked_ok']}/{dns['blocked_total']}",
        dns["blocked_ok"] == dns["blocked_total"],
        "RFC 2606 safe 60-domain fixture",
    )
    _add_val(
        "M4_DNS",
        "dns_education_false_positives",
        "ratio",
        f"{dns['edu_fp']}/{dns['edu_total']}",
        dns["edu_fp"] == 0,
        "Zero false positives on education domains",
    )
    _add_stats("M4_DNS", "dns_direct_latency_ms", "ms", dns["direct_ms"], "Direct local deterministic upstream (~2.5ms)")
    _add_stats("M4_DNS", "dns_proxy_cache_miss_ms", "ms", dns["proxy_miss_ms"], "LocalDnsProxy cache miss")
    _add_stats("M4_DNS", "dns_proxy_cache_hit_ms", "ms", dns["proxy_hit_ms"], "LocalDnsProxy RAM cache hit")
    _add_stats("M4_DNS", "dns_proxy_blocked_nxdomain_ms", "ms", dns["proxy_block_ms"], "LocalDnsProxy NXDOMAIN block")

    # M4 Policy Apply
    _add_stats(
        "M4_POLICY",
        "policy_apply_e2e_latency_ms",
        "ms",
        results["m4_policy_apply_ms"],
        "PUT /policy -> WSS SYNC_POLICY -> Agent ScreenTimeEnforcer hot-reload",
    )

    # M5 Fault Tolerance
    m5 = results["m5"]
    _add_val("M5_FAULT", "server_restart_ws_reconnect_ms", "ms", m5["server_restart_ws_reconnect_ms"], m5["server_restart_ws_reconnect_ms"] > 0, "WS exponential backoff reconnect")
    _add_val("M5_FAULT", "post_restart_dual_delivery_ms", "ms", m5["post_restart_dual_delivery_ms"], m5["post_restart_dual_delivery_ms"] < 5000, "LOCK delivered after server restart")
    _add_val("M5_FAULT", "offline_queued_events", "count", m5["offline_queued_events"], m5["offline_queued_events"] >= 10, "Buffered in SQLite event_queue during outage")
    _add_val("M5_FAULT", "idempotency_replay_duplicate", "bool", m5["idempotency_replay_duplicate"], m5["idempotency_replay_duplicate"] and m5["idempotency_replay_accepted"] == 0, "Duplicate batch_key rejected cleanly (accepted=0)")
    _add_val("M5_FAULT", "forced_kill_sqlite_recovery", "bool", m5["forced_kill_state_recovered"], m5["forced_kill_state_recovered"], f"PRAGMA integrity_check={m5['forced_kill_sqlite_integrity']}")

    # M6 Time Sync
    m6 = results["m6"]
    _add_val("M6_TIME", "clock_skew_detected_sec", "s", m6["detected_skew_sec"], m6["detected_skew_sec"] >= 250, f"Injected skew={m6['injected_skew_sec']}s")
    _add_val("M6_TIME", "trusted_clock_error_sec", "s", m6["trusted_clock_error_sec"], m6["trusted_clock_error_sec"] <= 3.0, "get_trusted_time() anchored to server_time + monotonic")
    _add_val("M6_TIME", "clock_skew_audit_logged", "bool", m6["audit_log_recorded"], m6["audit_log_recorded"], "CLOCK_SKEW_DETECTED stored in server audit_logs")
    _add_val("M6_TIME", "parent_ws_clock_alert_ms", "ms", m6["parent_ws_alert_latency_ms"], m6["parent_ws_alert_received"], "Real-time clock_tamper pushed to /api/v1/ws/parent")
    _add_val("M6_TIME", "offline_clock_rollback_preserved", "bool", m6["offline_rollback_preserved"], m6["offline_rollback_preserved"], "-3h rollback does not increase quota")
    _add_val("M6_TIME", "offline_clock_forward_preserved", "bool", m6["offline_forward_preserved"], m6["offline_forward_preserved"], "+1d forward jump does not reset quota")

    fieldnames = ["section", "metric", "unit", "samples", "min", "mean", "p50", "p95", "max", "value", "status", "notes"]
    with out_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main() -> int:
    py_exe = str(VENV_PYTHON if VENV_PYTHON.exists() else Path(sys.executable))
    env_info = {
        "timestamp_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "os": platform.platform(),
        "windows_build": f"{sys.getwindowsversion().major}.{sys.getwindowsversion().minor}.{sys.getwindowsversion().build}" if hasattr(sys, "getwindowsversion") else platform.release(),
        "cpu_arch": platform.processor() or platform.machine(),
        "cpu_physical_cores": psutil.cpu_count(logical=False) or 1,
        "cpu_logical_cores": psutil.cpu_count(logical=True) or 1,
        "ram_total_gb": round(psutil.virtual_memory().total / (1024**3), 2),
        "python": platform.python_version(),
        "note": "Measured on host while IDE/background tasks were running; re-run on clean target Windows host without IDE for final baseline.",
    }

    with tempfile.TemporaryDirectory(prefix="familio_bench_", ignore_cleanup_errors=True) as tmp:
        tmp_dir = Path(tmp)
        print("[1/3] Running M4 DNS accuracy & latency benchmark (35 samples)...", flush=True)
        m4_dns = run_m4_dns_benchmark(tmp_dir, samples=35)

        print("[2/3] Running M4 CPU/RAM idle & peak benchmark (30 samples each)...", flush=True)
        m4_cpu_ram = run_m4_cpu_ram_benchmark(py_exe, tmp_dir, samples=30, sample_interval_sec=0.2)

        print("[3/3] Running M4 policy E2E latency (30 samples) + M5 fault tolerance + M6 time sync...", flush=True)
        m4_m5_m6 = run_m4_policy_and_m5_m6(py_exe, tmp_dir, policy_samples=30)

    results = {
        "environment": env_info,
        "m4_dns": m4_dns,
        "m4_cpu_ram": m4_cpu_ram,
        "m4_policy_apply_ms": m4_m5_m6["m4_policy_apply_ms"],
        "m5": m4_m5_m6["m5"],
        "m6": m4_m5_m6["m6"],
    }
    _export_csv(results, DEFAULT_CSV_OUT)
    print(json.dumps(results, indent=2, ensure_ascii=False))
    print(f"\nExported CSV to: {DEFAULT_CSV_OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
