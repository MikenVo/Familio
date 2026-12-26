"""
Middleware giới hạn tần suất (Rate Limiting) theo IP cho OGK-Server.
Tuân thủ mục 4.2, F5 của đồ án và mục 4 của api_contract_v1.md:
Trả HTTP 429 kèm header Retry-After khi vượt ngưỡng.
"""

from collections import deque
import time

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

WINDOW_SEC = 60
MAX_REQUESTS_PER_WINDOW = 360  # 360 req/phút/IP (đủ cho Agent + nhiều tab Web/Parentio qua Cloudflare Tunnel)


class RateLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, max_requests: int = MAX_REQUESTS_PER_WINDOW, window_sec: int = WINDOW_SEC) -> None:
        super().__init__(app)
        self.max_requests = max_requests
        self.window_sec = window_sec
        self._hits: dict[str, deque[float]] = {}
        self._last_sweep: float = 0.0

    @staticmethod
    def _extract_client_ip(request: Request) -> str:
        peer_ip = request.client.host if request.client and request.client.host else "unknown"
        if peer_ip in ("127.0.0.1", "::1"):
            cf_ip = (request.headers.get("cf-connecting-ip") or "").strip()
            if cf_ip:
                return cf_ip
        return peer_ip

    def _prune_stale_keys(self, now: float) -> None:
        if len(self._hits) > 256 and (now - self._last_sweep) < self.window_sec:
            return
        self._last_sweep = now
        for ip in list(self._hits.keys()):
            q = self._hits[ip]
            while q and now - q[0] >= self.window_sec:
                q.popleft()
            if not q:
                self._hits.pop(ip, None)

    async def dispatch(self, request: Request, call_next):
        client_ip = self._extract_client_ip(request)
        now = time.monotonic()
        self._prune_stale_keys(now)

        q = self._hits.get(client_ip)
        if q is not None:
            while q and now - q[0] >= self.window_sec:
                q.popleft()
            if not q:
                self._hits.pop(client_ip, None)
                q = None

        if q is not None and len(q) >= self.max_requests:
            retry_after = max(1, int(self.window_sec - (now - q[0])))
            return JSONResponse(
                status_code=429,
                content={
                    "error_code": "RATE_LIMITED",
                    "message": "Quá nhiều yêu cầu, vui lòng thử lại sau.",
                },
                headers={"Retry-After": str(retry_after)},
            )

        if q is None:
            q = deque()
            self._hits[client_ip] = q
        q.append(now)
        return await call_next(request)
