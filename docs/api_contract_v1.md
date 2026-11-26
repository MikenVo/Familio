# Hợp đồng Giao tiếp Mạng: OGK-Agent ↔ OGK-Server

* **Dự án:** OpenGuard Kids
* **Bên A (Client):** `OGK-Agent` — Windows Service (`LocalSystem`, Python 3.11+)
* **Bên B (Server):** `OGK-Server` — FastAPI + Uvicorn + SQLite (WAL)
* **Phạm vi:** Toàn bộ giao tiếp mạng từ xa qua HTTPS (REST) và WSS (WebSocket) trong môi trường mạng LAN.
* **Trạng thái:** Chốt chuẩn v1.0 (mọi thay đổi sau này phải thống nhất giữa hai bên và tăng version).

---

## 1. Quy ước nền tảng & Bảo mật kênh truyền

### 1.1. Địa chỉ & TLS Certificate Pinning
* **REST Base URL:** `https://<SERVER_LAN_IP>:8443/api/v1`
* **WebSocket URL:** `wss://<SERVER_LAN_IP>:8443/api/v1/ws/agent`
* **TLS:** Bắt buộc **TLS 1.2+**, sử dụng chứng chỉ Server được ký bởi **Self-signed Root CA** nội bộ của nhóm.
* **Certificate Pinning:** Agent ghim cứng mã băm **SHA-256 của Root CA** (`ROOT_CA_SHA256`). Nếu chuỗi chứng chỉ Server không bắt nguồn từ Root CA khớp mã băm, Agent lập tức từ chối kết nối.

### 1.2. Quy chuẩn Định danh (ID) & Thời gian
* `device_id` (`string`): Định dạng `<seq_int>-<uuidv4>` (ví dụ: `"12-550e8400-e29b-41d4-a716-446655440000"`), do Server cấp lúc `/enroll`.
  * *Ràng buộc bảo mật:* Server luôn đối chiếu chính xác toàn bộ chuỗi `device_id` khớp với claim trong JWT để chống IDOR; không truy vấn tách riêng theo phần số nguyên đầu.
* `idempotency_key` (`string`): Định dạng `<local_seq_int>-<uuidv4>` (ví dụ: `"45-9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"`), do Agent sinh từ số thứ tự hàng đợi SQLite cục bộ ghép với UUIDv4.
* `child_id`, `policy_id`, `policy_version`, `command_id`: Số nguyên dương (`int`).
* **Mốc thời gian (`ts`, `server_time`, `expires_at`, `updated_at`, `issued_at`, `executed_at`):** Toàn bộ dùng **Unix timestamp tính bằng giây (UTC, kiểu `int`)**.

### 1.3. Xác thực Token
* **`access_token`:** Chuẩn **JWT**, thời hạn **15 phút (`900` giây)**, chứa claims `sub` (`device_id`), `child_id`, `exp`, `jti`. Truyền qua Header:
  ```text
  Authorization: Bearer <access_token>
  ```
* **`refresh_token`:** Chuỗi ngẫu nhiên 256-bit (hex/base64), thời hạn **7 ngày (`604800` giây)**, gắn cố định với `device_id`.
  * Server chỉ lưu mã băm (SHA-256) của token và kiểm tra qua **Revocation List** khi thiết bị bị gỡ.
  * Agent lưu trữ cục bộ ở dạng mã hóa (AES-GCM / Windows DPAPI).

### 1.4. Ký toàn vẹn Chính sách (HMAC-SHA256)
* Server cấp `policy_secret` (chuỗi hex 32 byte) riêng cho từng thiết bị khi `/enroll`.
* **Chuẩn hóa JSON (Canonical JSON):** Cả Server và Agent bắt buộc chuyển object `policy` thành chuỗi byte UTF-8 theo đúng hàm chuẩn Python sau trước khi tính HMAC:
  ```python
  import hashlib
  import hmac
  import json

  canonical = json.dumps(
      policy_obj,
      sort_keys=True,
      separators=(",", ":"),
      ensure_ascii=False,
  ).encode("utf-8")

  signature = hmac.new(
      bytes.fromhex(policy_secret),
      canonical,
      hashlib.sha256,
  ).hexdigest()
  ```
* Agent kiểm tra bằng `hmac.compare_digest()`. Nếu sai lệch, Agent **từ chối áp dụng** chính sách mới và giữ nguyên bản cache hợp lệ gần nhất.

### 1.5. Chính sách Ngoại tuyến & Chống chỉnh đồng hồ
* **Fail-open sau 4 ngày:** Khi mất kết nối liên tục với Server vượt quá **4 ngày (`345600` giây)**, Agent chuyển sang trạng thái `FAIL_OPEN` (tạm dừng cưỡng chế khóa/chặn), vẫn tiếp tục ghi nhận sự kiện cục bộ và báo cờ `fail_open_active: true` khi kết nối lại.
* **Ngưỡng lệch đồng hồ (`±120` giây):** Tại mỗi Heartbeat, Agent kiểm tra `abs(local_time - server_time) > 120`. Nếu vượt ngưỡng:
  * Agent gửi `clock_skew_detected_sec` trong Heartbeat để Server ghi Audit Log.
  * Agent dùng mốc `server_time + Δmonotonic_clock` để tính lịch tuần và thời điểm qua ngày mới (không tin đồng hồ Windows).

---

## 2. Đặc tả REST API (HTTPS)

Mọi request có body đều sử dụng header `Content-Type: application/json; charset=utf-8`.

### 2.1. Ghép đôi thiết bị — `POST /api/v1/enroll`
* **Auth:** Không yêu cầu JWT (xác thực bằng mã ghép đôi 8 ký tự có hạn 10 phút từ Dashboard).
* **Ghi chú:** `device_fingerprint` là mã băm SHA-256 của Windows `MachineGuid` kết hợp thông tin phần cứng cố định (không dùng địa chỉ MAC).

**Request:**
```json
{
  "enroll_code": "A7K9-M2P4",
  "device_fingerprint": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "device_name": "LAPTOP-MINH",
  "os_version": "Windows 11 23H2 x64",
  "agent_version": "1.0.0"
}
```

**Response `200 OK`:**
```json
{
  "device_id": "12-550e8400-e29b-41d4-a716-446655440000",
  "child_id": 3,
  "access_token": "<jwt_15m>",
  "access_expires_at": 1795538900,
  "refresh_token": "<opaque_token_7d>",
  "refresh_expires_at": 1796142800,
  "policy_secret": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "server_time": 1795538000
}
```

---

### 2.2. Cấp lại Access Token — `POST /api/v1/auth/refresh`
* **Auth:** Không yêu cầu Access Token.

**Request:**
```json
{
  "device_id": "12-550e8400-e29b-41d4-a716-446655440000",
  "refresh_token": "<opaque_token_7d>"
}
```

**Response `200 OK`:**
```json
{
  "access_token": "<new_jwt_15m>",
  "access_expires_at": 1795539800,
  "server_time": 1795538900
}
```

---

### 2.3. Nhịp tim 60 giây — `POST /api/v1/heartbeat`
* **Auth:** `Authorization: Bearer <access_token>`
* **Chu kỳ:** 60 giây/lần.
* **Giá trị hợp lệ của `status`:** `ACTIVE`, `IDLE`, `LOCKED`, `FAIL_OPEN`.

**Request:**
```json
{
  "device_id": "12-550e8400-e29b-41d4-a716-446655440000",
  "local_time": 1795538060,
  "policy_version": 4,
  "status": "ACTIVE",
  "quota_used_sec": 1820,
  "group_used_sec": {
    "study": 900,
    "games": 600
  },
  "tray_ui_alive": true,
  "clock_skew_detected_sec": 0,
  "fail_open_active": false
}
```

**Response `200 OK`:**
```json
{
  "server_time": 1795538061,
  "latest_policy_version": 5,
  "pending_commands": [
    {
      "command_id": 88,
      "type": "ADD_TIME",
      "payload": {
        "minutes": 15
      },
      "issued_at": 1795538010
    }
  ]
}
```
* *Quy tắc:* Nếu `latest_policy_version > policy_version` đang lưu cục bộ, Agent lập tức gọi `GET /api/v1/policy`.

---

### 2.4. Tải Chính sách — `GET /api/v1/policy`
* **Auth:** `Authorization: Bearer <access_token>`

**Response `200 OK`:**
```json
{
  "policy": {
    "policy_id": 105,
    "child_id": 3,
    "policy_version": 5,
    "updated_at": 1795537900,
    "offline_fail_open_days": 4,
    "clock_skew_threshold_sec": 120,
    "daily_quota_min": {
      "weekday": 90,
      "weekend": 150
    },
    "weekly_schedule": [
      [0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0],
      [0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0],
      [0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0],
      [0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0],
      [0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,0,0],
      [0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0],
      [0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0]
    ],
    "app_control": {
      "mode": "BLOCKLIST",
      "blocked_apps": [
        {
          "name": "game_x.exe",
          "sha256": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
          "reason": "Trò chơi bị hạn chế"
        }
      ],
      "allowed_apps": [],
      "group_budgets": [
        {
          "group_id": "study",
          "daily_limit_min": null,
          "apps": [
            {
              "name": "winword.exe",
              "sha256": "d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3"
            }
          ]
        },
        {
          "group_id": "games",
          "daily_limit_min": 45,
          "apps": [
            {
              "name": "robloxplayerbeta.exe",
              "sha256": "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
            }
          ]
        }
      ]
    },
    "dns_control": {
      "enforce_safesearch": true,
      "blocked_categories": ["social_media", "inappropriate"],
      "blocked_domains": ["example-social.com", "example-blocked.test"],
      "allowed_domains": ["khanacademy.org"],
      "category_domains": {
        "education": ["khanacademy.org"],
        "entertainment": ["youtubekids.com"],
        "social_media": ["tiktok.com"],
        "games": ["roblox.com"],
        "inappropriate": ["test-inappropriate.example"],
        "uncategorized": []
      }
    }
  },
  "signature": "<hmac_sha256_hex_of_canonical_policy_object>"
}
```
* **Quy ước `weekly_schedule`:** Mảng 2 chiều số nguyên `7×48` gồm `0` (khóa) và `1` (cho phép). Hàng `0` = Thứ 2 → Hàng `6` = Chủ nhật; Cột `0` = `00:00–00:29` → Cột `47` = `23:30–23:59` (múi giờ địa phương `UTC+7`).
* **Quy ước `daily_limit_min`:** Giá trị `null` nghĩa là không giới hạn thời gian sử dụng cho nhóm ứng dụng đó.

---

### 2.5. Đồng bộ sự kiện theo lô — `POST /api/v1/events/batch`
* **Auth:** `Authorization: Bearer <access_token>`
* **Ràng buộc lược đồ sự kiện (F3):** Mỗi phần tử trong `events` chỉ gồm đúng **7 trường**: `ts`, `device_id`, `child_id`, `type`, `subject`, `duration_sec`, `policy_id`.
* **Giới hạn lô:** Tối đa `200` sự kiện/request.
* **Giá trị hợp lệ của `type` (9 giá trị):**
  `app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted`.
* **Quy tắc `subject`:** Chỉ lưu tên ứng dụng hoặc tên miền cấp hai (ví dụ `tiktok.com`), tuyệt đối không lưu URL đầy đủ.

**Request:**
```json
{
  "idempotency_key": "45-9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "events": [
    {
      "ts": 1795537500,
      "device_id": "12-550e8400-e29b-41d4-a716-446655440000",
      "child_id": 3,
      "type": "blocked_domain",
      "subject": "tiktok.com",
      "duration_sec": 0,
      "policy_id": 105
    }
  ]
}
```

**Response `200 OK`:**
```json
{
  "accepted": 1,
  "duplicate": false
}
```
* *Quy tắc chống trùng:* Nếu `idempotency_key` đã tồn tại trên Server, Server **không chèn trùng** vào DB và trả về `200 OK` kèm `"duplicate": true`. Agent coi như lô đã đồng bộ xong và xóa khỏi hàng đợi cục bộ.

---

### 2.6. Xác nhận thực thi lệnh (REST dự phòng) — `POST /api/v1/commands/{command_id}/ack`
* **Auth:** `Authorization: Bearer <access_token>`
* **Mục đích:** Xác nhận các lệnh nhận được qua `pending_commands` trong Heartbeat khi WebSocket đang gián đoạn.

**Request:**
```json
{
  "status": "EXECUTED",
  "executed_at": 1795538065,
  "detail": "Added 15 minutes to daily quota"
}
```

**Response `200 OK`:**
```json
{
  "ok": true
}
```

---

## 3. Đặc tả WebSocket — Lệnh khẩn (< 5 giây)

* **Endpoint:** `wss://<SERVER_LAN_IP>:8443/api/v1/ws/agent`
* **Handshake Auth:** Truyền `Authorization: Bearer <access_token>` trong HTTP Upgrade Header. Token sai/hết hạn → Server đóng kết nối với mã `4001`.
* **Keep-alive & Reconnect:**
  * Server gửi WebSocket frame `PING` mỗi **30 giây**; Agent phản hồi `PONG` trong vòng **10 giây**.
  * Khi mất kết nối, Agent tự động nối lại theo **Exponential Backoff**: `1s → 2s → 4s → 8s → tối đa 30s` (nếu nhận mã `4001`, gọi `/api/v1/auth/refresh` trước khi nối lại).
* **Cơ chế phân phối kép (Dual Delivery):** Mọi lệnh từ Dashboard đều được Server lưu vào hàng đợi trạng thái `PENDING`, đồng thời đẩy ngay qua WebSocket nếu thiết bị đang online. Nếu thiết bị offline hoặc không trả `ACK`, lệnh tự động được trả về trong `pending_commands` ở nhịp Heartbeat tiếp theo cho đến khi nhận được `ACK`.

### 3.1. Gói lệnh từ Server → Agent
```json
{
  "msg_type": "COMMAND",
  "command_id": 89,
  "type": "LOCK",
  "payload": {
    "reason": "Phụ huynh yêu cầu tạm nghỉ"
  },
  "issued_at": 1795538100
}
```

| `type` | Ý nghĩa | Cấu trúc `payload` |
| :--- | :--- | :--- |
| `LOCK` | Khóa máy ngay lập tức | `{"reason": "string"}` |
| `UNLOCK` | Mở khóa máy ngay | `{}` |
| `ADD_TIME` | Cộng thêm thời lượng sử dụng trong ngày | `{"minutes": 15}` |
| `SYNC_POLICY` | Yêu cầu Agent gọi `GET /api/v1/policy` ngay | `{"latest_policy_version": 6}` |
| `WIPE_LOCAL_DATA` | Xóa toàn bộ sự kiện & cache cục bộ của trẻ | `{"wipe_before_ts": 1795538100}` |

### 3.2. Gói xác nhận từ Agent → Server (`ACK`)
```json
{
  "msg_type": "ACK",
  "command_id": 89,
  "status": "EXECUTED",
  "executed_at": 1795538101,
  "detail": "Workstation locked"
}
```
* Giá trị hợp lệ của `status`: `EXECUTED`, `FAILED`.

---

## 4. Bảng mã lỗi chuẩn & Quy tắc xử lý

**Định dạng body lỗi HTTP thống nhất:**
```json
{
  "error_code": "TOKEN_EXPIRED",
  "message": "Access token has expired"
}
```

| Mã lỗi | Giao thức | Ý nghĩa | Hành động bắt buộc của Agent |
| :--- | :--- | :--- | :--- |
| `400` / `422` | HTTP | Sai định dạng JSON / thiếu trường | Ghi log lỗi cục bộ, không retry vô hạn |
| `401` | HTTP | `access_token` hết hạn hoặc không hợp lệ | Gọi `/api/v1/auth/refresh` và thử lại request 1 lần |
| `403` | HTTP | Thiết bị bị thu hồi (`REVOKED`) hoặc sai mã enroll | Dừng retry; báo Tray UI trạng thái đã gỡ ghép đôi |
| `429` | HTTP | Vượt giới hạn tần suất (Rate Limit) | Đọc header `Retry-After` và tạm hoãn gửi |
| `5xx` / Timeout | HTTP | Lỗi máy chủ hoặc mất mạng | Chuyển chế độ ngoại tuyến, tiếp tục đệm vào SQLite |
| `4001` | WSS | Token WebSocket hết hạn/không hợp lệ | Gọi `/api/v1/auth/refresh` trước khi nối lại WSS |
| `4003` | WSS | Thiết bị bị thu hồi (`REVOKED`) | Đóng kết nối WSS, không tự kết nối lại |

---

## 5. Checklist kiểm thử tích hợp

- [ ] **Đ bàn giao sớm:** `root_ca.crt`, mã băm `ROOT_CA_SHA256`, khung FastAPI mock đủ 6 REST endpoint + 1 WSS (kèm OpenAPI `/docs`).
- [ ] **Test TLS Pinning:** Agent kết nối thành công với chứng chỉ ký bởi `root_ca.crt` và từ chối cứng khi đổi sang chứng chỉ khác.
- [ ] **Test HMAC Policy:** Chữ ký HMAC-SHA256 tính tại Server và Agent khớp 100% (kể cả khi `reason` chứa chuỗi tiếng Việt có dấu).
- [ ] **Test Idempotency:** Gửi 2 request `POST /api/v1/events/batch` liên tiếp cùng `idempotency_key` → DB Server chỉ ghi nhận 1 lần, lần 2 trả `"duplicate": true`.
- [ ] **Test Dual Delivery (< 5s):** Gửi lệnh `LOCK` khi online → Agent nhận qua WSS và trả `ACK` trong < 5 giây; ngắt WSS rồi gửi lệnh → Agent nhận qua `pending_commands` ở nhịp Heartbeat kế tiếp và xác nhận qua REST.