# Mini-SOAR — SOC Automation (Python / Shuffle)

Mini-SOAR thu nhỏ cho SOC: nhận log đăng nhập thất bại, chuẩn hóa,
đối chiếu ngữ cảnh VPN + Threat Intel, chấm điểm rủi ro (MITRE
ATT&CK T1110 Brute Force), tạo ticket, cảnh báo real-time và kích
hoạt Active Response có phê duyệt.

Quy trình gốc do Gemini soạn:
https://docs.google.com/document/d/1OUjTEsUoqSFUqldwLyqu15HZd44xrR3nDdqN8BcSZ5Y/edit

## Trạng thái hiện tại — Phần 2 (26/12/2026)

Đã làm và verify thật trên máy:

- **Phần 1:** cấu trúc project + venv, `data/sample_events.json`
  (case j.doe, 10 lần thất bại từ 10.8.4.33 — IP VPN của r.roe,
  6 event 4771 + 4 event 4776), `data/vpn_sessions.json`,
  `app/parser.py` chuẩn hóa log + cửa sổ attempts 5m/15m/30m.
- **Phần 2:** `app/enricher.py` + `app/scorer.py` (chi tiết dưới).
- Test: `tests/test_parser.py` + `tests/test_enricher_scorer.py`,
  chạy thật PASS toàn bộ (xem checklist).

Chưa làm (stub ghi rõ trong từng file, không giả vờ xong):

- `app/main.py` (FastAPI `POST /ingest`, ticket, alert) — Phần 3.
- `app/responder.py` (Active Response dry-run) — Phần 4.
- Shuffle playbook — Phần 5.
- Threat intel chưa gọi API thật: chưa có API key
  AbuseIPDB/VirusTotal, code đã có và test bằng mock; thiếu key
  thì trả `skipped/missing_api_key` rõ ràng.

## Phần 2 — Enricher + Scorer

`app/enricher.py`:

- `is_internal_ip()` — RFC1918/loopback/link-local/reserved;
  IP không parse được coi như nội bộ (không bao giờ gọi threat
  intel với IP không hợp lệ).
- `get_vpn_context()` — đối chiếu `data/vpn_sessions.json`, trả
  `lockout_pattern`: `other_users_vpn_session` /
  `own_vpn_session` / `none`, kèm owner, device, gateway,
  connected_at.
- SQLite `data/incidents.db`, bảng `lockout_history`:
  `init_db()` / `record_lockout()` / `get_lockouts_last_24h()`.
  Lưu ý: không gọi `record_lockout` cho mọi lần ingest cùng một
  sự cố, điểm sẽ tự phình — deduplication ở Phần 4.
- `check_abuseipdb()` / `check_virustotal()` — chỉ gọi khi IP
  public VÀ có key trong `.env`; IP nội bộ/thiếu key trả
  `skipped` kèm lý do, lỗi mạng trả `unavailable`, timeout 5s,
  không bao giờ crash pipeline.

`app/scorer.py` — `calculate_risk(parsed, vpn_ctx, threat_intel,
lockouts_24h)` trả incident dict với `severity` ở cấp gốc,
`risk_score` 0–100, `risk_factors` từng khoản điểm, `summary`,
`recommended_action`, `requires_human_approval`,
`auto_block_allowed`, MITRE T1110 (+ T1110.001/T1110.003),
`details` đầy đủ cho ticket/alert/Shuffle ở Phần 3/5.

### Thang điểm đã chốt (sửa mâu thuẫn của quy trình Gemini)

Quy trình gốc tự mâu thuẫn: bảng điểm của nó tính case mẫu
80 điểm = critical, nhưng ma trận test lại kỳ vọng medium +
duyệt tay. Chặn cứng IP VPN của nhân viên khác ngay lần đầu
cũng nguy hiểm (có thể khóa nhầm người vô tội). Thang mới
(mỗi nhóm chỉ lấy mức cao nhất):

| Yếu tố | Điểm |
|---|---|
| Failed logons ≥10 / ≥5 / ≥3 | +30 / +18 / +8 |
| Burst attempts 5m ≥5 / ≥3 | +10 / +5 |
| IP VPN của người khác | +25 |
| Nguồn nội bộ không rõ | +10 |
| IP VPN của chính user | −5 (thường là mật khẩu cũ) |
| IP public | +10 |
| Lockout 24h: 1 lần / ≥2 lần | +8 / +15 |
| Threat intel xấu (AbuseIPDB ≥50 hoặc VT malicious ≥3) | +35 |
| Threat intel có tín hiệu dương | +15 |

Severity: low <35 · medium 35–59 · high 60–79 · critical ≥80.

- **Case mẫu: 30 + 10 + 25 = 65 → HIGH**, cần duyệt tay, xác
  minh với cả j.doe và r.roe, **không tự chặn** IP VPN của
  người khác (`auto_block_allowed=False` kể cả khi điểm lên
  critical nhờ lockout lặp lại).
- IP public + threat intel xấu: 30 + 10 + 10 + 35 = 85 →
  CRITICAL, được phép auto-block.
- Chính user từ VPN của mình: 30 + 10 − 5 = 35 → MEDIUM.

## Chạy test

```powershell
cd D:\mini-soar
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest tests -q
```

Không có pytest vẫn chạy từng file được:
`.venv\Scripts\python tests\test_parser.py` và
`.venv\Scripts\python tests\test_enricher_scorer.py`.

## Lỗi đã biết trong quy trình Gemini

1. ~~Thang điểm mâu thuẫn severity~~ — **đã sửa ở Phần 2**
   (thang điểm trên).
2. Payload gửi Shuffle lệch cấu trúc: code mẫu POST
   `enriched_incident` (severity ở gốc), playbook lại đọc
   `incident_data.severity`. Scorer đã để `severity` ở gốc;
   thống nhất nốt ở Phần 3/5.
3. Endpoint `POST /response/execute` được playbook gọi nhưng
   code mẫu `main.py` không có. Thêm ở Phần 3/4.
4. `record_lockout` chạy mọi lần ingest làm điểm tự tăng;
   deduplication (TC06) và TTL rollback chưa có code.
   Xử lý ở Phần 4.

Chi tiết từng phần: xem `STAGE_CHECKLIST.md`.
