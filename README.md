# Mini-SOAR — SOC Automation (Python / Shuffle)

Mini-SOAR thu nhỏ cho SOC: nhận log đăng nhập thất bại, chuẩn hóa,
đối chiếu ngữ cảnh VPN + Threat Intel, chấm điểm rủi ro (MITRE
ATT&CK T1110 Brute Force), tạo ticket, cảnh báo real-time và kích
hoạt Active Response có phê duyệt.

Quy trình gốc do Gemini soạn:
https://docs.google.com/document/d/1OUjTEsUoqSFUqldwLyqu15HZd44xrR3nDdqN8BcSZ5Y/edit

## Trạng thái hiện tại — Phần 5 (26/12/2026)

Đã làm và verify thật trên máy:

- **Phần 1:** cấu trúc project + venv, `data/sample_events.json`
  (case j.doe, 10 lần thất bại từ 10.8.4.33 — IP VPN của r.roe,
  6 event 4771 + 4 event 4776), `data/vpn_sessions.json`,
  `app/parser.py` chuẩn hóa log + cửa sổ attempts 5m/15m/30m.
- **Phần 2:** `app/enricher.py` + `app/scorer.py` (chi tiết dưới).
  AbuseIPDB đã có key thật và gọi API thật thành công;
  VirusTotal chưa có key.
- **Phần 3:** `app/main.py` (FastAPI `GET /health`,
  `POST /ingest`), `app/ticketing.py` (GitHub Issues),
  `app/alerting.py` (Telegram). Đã gửi thật: ticket issue
  #1/#2/#3 và alert Telegram nhận được trên điện thoại.
- **Phần 4:** `app/responder.py` (Active Response dry-run +
  SYSTEM_ALLOWLIST + audit SQLite), endpoint
  `POST /response/execute` ép human approval,
  `app/dedup.py` deduplication TC06 (cửa sổ 10 phút).
- **Phần 5:** ma trận TC01–TC06 chạy thật 6/6
  (`scripts/run_test_matrix.py`, kết quả ở
  `docs/test-matrix.md`); playbook Shuffle 5 node +
  payload mẫu + script gửi webhook
  (`docs/shuffle-playbook.md`,
  `scripts/send_shuffle_webhook.py`,
  `data/sample_incident.json`).
- Test: 27 passed trên máy, cộng live test uvicorn thật
  Phần 4 (xem checklist).
- **Phần 6 (tối 26/12/2026):** lớp điều phối n8n chạy thật
  thay Shuffle (container `n8n` 3.7.6 bind `127.0.0.1:5678`,
  ~424 MiB RAM lúc rảnh): workflow phân loại alert theo
  risk_score (≥50 chờ người duyệt, <50 chỉ ghi log), test
  thật hai nhánh đúng kỳ vọng. Chi tiết: `n8n/README.md`,
  workflow: `n8n/mini-soar-n8n-workflow.json`.

Chưa làm / chưa verify thật (không giả vờ xong):

- Chặn thật (firewall/AD): responder mới dry-run mô phỏng
  lệnh, yêu cầu chặn thật trả `not_implemented` rõ ràng.
- Shuffle CHƯA chạy thật: lúc kiểm tra Phần 5 máy chỉ còn
  4,2 GB RAM trống và Docker đang tắt, Shuffle cần ~8 GB
  cho OpenSearch nên không cài ép làm lag máy. Playbook +
  script đã sẵn, nối khi có VM/máy đủ mạnh. Vai trò điều
  phối hiện do n8n đảm nhiệm (Phần 6, thư mục `n8n/`).
- VirusTotal chưa có key (threat intel thật mới 1/2 nguồn).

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

## Phần 3 — FastAPI + ticket + alert

`app/main.py`:

- `GET /health` — không cần auth.
- `POST /ingest` — header `X-API-Key` phải khớp
  `API_SECRET_KEY` trong `.env` (sai/thiếu → 401; secret vẫn
  là placeholder `change-me` → 503). Payload không phải JSON
  object hoặc `raw_events` thiếu/rỗng → 400.
- Pipeline: parser → enricher (VPN context, lockout 24h,
  threat intel chỉ cho IP public) → scorer → ticket → alert.
- Response là incident dict với **`severity` ở cấp gốc**,
  kèm `ticket`, `alert`, `lockout_recorded`. Đây là cấu trúc
  payload chuẩn cho Shuffle ở Phần 5 (sửa lệch
  `incident_data.severity` của quy trình gốc).
- Ghi lockout có kiểm soát: chỉ ghi **sau khi chấm điểm** và
  chỉ khi severity ≥ medium, nên sự cố hiện tại không tự cộng
  điểm cho chính nó và nhiễu low không nuôi bộ đếm 24h. Gửi
  lại cùng một sự cố nhiều lần vẫn cộng thêm dòng (điểm
  lockout trần +15) — deduplication thật ở Phần 4 (TC06).

`app/ticketing.py` — tạo GitHub Issue qua REST API khi
severity ≥ medium và có đủ `GITHUB_TOKEN` +
`GITHUB_REPO_OWNER` + `GITHUB_REPO_NAME`; labels `security`,
`MITRE-T1110`, severity; body Markdown tóm tắt kỹ thuật.
Thiếu cấu hình → `skipped/missing_github_config`, lỗi
mạng/API → `unavailable` kèm HTTP status nếu có.

`app/alerting.py` — gửi Telegram `sendMessage` (Markdown:
severity, score, user, IP, link ticket nếu có) khi severity
≥ medium và có `TELEGRAM_BOT_TOKEN` + `TELEGRAM_CHAT_ID`.
Thiếu → `skipped/missing_telegram_config`. Token không bao
giờ xuất hiện trong kết quả/lỗi trả về.

Giá trị placeholder trong `.env` (rỗng, `''`, `""`,
`change-me`) được coi là chưa cấu hình ở cả ticketing,
alerting và threat intel.

## Phần 4 — Responder dry-run + approval + dedup

- `app/responder.py`: `execute_containment_action(incident,
  action, approved_by, dry_run=True)` — `block_ip` mô phỏng
  lệnh iptables kèm TTL 1800s, `lock_user` mô phỏng khóa tài
  khoản; `SYSTEM_ALLOWLIST` (127.0.0.1, gateway VPN, DC,
  gateway chính, 8.8.8.8) chạm vào là abort; mọi hành động
  ghi audit SQLite `response_audit` + log. `dry_run=False`
  trả `not_implemented`, không giả vờ đã chặn.
- `POST /response/execute`: xác thực `X-API-Key`; incident
  `requires_human_approval` mà thiếu `approved_by` → 403;
  IP VPN người khác không bao giờ auto-block; chỉ critical
  IP public `auto_block_allowed` mới qua không cần duyệt.
- `app/dedup.py` (TC06): khóa event_type + user + source IP,
  cửa sổ 10 phút; trùng thì trả `duplicate=True` kèm incident
  cũ, không tạo ticket/alert/lockout mới.

Chạy server (chỉ trên máy này, chưa deploy):

```powershell
cd D:\mini-soar
.venv\Scripts\python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Rồi POST `data\sample_events.json` tới
`http://127.0.0.1:8000/ingest` với header `X-API-Key`.

## Chạy test

```powershell
cd D:\mini-soar
.venv\Scripts\python -m pip install -r requirements-dev.txt
.venv\Scripts\python -m pytest tests -q
```

Không có pytest vẫn chạy từng file được:
`.venv\Scripts\python tests\test_parser.py`,
`.venv\Scripts\python tests\test_enricher_scorer.py` và
`.venv\Scripts\python tests\test_stage3.py`,
`.venv\Scripts\python tests\test_stage4.py`
(file Phần 3 cần `httpx` trong requirements-dev cho TestClient).

## Lỗi đã biết trong quy trình Gemini

1. ~~Thang điểm mâu thuẫn severity~~ — **đã sửa ở Phần 2**
   (thang điểm trên).
2. ~~Payload gửi Shuffle lệch cấu trúc~~ — **đã thống nhất ở
   Phần 3**: response `/ingest` để `severity` ở cấp gốc;
   playbook Phần 5 phải đọc từ gốc, không đọc
   `incident_data.severity`.
3. ~~Endpoint `POST /response/execute` thiếu~~ — **đã thêm ở
   Phần 4** cùng responder dry-run + human approval.
4. ~~`record_lockout` tự cộng điểm~~ — **đã sửa**: ghi có kiểm
   soát ở Phần 3 + deduplication TC06 ở Phần 4 (gửi lại cùng
   sự cố trong 10 phút không tạo ticket/alert/lockout trùng).
   TTL rollback cho lệnh chặn thật chưa có vì chưa chặn thật.

Chi tiết từng phần: xem `STAGE_CHECKLIST.md`.
