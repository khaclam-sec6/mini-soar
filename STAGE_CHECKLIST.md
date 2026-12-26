# Mini-SOAR — Stage Checklist

Làm từng phần, đánh giá xong mới hỏi phần tiếp. Chỉ đánh dấu
"verified" khi đã chạy thật trên máy, không tính code viết xong
chưa chạy.

## Phần 1 — Project + dữ liệu mẫu + parser (26/12/2026)

- [x] Cấu trúc `D:\mini-soar`: `app/`, `data/`, `tests/`,
      `requirements.txt`, `.env` (placeholder), `.env.example`,
      `README.md`, `.gitignore`
- [x] venv Python + cài requirements
- [x] `data/sample_events.json` đúng case FAILED_LOGON_ACTIVITY
      (j.doe, 10.8.4.33, WIN-K3J8Q2, WS-0142, 6x4771 + 4x4776)
- [x] `data/vpn_sessions.json` (10.8.4.33 r.roe, 10.8.4.55 a.smith)
- [x] `app/parser.py` — parse, đếm event/failure code, cửa sổ
      5m/15m/30m, ValueError khi raw_events thiếu/rỗng
- [x] Test chạy thật: 3/3 PASS trên máy Lâm
- [x] git init + commit đầu `f81c7b8`, đã push lên
      github.com/khaclam-sec6/mini-soar

## Phần 2 — Enricher + Scorer (26/12/2026)

- [x] Chốt lại thang điểm (sửa mâu thuẫn 80 = critical nhưng
      kỳ vọng medium): case mẫu 65 = HIGH + duyệt tay, không
      auto-block IP VPN của người khác; chi tiết trong README
- [x] `enricher.py`: `is_internal_ip`, đối chiếu phiên VPN
      (other/own/none), lockout 24h SQLite, AbuseIPDB/VirusTotal
      chỉ cho IP public + có key, thiếu key/IP nội bộ thì
      `skipped` rõ lý do, lỗi mạng `unavailable`, timeout 5s
- [x] `scorer.py`: risk 0–100, severity low/medium/high/
      critical, risk_factors, MITRE T1110, recommended action,
      `requires_human_approval`, `auto_block_allowed`
- [x] Sửa warning pytest test trả dict ở Phần 1; thêm
      `requirements-dev.txt` (pytest)
- [x] Test thật trên máy Lâm: case mẫu 65/HIGH/duyệt tay,
      own VPN 35/MEDIUM, IP public + intel xấu (mock) 85/
      CRITICAL/auto-block, IP nội bộ skip intel, lockout 24h
      cộng điểm 65→73→80 mà vẫn không auto-block IP VPN người
      khác. Toàn bộ tests PASS (số lượng xem báo cáo Phần 2)

Cập nhật sau Phần 2: AbuseIPDB đã có key thật, gọi API thật
thành công (8.8.8.8 → score 0, US). VirusTotal chưa có key.

Stub chưa làm, ghi rõ trong file: `responder.py`.

## Phần 3 — FastAPI + ticket + alert (26/12/2026)

- [x] `main.py`: `GET /health`, `POST /ingest` xác thực
      `X-API-Key` (sai/thiếu → 401, payload lỗi/rỗng → 400,
      `API_SECRET_KEY` còn placeholder `change-me` → 503),
      parser -> enricher -> scorer
- [x] `ticketing.py`: GitHub Issues khi severity ≥ medium,
      labels security/MITRE-T1110/severity, body Markdown;
      thiếu token → `skipped` rõ lý do (test mock)
- [x] `alerting.py`: Telegram sendMessage khi severity
      ≥ medium; thiếu bot token/chat id → `skipped` rõ lý do
      (test mock, token không lộ trong lỗi)
- [x] Thống nhất cấu trúc payload: `severity` ở gốc incident
      dict trong response `/ingest`
- [x] Ghi lockout có kiểm soát: chỉ sau chấm điểm, severity
      ≥ medium (ingest lần 2 cùng user: 65 → 73)
- [x] Placeholder `.env` (rỗng/`''`/`""`/`change-me`) coi là
      chưa cấu hình ở ticketing/alerting/threat intel
- [x] Tests: 22 passed trên máy Lâm (9 cũ + 13 Phần 3);
      1 StarletteDeprecationWarning về httpx, không ảnh hưởng
- [x] Live test uvicorn thật (DB lockout tạm, secret tạm qua
      biến môi trường vì `.env` còn `change-me`):
      `/health` 200; POST sample → 200, HIGH, 65, ticket/alert
      `skipped` đúng lý do thiếu cấu hình, lockout ghi;
      sai key → 401; payload rỗng → 400; server đã dừng

Cập nhật sau Phần 3: Lâm đã đặt `API_SECRET_KEY` thật, tạo
GitHub token + Telegram bot và điền `.env`; ticket tạo thật
(issue #1, #2) và alert Telegram gửi thật thành công; commit
Phần 3 đã push.

## Phần 4 — Active Response an toàn (26/12/2026)

- [x] `responder.py`: dry-run mặc định, SYSTEM_ALLOWLIST
      (127.0.0.1, 10.8.0.1, 10.8.0.2, 192.168.1.1, 8.8.8.8)
      chạm là abort, audit record SQLite + log,
      `dry_run=False` trả `not_implemented`
- [x] `POST /response/execute` + human approval: thiếu
      `approved_by` khi cần duyệt → 403; critical IP public
      `auto_block_allowed` qua không cần duyệt
- [x] Deduplication TC06: khóa event_type + user + source IP,
      cửa sổ 10 phút, SQLite `processed_incidents`; trùng
      không tạo ticket/alert/lockout, trả `duplicate=True`
- [x] Test cũ Phần 3 sửa theo hành vi dedup (ingest lại cùng
      sự cố không còn 65→73; sự cố mới khác IP vẫn cộng điểm)
- [x] Tests: 27 passed trên máy Lâm (22 cũ + 5 Phần 4)
- [x] Live test thật: ingest lần 1 → ticket issue #3 + alert
      Telegram thật (score 80 do lockout 24h tích lũy từ các
      lần test trước, vẫn bắt duyệt tay vì IP VPN người khác);
      ingest lần 2 ngay sau → `duplicate=True`, không ticket/
      alert/lockout mới; response thiếu duyệt → 403; có
      `approved_by` → dry-run + audit_id; IP allowlist 8.8.8.8
      → abort; critical public giả lập → auto qua. Server đã
      dừng sau test.

Chưa làm: chặn thật firewall/AD (dry-run only), TTL rollback
thật, Shuffle (Phần 5), VirusTotal key. Việc của Lâm: push
commit Phần 4.

## Phần 5 — Shuffle playbook + end-to-end (26/12/2026)

- [x] Kiểm tra tài nguyên trước khi cài Shuffle: RAM trống
      4,2/15,7 GB, Docker Desktop đang tắt, ổ D còn 153,3 GB.
      Shuffle cần ~8 GB RAM cho OpenSearch → KHÔNG cài lên máy
      Windows chính để tránh lag; chuyển phương án thay thế.
- [x] `docs/shuffle-playbook.md`: playbook 5 node
      Webhook -> Evaluate Severity (đọc `severity` ở gốc
      payload) -> Create Ticket -> Dispatch Alert -> Human
      Approval, kèm bước triển khai Shuffle khi có VM đủ mạnh
      và bước bấm tay tạo workflow trên giao diện.
- [x] `data/sample_incident.json` payload mẫu đúng định dạng
      thật của `/ingest` + `scripts/send_shuffle_webhook.py`
      (chưa cấu hình `SHUFFLE_WEBHOOK_URL` thì báo rõ, không
      giả vờ đã gửi; đã chạy thử, exit 2 đúng thiết kế).
- [x] Ma trận TC01-TC06 chạy thật trên máy Lâm bằng
      `scripts/run_test_matrix.py`: 6/6 passed (lần đầu 4/6 do
      lỗi kỳ vọng trong script, đã sửa và ghi rõ), kết quả ở
      `docs/test-matrix.md`. Pytest toàn bộ: 27 passed.

Chưa làm: Shuffle chạy thật (chờ VM/máy ≥8 GB RAM), chặn thật
firewall/AD, VirusTotal key. Việc của Lâm: push commit Phần 5,
tạo lại token GitHub/Telegram đã lộ qua ảnh chụp, lấy
VirusTotal key.

## Lỗi quy trình đã biết

1. ~~Thang điểm vs severity mâu thuẫn~~ — đã sửa Phần 2.
2. ~~Payload Shuffle lệch cấu trúc~~ — đã thống nhất Phần 3
   (`severity` ở gốc); playbook Phần 5 đọc theo cấu trúc này.
3. ~~Thiếu endpoint `/response/execute`~~ — đã thêm Phần 4.
4. ~~`record_lockout` tự cộng điểm~~ — dedup TC06 xong Phần 4;
   TTL rollback thật chờ khi có chặn thật.
