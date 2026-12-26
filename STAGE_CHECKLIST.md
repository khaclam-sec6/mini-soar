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
      (case mẫu total=10, kerberos_4771=6, ntlm_4776=4,
      primary_user=j.doe, source_ip=10.8.4.33; case rỗng báo
      lỗi; cửa sổ attempts neo timestamp cuối)
- [x] git init + commit đầu (chưa push, chưa tạo repo GitHub)

Stub chưa làm, ghi rõ trong file: `enricher.py`, `scorer.py`,
`main.py`, `responder.py`.

## Phần 2 — Enricher + Scorer (chưa duyệt)

- [ ] Chốt lại thang điểm (sửa mâu thuẫn 80 điểm = critical
      nhưng kỳ vọng medium của quy trình Gemini)
- [ ] `enricher.py`: đối chiếu phiên VPN
      (other_users_vpn_session / own_vpn_session / none),
      lịch sử lockout 24h SQLite, AbuseIPDB/VirusTotal cho IP
      public (bỏ qua IP nội bộ RFC1918, thiếu key thì skip)
- [ ] `scorer.py`: risk score 0-100, severity, MITRE T1110,
      recommended action
- [ ] Test thật: case mẫu ra đúng severity đã chốt

## Phần 3 — FastAPI + ticket + alert (chưa duyệt)

- [ ] `main.py`: `POST /ingest`, xác thực `X-API-Key`,
      parser -> enricher -> scorer
- [ ] Ticket GitHub Issues + alert Telegram
- [ ] Thống nhất cấu trúc payload gửi Shuffle
      (sửa lệch `incident_data.severity`)
- [ ] Test thật bằng curl với sample_events.json

## Phần 4 — Active Response an toàn (chưa duyệt)

- [ ] `responder.py`: dry-run mặc định, SYSTEM_ALLOWLIST,
      audit record
- [ ] `POST /response/execute` + human approval
- [ ] Deduplication theo event_id/fingerprint (TC06)

## Phần 5 — Shuffle playbook + end-to-end (chưa duyệt)

- [ ] Shuffle (cân nhắc RAM: OpenSearch nặng, có thể chạy
      trong máy ảo riêng thay vì Windows chính)
- [ ] Playbook Webhook -> Severity -> Ticket -> Alert -> Approval
- [ ] Chạy ma trận TC01-TC06, ghi kết quả thật (không điền sẵn)

## Lỗi quy trình đã biết

1. Thang điểm vs severity kỳ vọng mâu thuẫn (Phần 2).
2. Payload Shuffle lệch cấu trúc (Phần 3/5).
3. Thiếu endpoint `/response/execute` (Phần 3/4).
4. `record_lockout` tự cộng điểm; dedup + TTL rollback chưa có
   code (Phần 2/4).
