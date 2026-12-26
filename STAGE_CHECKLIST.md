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

Chưa verify thật: gọi AbuseIPDB/VirusTotal bằng API key thật
(chưa có key — mới test mock + đường skip/unavailable).

Stub chưa làm, ghi rõ trong file: `main.py`, `responder.py`.

## Phần 3 — FastAPI + ticket + alert (chưa duyệt)

- [ ] `main.py`: `POST /ingest`, xác thực `X-API-Key`,
      parser -> enricher -> scorer
- [ ] Ticket GitHub Issues + alert Telegram
- [ ] Thống nhất cấu trúc payload gửi Shuffle
      (`severity` ở gốc incident dict)
- [ ] Test thật bằng curl với sample_events.json

## Phần 4 — Active Response an toàn (chưa duyệt)

- [ ] `responder.py`: dry-run mặc định, SYSTEM_ALLOWLIST,
      audit record
- [ ] `POST /response/execute` + human approval
- [ ] Deduplication theo event_id/fingerprint (TC06) — tránh
      `record_lockout` tự cộng điểm

## Phần 5 — Shuffle playbook + end-to-end (chưa duyệt)

- [ ] Shuffle (cân nhắc RAM: OpenSearch nặng, có thể chạy
      trong máy ảo riêng thay vì Windows chính)
- [ ] Playbook Webhook -> Severity -> Ticket -> Alert -> Approval
- [ ] Chạy ma trận TC01-TC06, ghi kết quả thật (không điền sẵn)

## Lỗi quy trình đã biết

1. ~~Thang điểm vs severity mâu thuẫn~~ — đã sửa Phần 2.
2. Payload Shuffle lệch cấu trúc (Phần 3/5).
3. Thiếu endpoint `/response/execute` (Phần 3/4).
4. `record_lockout` tự cộng điểm; dedup + TTL rollback chưa có
   code (Phần 4).
