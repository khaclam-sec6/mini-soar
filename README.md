# Mini-SOAR — SOC Automation (Python / Shuffle)

Mini-SOAR thu nhỏ cho SOC: nhận log đăng nhập thất bại, chuẩn hóa,
đối chiếu ngữ cảnh VPN + Threat Intel, chấm điểm rủi ro (MITRE
ATT&CK T1110 Brute Force), tạo ticket, cảnh báo real-time và kích
hoạt Active Response có phê duyệt.

Quy trình gốc do Gemini soạn:
https://docs.google.com/document/d/1OUjTEsUoqSFUqldwLyqu15HZd44xrR3nDdqN8BcSZ5Y/edit

## Trạng thái hiện tại — Phần 1 (26/12/2026)

Đã làm và verify thật trên máy:

- Cấu trúc project + venv + requirements (fastapi, uvicorn,
  pydantic, requests, python-dotenv).
- `data/sample_events.json` — case mẫu FAILED_LOGON_ACTIVITY:
  j.doe bị 10 lần đăng nhập thất bại từ 10.8.4.33 (IP VPN của
  r.roe), workstation WIN-K3J8Q2, caller WS-0142
  (6 event 4771 Kerberos `0x18` + 4 event 4776 NTLM `0xc000006a`).
- `data/vpn_sessions.json` — 2 phiên VPN active:
  10.8.4.33 của r.roe, 10.8.4.55 của a.smith.
- `app/parser.py` — `parse_failed_logon_events(payload)`:
  gom username/IP/workstation/caller, đếm event code
  4625/4771/4776 + failure code, cửa sổ attempts 5m/15m/30m neo
  timestamp cuối, `ValueError` khi thiếu/rỗng `raw_events`.
- `tests/test_parser.py` — 3 test, chạy thật PASS (xem checklist).

Chưa làm (stub ghi rõ trong từng file, không giả vờ xong):

- `app/enricher.py`, `app/scorer.py` — Phần 2.
- `app/main.py` (FastAPI `POST /ingest`) — Phần 3.
- `app/responder.py` (Active Response dry-run) — Phần 4.
- Shuffle playbook — Phần 5.

## Chạy test Phần 1

```powershell
cd D:\mini-soar
.venv\Scripts\python tests\test_parser.py
```

Kỳ vọng: `ALL TESTS PASSED (3/3)` và JSON tóm tắt case mẫu với
`total_failures=10`, `kerberos_4771=6`, `ntlm_4776=4`,
`primary_user=j.doe`, `source_ip=10.8.4.33`.

## Lỗi đã biết trong quy trình Gemini (sửa ở phần tương ứng)

1. Thang điểm mâu thuẫn severity: case mẫu tính 80 điểm
   (critical) theo bảng điểm của quy trình, nhưng ma trận test
   kỳ vọng medium. Phải chốt lại thang điểm ở Phần 2.
2. Payload gửi Shuffle lệch cấu trúc: code mẫu POST
   `enriched_incident` (severity ở gốc), playbook lại đọc
   `incident_data.severity`. Thống nhất ở Phần 3/5.
3. Endpoint `POST /response/execute` được playbook gọi nhưng
   code mẫu `main.py` không có. Thêm ở Phần 3/4.
4. `record_lockout` chạy mọi lần ingest làm điểm tự tăng ở các
   lần sau; deduplication (TC06) và TTL rollback chưa có code.
   Xử lý ở Phần 2/4.

Chi tiết từng phần: xem `STAGE_CHECKLIST.md`.
