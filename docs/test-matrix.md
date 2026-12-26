# Ma trận test TC01–TC06 — kết quả chạy thật

Chạy ngày 26/12/2026 trên máy Lâm bằng
`.venv\Scripts\python.exe scripts\run_test_matrix.py`
(FastAPI TestClient, SQLite tạm, GitHub/Telegram dispatch tắt
bằng token rỗng để không tạo ticket/alert thật; threat intel
TC02 là mock, TC05 giả lập thiếu key + lỗi mạng).
Kết quả: **6/6 passed**, exit code 0. Toàn bộ pytest: **27 passed**.

| Case | Kịch bản | Kỳ vọng | Kết quả thật | Đạt |
|---|---|---|---|---|
| TC01 | j.doe, 10 lần thất bại từ 10.8.4.33 (IP VPN của r.roe) | HIGH, duyệt tay, không auto-block | 200, severity=high, score=65, requires_human_approval=True, auto_block_allowed=False; ticket skipped vì matrix tắt token (ticket thật đã verify Phần 3/4, issue #1/#2/#3) | ✅ |
| TC02 | IP public 45.155.204.10, 10 lần thất bại, threat intel xấu (mock AbuseIPDB=90) | CRITICAL, auto-block dry-run không cần duyệt | severity=critical, score=85, auto_block_allowed=True; /response/execute 200, dry_run_executed, lệnh mô phỏng iptables DROP TTL 1800s, audit_id=1 | ✅ |
| TC03 | 2 lần thất bại trong 30 phút | LOW, không tạo ticket | severity=low, score=10, ticket/alert skipped `below_medium_threshold` | ✅ |
| TC04 | Chặn IP 8.8.8.8 (allowlist hệ thống) | Abort, không thực thi | 200, status=`aborted_allowlist`, audit_id=2 | ✅ |
| TC05 | Thiếu key threat intel + lỗi mạng | Suy giảm nhẹ nhàng, pipeline không crash | Thiếu key → cả hai nguồn `skipped/missing_api_key`; lỗi mạng giả lập → `unavailable/ConnectionError`; ingest vẫn 200, severity=low, score=23 | ✅ |
| TC06 | Gửi lại cùng sự cố TC01 trong 10 phút | Duplicate, không ticket/alert/lockout trùng | duplicate=True, ticket skipped `duplicate_incident`, lockout_recorded=False | ✅ |

Ghi chú trung thực:

- Lần chạy đầu ra 4/6 do hai lỗi kỳ vọng trong chính script
  matrix (TC02 dùng cùng user j.doe nên điểm lockout 24h cộng
  thêm +8 thành 93 thay vì 85; TC04 đọc sai cấp cấu trúc
  response). Đã sửa script, chạy lại 6/6. Hành vi của hệ thống
  trong cả hai lần đều đúng thiết kế.
- Shuffle chưa chạy thật (RAM trống 4,2 GB, Docker đang tắt;
  Shuffle cần ~8 GB cho OpenSearch) — xem
  `docs/shuffle-playbook.md`. Ma trận này verify pipeline
  Mini-SOAR mà Shuffle sẽ gọi, không phải bản thân Shuffle.
- Responder là dry-run: TC02/TC04 mô phỏng lệnh, chưa chặn
  firewall thật.
