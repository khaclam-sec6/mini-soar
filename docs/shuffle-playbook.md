# Shuffle Playbook — Incident Response: Brute Force Automation

**Trạng thái thật (26/12/2026): Shuffle CHƯA chạy.** Kiểm tra
tài nguyên máy Lâm lúc bắt đầu Phần 5: RAM trống 4,2 GB / 15,7 GB,
Docker Desktop đang tắt, ổ D còn 153,3 GB. Shuffle cần khoảng
8 GB RAM cho OpenSearch (theo quy trình Gemini) — cài lên máy
Windows chính lúc này sẽ làm lag máy. Vì vậy Phần 5 giao tài
liệu playbook đầy đủ + script gửi webhook mẫu
(`scripts/send_shuffle_webhook.py`) + payload mẫu đúng định dạng
thật (`data/sample_incident.json`), để khi có máy/VM đủ mạnh là
nối được ngay. Không ghi "đã chạy Shuffle" khi chưa chạy.

## Kiến trúc

```
Windows Event Log / Wazuh / file JSON
        │  POST /ingest (X-API-Key)
        ▼
Mini-SOAR FastAPI (parser → enricher → scorer)
        │  incident JSON, severity ở CẤP GỐC
        ▼
Shuffle Webhook (API_Ingest_Trigger)
        ▼
Evaluate_Severity ── low ──► chỉ ghi log, dừng
        │ medium/high/critical
        ▼
Create_Ticket (GitHub Issues) ──► Dispatch_Alert (Telegram)
        ▼
Human_Approval ── duyệt ──► POST /response/execute (dry-run)
        └── critical + auto_block_allowed ──► execute ngay
```

Lưu ý: hiện tại ticket + alert đã do Mini-SOAR tự gửi trực tiếp
(Phần 3, đã verify thật). Khi nối Shuffle, chọn MỘT nơi gửi để
tránh trùng: hoặc tắt dispatch trong Mini-SOAR và để Shuffle
làm, hoặc giữ Mini-SOAR gửi và Shuffle chỉ lo approval/response.

## Payload vào Shuffle

Đúng định dạng response của `POST /ingest` — `severity` ở cấp
gốc, KHÔNG lồng trong `incident_data` (đây là lỗi lệch payload
của quy trình Gemini, đã sửa từ Phần 3). Mẫu đầy đủ:
`data/sample_incident.json`. Các trường playbook dùng:

| Trường | Ý nghĩa |
|---|---|
| `severity` | low / medium / high / critical |
| `risk_score` | 0–100 |
| `requires_human_approval` | true → bắt buộc duyệt tay |
| `auto_block_allowed` | true chỉ khi critical + IP public |
| `details.target_user`, `details.source_ip` | user / IP nguồn |
| `summary`, `recommended_action` | tóm tắt + hành động đề xuất |
| `mitre_technique.id` | T1110 |

## 5 node của workflow

Tên workflow: **Incident Response - Brute Force Automation**

1. **API_Ingest_Trigger** (Webhook): nhận incident JSON ở trên.
   Trong Shuffle, trường severity đọc bằng
   `$API_Ingest_Trigger.severity`.
2. **Evaluate_Severity** (Condition/Switch): rẽ nhánh theo
   `$API_Ingest_Trigger.severity`:
   - `low` → node ghi log, kết thúc (không ticket, tránh spam).
   - `medium`/`high`/`critical` → đi tiếp.
3. **Create_Ticket** (HTTP POST GitHub Issues API):
   `POST https://api.github.com/repos/{owner}/{repo}/issues`,
   header `Authorization: Bearer <GITHUB_TOKEN>`, body gồm
   title `[SEVERITY] FAILED_LOGON_ACTIVITY <user> from <ip>
   (risk <score>/100)`, labels `security`, `MITRE-T1110`,
   `<severity>`, body Markdown tóm tắt kỹ thuật.
4. **Dispatch_Alert** (HTTP POST Telegram):
   `POST https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/sendMessage`
   với `chat_id`, `parse_mode=Markdown`, text gồm severity,
   score, user, IP, link ticket từ node 3.
5. **Human_Approval_Action** (User Input của Shuffle):
   - Nếu `requires_human_approval=true`: chờ người duyệt bấm
     Approve kèm tên người duyệt, rồi gọi
     `POST http://<mini-soar-host>:8000/response/execute`
     header `X-API-Key`, body
     `{"incident": <payload gốc>, "action": "block_ip",
     "approved_by": "<tên người duyệt>", "dry_run": true}`.
   - Nếu `auto_block_allowed=true` (critical, IP public): gọi
     execute ngay không cần duyệt.
   - Responder hiện là dry-run: mô phỏng lệnh chặn + audit,
     chưa chặn firewall thật; IP thuộc allowlist hệ thống sẽ
     bị abort (`aborted_allowlist`).

## Triển khai Shuffle khi có máy đủ mạnh

Yêu cầu: VM/máy riêng ≥4 vCPU, ≥8 GB RAM, ≥40 GB SSD, Docker
Engine + Compose v2. Các bước (theo quy trình Gemini, chưa chạy
thật ở đây):

1. Đặt `vm.max_map_count=262144` cho OpenSearch
   (`sysctl -w vm.max_map_count=262144` trên Linux; trên
   Docker Desktop/WSL2 đặt trong `.wslconfig` hoặc sysctl của
   distro docker-desktop).
2. `git clone https://github.com/Shuffle/Shuffle.git`
3. Tạo `.env` từ mẫu của repo, đặt khóa mã hóa ngẫu nhiên.
4. `docker compose up -d`, chờ frontend/backend/orborus/
   opensearch healthy, mở giao diện Shuffle, tạo tài khoản admin.
5. Tạo workflow theo 5 node ở trên (bước bấm tay trên giao
   diện — không tự động hóa được từ Mini-SOAR), copy webhook
   URL của node API_Ingest_Trigger.
6. Dán webhook URL vào `SHUFFLE_WEBHOOK_URL` trong
   `D:\mini-soar\.env`, chạy
   `.venv\Scripts\python.exe scripts\send_shuffle_webhook.py`
   để gửi payload mẫu kiểm tra workflow chạy end-to-end.

## Kiểm chứng hiện có thay cho Shuffle thật

- Ma trận TC01–TC06 chạy thật trên máy Lâm bằng
  `scripts/run_test_matrix.py`, kết quả ghi ở
  `docs/test-matrix.md`.
- Ticket GitHub + alert Telegram đã gửi thật ở Phần 3/4
  (issue #1/#2/#3, alert nhận trên điện thoại).
- Approval + dry-run response + dedup đã verify thật ở Phần 4.
