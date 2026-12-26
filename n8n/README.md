# Mini-SOAR + n8n: lớp điều phối nhẹ thay Shuffle

Triển khai thật tối 26/12/2026 trên máy local. Shuffle chưa chạy được vì cần khoảng 8 GB RAM; n8n chạy một container đơn lẻ, đo thật lúc rảnh khoảng 424 MiB RAM.

## Trạng thái đã kiểm chứng (26/12/2026)

- n8n **3.7.6**, container tên `n8n`, image `n8nio/n8n:latest`, volume `n8n_data`, `--restart unless-stopped`.
- Chỉ bind `127.0.0.1:5678` — không mở webhook ra internet. Giao diện: http://localhost:5678 (lần đầu mở cần tạo tài khoản owner local).
- Workflow **"Mini-SOAR alert triage (n8n)"** đã import bằng CLI và publish; export kiểm tra đủ 6 node, connections đúng như file JSON trong thư mục này.
- Test thật hai nhánh qua `POST http://127.0.0.1:5678/webhook/mini-soar-alert`:
  - `risk_score=65, severity=HIGH, user=j.doe, source_ip=10.8.4.33` → `{"ok":true,"route":"alert_needs_review","message":"[Mini-SOAR] HIGH risk=65 user=j.doe ip=10.8.4.33 mitre=T1110 -> can nguoi duyet truoc khi chan"}`
  - `risk_score=20, severity=LOW` → `{"ok":true,"route":"log_only","message":"[Mini-SOAR] LOW risk=20 user=j.doe ip=10.8.4.33 -> chi ghi log, khong tao ticket"}`
- Không gửi ticket/alert thật nào trong lần test này: workflow cố ý chưa nối Telegram/GitHub (Mini-SOAR Python đã làm hai việc đó), n8n hiện là lớp phân loại/điều phối.

## Luồng

Webhook nhận alert từ Mini-SOAR → chuẩn hoá trường → rẽ nhánh theo điểm rủi ro:

1. **Webhook Mini-SOAR** — POST `/webhook/mini-soar-alert`
2. **Chuan hoa alert** — lấy `user`, `source_ip`, `risk_score`, `severity`, `mitre` (mặc định T1110) từ body
3. **Risk tu 50 tro len** — IF `risk_score >= 50`
   - Đúng → **Soan canh bao**: route `alert_needs_review`, kèm nhắc "cần người duyệt trước khi chặn" (mẫu 65/HIGH phải có người duyệt, không tự chặn IP VPN của người khác)
   - Sai → **Chi ghi log**: route `log_only`, không tạo ticket cho nhiễu thấp
4. **Tra ket qua** — trả JSON `{ ok, route, message }`

## Chạy lại từ đầu (máy khác)

```powershell
docker volume create n8n_data
docker run -d --name n8n --restart unless-stopped -p 127.0.0.1:5678:5678 -e GENERIC_TIMEZONE=Asia/Ho_Chi_Minh -e N8N_SECURE_COOKIE=false -v n8n_data:/home/node/.n8n n8nio/n8n
```

Import workflow: mở http://localhost:5678 → Workflows → Import from File → chọn `mini-soar-n8n-workflow.json` → Publish. Hoặc bằng CLI:

```powershell
docker cp n8n\mini-soar-n8n-workflow.json n8n:/tmp/workflow.json
docker exec n8n n8n import:workflow --input=/tmp/workflow.json
docker exec n8n n8n list:workflow
docker exec n8n n8n publish:workflow --id=<id>
docker restart n8n
```

Test:

```powershell
curl.exe -X POST http://localhost:5678/webhook/mini-soar-alert -H "Content-Type: application/json" -d "{\"user\":\"j.doe\",\"source_ip\":\"10.8.4.33\",\"risk_score\":65,\"severity\":\"HIGH\",\"mitre\":\"T1110\"}"
```

## Giới hạn

- Container chỉ chạy khi Docker Desktop đang chạy; tắt Docker là webhook tắt theo.
- Chưa nối node Telegram/GitHub và chưa có bước người duyệt tương tác (approve/reject) trong n8n — đó là bước sau.
- Token GitHub/Telegram từng lộ trong ảnh chụp setup vẫn nên đổi trước khi nối n8n với hai dịch vụ đó.
