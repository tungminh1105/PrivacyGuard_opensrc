# Nhật ký sử dụng công cụ AI (AI_USAGE.md)

Tệp này ghi lại trung thực các công việc có sử dụng trợ lý AI trong nhánh cải tiến sau nộp (`cai-tien-sau-nop`).

| Ngày | Công cụ AI | Việc đã làm | Tệp bị sửa / tạo mới |
|---|---|---|---|
| 2026-12-26 | Antigravity | **Việc 1 — Huấn luyện bằng dữ liệu thật:** Kiểm tra và đọc trực tiếp 2 bộ dữ liệu thật trong `data/` (PhishVN v3.1.1 từ Mendeley DOI 10.17632/b97hxbxtpd.5 và PhiUSIIL từ UCI ID 967); bỏ hàm sinh dữ liệu mẫu `generate_phishvn_phiusiil_sample`; kiểm định sai lệch định dạng (`https`, `www`, `path`, `query`) giữa 2 lớp; chuẩn hóa đầu vào về hostname thuần để tránh học đường tắt định dạng và khớp với Sysmon Event 22; khử trùng lặp và chia tập theo tên miền gốc (giữ nguyên chia tập của PhishVN, đảm bảo 0 tên miền trùng giữa train/val/test); huấn luyện và so sánh mô hình có/không có đặc trưng `is_official_domain`; xuất bộ trọng số mới thuần NumPy và lưu kết quả đo đạc. | `core/dl_phishing_model.py`, `scripts/train_phishing_dl.py`, `models/artifacts/phishing_dl_weights.npz`, `models/artifacts/vocab.json`, `results/real_dl_training_summary.json`, `AI_USAGE.md` |
