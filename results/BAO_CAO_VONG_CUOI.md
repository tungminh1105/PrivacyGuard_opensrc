# Báo cáo Vòng cuối — Giảm báo nhầm mô hình AI & Đóng gói (`cai-tien-sau-nop`)

Tài liệu này ghi nhận trung thực toàn bộ kết quả **Vòng chỉnh cuối** của dự án **ANSV (An Ninh Số Việt)** trên nhánh `cai-tien-sau-nop` (nhánh `main` giữ nguyên, thư mục `dist/` của bản đã nộp giữ nguyên, không push `data/` và không push `dist_caitien/` / file `.exe`).

---

## Việc 1: Bổ sung dữ liệu sạch từ Tranco, huấn luyện lại và chọn ngưỡng trên Validation

### 1. Tệp đã sửa và mã commit
- **Mã commit (đóng băng mô hình & ngưỡng trước Việc 2):** `5b8fbe6cdb086426d23b81849acc523a2f52527e` (`5b8fbe6`)
- **Các tệp đã tạo / sửa:**
  - `scripts/train_phishing_dl_tranco.py` — huấn luyện lại `DualBranchPhishingNet` (`use_official_domain=False`) có bổ sung tên miền sạch Tranco, loại bỏ tuyệt đối mọi tên miền gốc đã dùng hoặc đã xem, chỉ quét chọn ngưỡng trên tập `val`.
  - `models/artifacts/phishing_dl_weights.npz` — bộ trọng số thuần NumPy mới (`SHA-256: 158c041eb5585af5dcfe816c51e476310a2b3397992500861f9545d259e977b9`).
  - `models/artifacts/vocab.json` — bộ từ vựng 40 ký tự (`SHA-256: 563e1208c7f198583f16147f01df4f0028bfa56dcc0ede71dd370b8df1f787ae`).
  - `core/scam_detector.py` — cập nhật `ai_alert_threshold = 80.0` (chọn chỉ trên Validation).
  - `results/v2_tranco_training_summary.json` — toàn bộ siêu dữ liệu và bảng quét ngưỡng Validation.
  - `.gitignore` — thêm `dist_caitien/` để không bao giờ push thư mục build cải tiến lên GitHub.

### 2. Thông tin nguồn Tranco & đảm bảo không rò rỉ dữ liệu
- **Nguồn:** Tranco Top 1M (`tranco-list[.]eu/top-1m.csv.zip`)
- **Ngày tải:** `2026-12-26`
- **Tên tệp & SHA-256:** `tranco_top1m.zip` (`b732900830eb2759de500b1b67d31312f9362cf0b2af518d95c6b90558b7b109`)
- **Lưu ý quan trọng về bản chất dữ liệu:** **Tranco là danh sách xếp hạng độ phổ biến tên miền, KHÔNG phải danh sách đã được xác minh an toàn 100%.** Tranco chỉ được dùng để bổ sung đa dạng mẫu tên miền sạch trong huấn luyện/validation và **tuyệt đối KHÔNG được thêm vào `trusted_domains` hay `official_domains`**.
- **Đảm bảo tách biệt 0 trùng lặp:**
  - Loại bỏ toàn bộ `209,018` tên miền gốc đã có trong PhishVN + PhiUSIIL (`train`/`val`/`test`), 5.000 tên miền Tranco hạng lẻ (đo cơ sở), 2.000 tên miền Tranco hạng chẵn (tập test cũ) và 149 tên miền OpenPhish đã xem buổi sáng.
  - Chỉ lấy trong dải hạng `6,162 .. 46,270` (`< 100,000`), chia theo tên miền gốc thành **`24,000` mẫu cho `train`** và **`6,000` mẫu cho `val`** (0 trùng lặp giữa `train`/`val`/`test`).
  - Dải hạng **`>= 100,001`** được giữ nguyên chưa từng đọc để dành riêng cho Việc 2.
  - Tổng quy mô sau bổ sung: `train = 199,103` (`129,229` sạch / `69,874` lừa đảo), `val = 50,673` (`27,674` sạch / `22,999` lừa đảo).

### 3. Lệnh đã chạy & bảng quét ngưỡng chỉ trên Validation (`n = 50,673`)
```powershell
.\.venv\Scripts\python.exe scripts/train_phishing_dl_tranco.py --epochs 8 --seed 42
```
```text
VALIDATION THRESHOLD SWEEP (PhishVN + PhiUSIIL val + 6,000 Tranco val, n=50673):
tau_ai |     TP |    FP |    Prec |     Rec |      F1 | ValFPR | TrancoFP | TrancoFPR
--------------------------------------------------------------------------------------
  0.40 |  18467 |  1639 |  91.85% |  80.29% |  85.68% |  5.92% |  696/6000 |    11.60%
  0.45 |  18233 |  1355 |  93.08% |  79.28% |  85.63% |  4.90% |  599/6000 |     9.98%
  0.50 |  18018 |  1126 |  94.12% |  78.34% |  85.51% |  4.07% |  518/6000 |     8.63%
  0.55 |  17800 |   941 |  94.98% |  77.39% |  85.29% |  3.40% |  433/6000 |     7.22%
  0.60 |  17576 |   771 |  95.80% |  76.42% |  85.02% |  2.79% |  359/6000 |     5.98%
  0.65 |  17382 |   628 |  96.51% |  75.58% |  84.77% |  2.27% |  294/6000 |     4.90%
  0.70 |  17159 |   514 |  97.09% |  74.61% |  84.38% |  1.86% |  243/6000 |     4.05%
  0.75 |  16954 |   416 |  97.61% |  73.72% |  84.00% |  1.50% |  196/6000 |     3.27%
  0.80 |  16676 |   320 |  98.12% |  72.51% |  83.39% |  1.16% |  157/6000 |     2.62% <-- OK<=3%
  0.85 |  16288 |   247 |  98.51% |  70.82% |  82.40% |  0.89% |  121/6000 |     2.02% <-- OK<=3%
  0.90 |  15742 |   174 |  98.91% |  68.45% |  80.90% |  0.63% |   85/6000 |     1.42% <-- OK<=3%

  => Chosen tau_ai strictly on validation (both val_all & val_tranco FPR <= 3%): 0.8
  => NumPy latency: 0.528 ms / URL
```
- **Ngưỡng được chốt chỉ theo Validation:** `tau_ai = 0.80` (`ai_alert_threshold = 80.0`), là ngưỡng đầu tiên đảm bảo đồng thời **`ValFPR = 1.16% <= 3%`** và **`TrancoFPR = 2.62% <= 3%`** với `Val F1 = 83.39%`, `Precision = 98.12%`.

---

## Việc 2: Kiểm thử ĐÚNG 1 LẦN trên tập hoàn toàn mới (KHÔNG sửa gì sau khi chạy)

### 1. Tệp & mã commit
- **Mã commit:** `1500fe1` (`scripts/eval_final_one_time.py`, `results/eval_final_one_time_summary.json`, `results/eval_final_one_time_errors.csv`)
- **Thành phần tập kiểm thử mới (`n = 2,046`, 0 trùng lặp với toàn bộ `239,018` tên miền gốc đã dùng/đã xem):**
  - **2.000 tên miền sạch mới:** Tranco hạng `100,000 .. 102,272` (chưa từng đọc hay sử dụng ở bất kỳ bước nào trước đó).
  - **46 link lừa đảo hoàn toàn mới:** Tải mới từ OpenPhish lúc `2026-12-26 21:15` (`openphish_feed_final.txt`, `SHA-256: 913d4522eda43575470887b88d03d8b728ff3cab1442b7f6b167e471c0d061c6`), đã loại bỏ toàn bộ link/tên miền gốc từng xuất hiện trong PhishVN, PhiUSIIL và 149 link OpenPhish buổi sáng. **Báo đúng số lượng thật (46 link mới), không bù bằng link cũ.**

### 2. Lệnh đã chạy và kết quả in ra nguyên văn
```powershell
.\.venv\Scripts\python.exe scripts/eval_final_one_time.py
```
```text
==============================================================================
  FINAL ONE-TIME TEST (n=2046: Tranco[100000..102272]=2000, OpenPhish_NEW=46)
==============================================================================
  [rules_only] TP=   3 FP=   3 TN=1997 FN=  43 | Prec= 50.00% Rec=  6.52% F1= 11.54% FPR= 0.15%
  [ai_only   ] TP=  18 FP=  95 TN=1905 FN=  28 | Prec= 15.93% Rec= 39.13% F1= 22.64% FPR= 4.75%
  [combined  ] TP=  19 FP=  98 TN=1902 FN=  27 | Prec= 16.24% Rec= 41.30% F1= 23.31% FPR= 4.90%
Saved: D:\KERNAL PROTECT\privacyguard\results\eval_final_one_time_summary.json, D:\KERNAL PROTECT\privacyguard\results\eval_final_one_time_errors.csv
```

### 3. So sánh trước và sau Vòng cuối

| Giai đoạn | Tập kiểm thử ngoài phân bố | Recall | Precision | F1 | FPR (Tranco sạch) |
|---|---|---:|---:|---:|---:|
| **Trước Vòng cuối (`3033a4a`, chưa có Tranco train, `tau=0.65`)** | Tranco hạng chẵn (2.000) + OpenPhish sáng (149) | 59.73% | 28.80% | 38.86% | 11.00% (220/2000) |
| **Sau Vòng cuối (`5b8fbe6`, có 24k Tranco train, `tau=0.80`)** | Tranco hạng 100k+ (2.000) + OpenPhish tối mới (46) | 41.30% | 16.24% | 23.31% | **4.90% (98/2000)** |

- **Ghi nhận trung thực:** Tỷ lệ báo nhầm (FPR) trên tên miền sạch Tranco giảm hơn một nửa (`11.00% -> 4.90%`, giảm từ 220 xuống 98 ca/2.000 tên miền ngay cả trên dải hạng sâu `100k+` đa dạng và khó hơn). Đánh đổi là nâng ngưỡng lên `0.80` làm Recall trên 46 link OpenPhish mới giảm xuống `41.30%` và do mất cân bằng lớp mạnh (`46` lừa đảo / `2.000` sạch = 1:43,5) nên Precision trên tập này là `16.24%`. **Không chỉnh sửa gì sau khi xem kết quả này.**

---

## Việc 3: Đóng gói vào `dist_caitien/` (không ghi đè `dist/`)

### 1. Chạy toàn bộ `pytest -q` trước khi đóng gói
```powershell
$env:TEMP = "D:\pg_temp"; $env:TMP = "D:\pg_temp"; .\.venv\Scripts\python.exe -m pytest -q
```
```text
.......................F................................................ [ 54%]
............................................................             [100%]
FAILED tests/test_export_demo_evidence.py::TestExportDemoEvidence::test_manifest_metrics_match_authentic_benchmarks
>       assert counts["total_alerts"] == 10
E       assert 17 == 10
1 failed, 131 passed in 56.46s
```
- **Không có bất kỳ lỗi mới nào** (`131 passed`; 1 fail cũ duy nhất là do `data/privacyguard.db` cục bộ có 17 cảnh báo cũ từ trước nhánh này, đã chứng minh PASS 7/7 trên DB tạm sạch ở Phần A).

### 2. Lệnh đóng gói & thông số bản build trong `dist_caitien/`
- Bổ sung tham số `--dist-dir` cho `build.py` (không ghi đè `dist/`, đã xác nhận `dist\ANSV\ANSV.exe` nguyên vẹn).
- Lệnh chạy: `.\.venv\Scripts\python.exe build.py --dist-dir dist_caitien`
- **Ngày giờ build:** `2026-12-26 21:22:33`

| Ứng dụng | Đường dẫn | Dung lượng `.exe` | Dung lượng cả thư mục | SHA-256 của `.exe` |
|---|---|---:|---:|---|
| **App chính** | `dist_caitien\ANSV\ANSV.exe` | **31.58 MB** | **281.23 MB** | `3DB1A60E98867F9F8BE338CA174ABC8A1F5C030F172565A73604BFD491DE6FDA` |
| **Bảng kiểm thử** | `dist_caitien\ANSV_TestLab\ANSV_TestLab.exe` | **5.19 MB** | **60.16 MB** | `FCF2622A2AE402423EBA76504BF18C723869FBEDF9EA2738A2A7CDB694DDB4EE` |

- **Kiểm tra khớp trọng số mới trong bản build:**
  - `models/artifacts/phishing_dl_weights.npz`: `158C041EB5585AF5DCFE816C51E476310A2B3397992500861F9545D259E977B9`
  - `dist_caitien\ANSV\_internal\models\artifacts\phishing_dl_weights.npz`: `158C041EB5585AF5DCFE816C51E476310A2B3397992500861F9545D259E977B9` (`WEIGHTS_MATCH: True`).
- **Kiểm tra mở chạy cả 2 file `.exe`:**
  - `dist_caitien\ANSV_TestLab\ANSV_TestLab.exe`: mở thành công, tiêu đề cửa sổ `ANSV Test Lab — Bảng Kiểm Thử Bảo Mật` (`TESTLAB_RUNNING: True`).
  - `dist_caitien\ANSV\ANSV.exe`: mở thành công với quyền UAC Admin, tiêu đề cửa sổ `ANSV — An Ninh Số Việt` (`ANSV_RUNNING: True`).

---

## Hạn chế còn lại
1. **Dịch chuyển phân bố trên tên miền hạng sâu (Long-tail Tranco):** Dù trên tập `val_tranco` (hạng `6k–46k`) FPR đã đạt `2.62% <= 3%`, khi chuyển sang dải hạng sâu hơn (`100k+`) FPR tăng lên `4.90%` (`98/2000`), và việc đẩy ngưỡng AI lên `0.80` để kìm FPR làm Recall trên các link OpenPhish hoàn toàn mới còn `41.30%` (và chỉ có 46 link hoàn toàn mới tại thời điểm tải feed).
2. **Mô hình DL chưa được huấn luyện trên mã HTML thật (`trained_with_html = False`):** Cả PhishVN v3.1.1 và PhiUSIIL UCI 967 đều không chứa HTML thô; việc phát hiện trang giả mạo khi có HTML hiện dựa trên quy tắc DOM tường minh tách biệt ngoài mạng nơ-ron.
3. **Đo lưu lượng rò rỉ dữ liệu (`nbytes`) và theo dõi đọc tệp:** Hiện vẫn dựa trên `simulator/receiver.py` (cổng `8765`) và Sysmon Event 11 (`FileCreate`). Hướng nâng cấp bằng ETW (`Microsoft-Windows-Kernel-Network` và `Microsoft-Windows-Kernel-File`) đã được đề xuất chi tiết ở Phần D nhưng chưa lập trình.
4. **Kiểm tra hiện popup tương tác giữa 2 file `.exe`:** Trong môi trường tự động không có thao tác chuột trên giao diện UAC, hai file `.exe` đã được mở kiểm tra chạy ổn định và đúng tiêu đề cửa sổ, đồng thời toàn bộ luồng phát hiện cảnh báo bằng trọng số mới đã qua `131` bài test tự động; người dùng nên bấm trực tiếp nút Test 1/2 trên `dist_caitien\ANSV_TestLab\ANSV_TestLab.exe` khi mở `dist_caitien\ANSV\ANSV.exe` để quan sát trực quan popup nổi trên màn hình.
