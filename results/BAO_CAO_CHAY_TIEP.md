# Báo cáo chạy tiếp — Nhánh `cai-tien-sau-nop` (ANSV)

Tài liệu này ghi nhận trung thực toàn bộ quá trình cải tiến sau khi nộp dự án **ANSV (An Ninh Số Việt)** trên nhánh `cai-tien-sau-nop` (nhánh `main` giữ nguyên không chỉnh sửa, không viết lại lịch sử, không push thư mục `data/`, chưa build file `.exe`).

---

## Phần A: Sửa Việc 1 (Chọn mô hình theo Validation, cách ly HTML khỏi mạng nơ-ron, chạy lại test lỗi trên DB tạm sạch)

### 1. Tệp đã sửa và mã commit
- **Mã commit:** `92f7e5719f72b669937ebb000fc975e5527d125f` (`92f7e57`) — nối tiếp commit gốc Việc 1 `09f3e7c`.
- **Tệp đã sửa:**
  - `core/dl_phishing_model.py` (dòng 480–487): khi `self.trained_with_html` là `False`, sao chép `tab_vec` sang `nn_tab_vec` và gán bằng `0.0` toàn bộ 7 đặc trưng HTML (`nn_tab_vec[8:15]`: `has_html`, `url_title_match`, `has_pwd`, `kw_ratio`, `ext_form`, `hidden_iframe`, `dl_link`) trước khi gọi `self._forward_numpy(url_ids, nn_tab_vec)`. Việc đánh giá HTML (khi có) chạy tách biệt ngoài mạng nơ-ron ở dòng 496–508.
  - `scripts/train_phishing_dl.py` (dòng 511–559): khóa tiêu chí chọn mô hình có/không dùng `is_official_domain` **chỉ dựa trên `val_all["f1"]`**, in bảng Validation riêng và đo tốc độ trên `val`.
  - `tests/test_dl_phishing_and_testlab.py` (dòng 45–90): thêm `test_html_features_zeroed_before_nn_when_trained_without_html` kiểm chứng `tab_vec[8:15]` đi vào `_forward_numpy` toàn `0.0` và đầu ra mạng nơ-ron giống nhau từng bit dù có hay không có HTML.
  - `AI_USAGE.md`: cập nhật nhật ký sử dụng AI.

### 2. Lệnh đã chạy và kết quả in ra nguyên văn
```powershell
.\.venv\Scripts\python.exe -m pytest tests/test_dl_phishing_and_testlab.py -v --tb=short
```
```text
tests/test_dl_phishing_and_testlab.py::test_dl_phishing_model_distinguishes_url_and_webpage_and_benign PASSED [ 20%]
tests/test_dl_phishing_and_testlab.py::test_html_features_zeroed_before_nn_when_trained_without_html PASSED [ 40%]
tests/test_dl_phishing_and_testlab.py::test_scam_detector_analyze_url_returns_friendly_fields PASSED [ 60%]
tests/test_dl_phishing_and_testlab.py::test_desktop_app_light_mode_no_demo_buttons PASSED [ 80%]
tests/test_dl_phishing_and_testlab.py::test_test_panel_app_compiles_and_runs_fake_webpage_test PASSED [100%]
============================== 5 passed in 5.66s ==============================
```

Chạy lại `tests/test_export_demo_evidence.py` với DB tạm sạch (`D:\pg_temp\clean_canonical.db` có đúng 10 cảnh báo `#170–#179`, không sửa test, không đụng `data/privacyguard.db`):
```powershell
$env:PYTHONPATH = "D:\pg_temp"; .\.venv\Scripts\python.exe -m pytest -p clean_db_plugin tests/test_export_demo_evidence.py -v --tb=short
```
```text
tests/test_export_demo_evidence.py::TestExportDemoEvidence::test_export_creates_all_deliverables_in_temp_dir PASSED [ 14%]
tests/test_export_demo_evidence.py::TestExportDemoEvidence::test_manifest_metrics_match_authentic_benchmarks PASSED [ 28%]
tests/test_export_demo_evidence.py::TestExportDemoEvidence::test_manifest_sha256_hashes_match_disk_files PASSED [ 42%]
tests/test_export_demo_evidence.py::TestExportDemoEvidence::test_alerts_csv_content_and_sanitization PASSED [ 57%]
tests/test_export_demo_evidence.py::TestExportDemoEvidence::test_summaries_have_relative_db_path PASSED [ 71%]
tests/test_export_demo_evidence.py::TestExportDemoEvidence::test_no_file_in_out_dir_contains_kernal_or_file_uri PASSED [ 85%]
tests/test_export_demo_evidence.py::TestExportDemoEvidence::test_export_cli_execution PASSED [100%]
============================== 7 passed in 2.03s ==============================
local_db_alerts_untouched: 17
```

### 3. Số liệu trước và sau (Bảng Validation)
**So sánh trên tập Validation (`val_all`, n = 44,673 — nguồn: `results/real_dl_training_summary.json`):**

| Cấu hình | n (Val) | TP | FP | TN | FN | Accuracy | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **CÓ `is_official_domain`** | 44,673 | 18,460 | 856 | 20,818 | 4,539 | 87.92% | 95.57% | 80.26% | 87.25% | 3.95% |
| **KHÔNG `is_official_domain` (Được chọn)** | 44,673 | 18,675 | 1,016 | 20,658 | 4,324 | **88.05%** | 94.84% | **81.20%** | **87.49%** | 4.69% |

- **Lưu ý trung thực:** Tập `test` (`n = 34,940`) **đã được xem một lần ở bước trước** (commit `09f3e7c`) trước khi khóa tiêu chí chọn chỉ bằng tập `val` ở commit `92f7e57`.
- **Cách ly HTML:** Trước `92f7e57`, khi truyền HTML vào `predict()`, các ô `tab_vec[8:15]` vẫn đi qua `_forward_numpy` (nhân với trọng số chưa được huấn luyện trên HTML thật). Sau `92f7e57`, `nn_tab_vec[8:15]` bị khóa cứng bằng `0.0` trước mạng nơ-ron.

### 4. Việc chưa làm được và điểm còn nghi ngờ
- Cả hai bộ dữ liệu thật (PhishVN v3.1.1 và PhiUSIIL UCI 967) đều có `0` mẫu mã HTML gốc nên nhánh HTML của mạng nơ-ron chưa được huấn luyện trên HTML thật; phần chấm điểm trang giả khi có HTML hiện là quy tắc DOM tường minh nằm ngoài mạng nơ-ron.
- Khi bỏ `is_official_domain`, `val_f1` tăng (`87.25% -> 87.49%`) nhưng `val_fpr` cũng tăng nhẹ (`3.95% -> 4.69%`).

### 5. Giải thích dễ hiểu cho học sinh & 3 câu hỏi giám khảo
- **Sửa gì & vì sao:** (1) Thay bộ dữ liệu tự sinh bằng 2 bộ dữ liệu thật (~289 nghìn link thô) để số liệu trung thực, không bị "100% ảo". (2) Chuẩn hóa link về tên miền thuần vì dữ liệu thật có bẫy định dạng (100% trang sạch trong PhiUSIIL có `https://www.` và không có dấu `/`). (3) Khóa 7 ô HTML bằng số `0` trước khi vào mạng nơ-ron vì mạng chưa từng học HTML thật, tránh việc trọng số ngẫu nhiên làm nhiễu kết quả.
- **3 câu giám khảo có thể hỏi:**
  1. *Tại sao độ chính xác giảm từ 100% xuống ~85% sau khi sửa?* — Vì 100% trước đây đo trên 2.900 mẫu tự sinh quá đơn giản; ~85% là kết quả thật trên 34.940 tên miền chưa từng thấy (0 trùng tên miền gốc) lấy từ PhishVN và PhiUSIIL.
  2. *Tại sao phải đặt 7 đặc trưng HTML về 0 trước khi vào mạng nơ-ron?* — Vì dữ liệu huấn luyện không có HTML thô (`trained_with_html=False`). Nếu lúc chạy thật đưa số khác 0 vào 7 ô đó, chúng sẽ nhân với các trọng số chưa được học và làm sai lệch dự đoán.
  3. *Làm sao chắc chắn không bị rò rỉ dữ liệu giữa tập huấn luyện và tập kiểm thử?* — Chúng em tách theo tên miền gốc (`root domain`) và kiểm tra bằng lệnh tự động đảm bảo giao giữa `train`, `val`, `test` bằng đúng `0`.

---

## Phần B: Bắt tên miền nhái & trang giả trên dịch vụ lưu trữ chung

### 1. Tệp đã sửa và mã commit
- **Mã commit:** `3383e219dc1faf67681d335e3c740d75869eb109` (`3383e21`)
- **Tệp đã sửa:**
  - `core/scam_detector.py`:
    - Thêm cơ chế tổng quát `detect_brand_lookalike()`: chuẩn hóa ký tự dễ nhìn nhầm (`rn -> m`, `vv -> w`, `cl -> d`, `ii -> u`, `0/1/3/4/5/7/8/@ -> o/l/i/e/a/s/t/b/a`) kết hợp khoảng cách chỉnh sửa Damerau-Levenshtein (`ed <= 1` với thương hiệu 6–8 ký tự, `ed <= 2` với thương hiệu >= 9 ký tự). **Không viết luật riêng cho bất kỳ link cụ thể nào.**
    - Thêm cơ chế tổng quát `_shared_hosting_risk()` cho các nền tảng lưu trữ chung (`sites[.]google[.]com`, `docs[.]google[.]com`, `github[.]io`, `pages[.]dev`, `vercel[.]app`, `netlify[.]app`, `web[.]app`, `firebaseapp[.]com`, `blogspot[.]com`, `wixsite[.]com`...): không miễn trừ theo tên miền cha (`google[.]com`), mà phân tích phần người dùng tự đặt (subdomain phụ + đường dẫn/query) kết hợp HTML DOM nếu có.
    - Sửa `analyze_url()` và `_suspicious_domains()` để trên nền tảng lưu trữ chung, không lấy điểm AI chỉ nhìn hostname (vì hostname giống hệt nhau giữa trang sạch và trang giả) mà dùng điểm phân tích đường dẫn/subdomain + HTML DOM.
  - `tests/test_scam_detector.py`: thêm `test_brand_lookalike_and_shared_hosting_detection` kiểm tra tên miền nhái, trang giả trên dịch vụ lưu trữ chung và trang sạch trên dịch vụ lưu trữ chung (không báo nhầm).

### 2. Lệnh đã chạy và kết quả in ra nguyên văn
Thử nghiệm tinh chỉnh ngưỡng **CHỈ trên tập Validation (`val`, n = 44,673 — KHÔNG đụng tập `test`)**:
```text
BASELINE RULES-ONLY (val n=44673): TP=106 FP=2 TN=21672 FN=22893 Prec=98.15% Rec=0.46% FPR=0.01%
[min_bl=6 max_dl=1 sh=strict] TP=275 (+171) FP=4 (+2) Prec=98.57% Rec=1.20% F1=2.36% FPR=0.02%
[min_bl=6 max_dl=1 sh=brand_only] TP=629 (+523) FP=4 (+2) Prec=99.37% Rec=2.73% F1=5.32% FPR=0.02%
  Sample +TP: [('anbinh-finance[.]club', 45.0), ('anbinh-finance[.]com', 45.0), ('anbinh-finance[.]store', 45.0)]
  Sample +FP: [('hxxps://www[.]paypay-sec[.]co[.]jp', 45.0), ('hxxps://www[.]finance[.]gov[.]pk', 45.0)]
[min_bl=6 max_dl=2 sh=strict] TP=292 (+188) FP=4 (+2) Prec=98.65% Rec=1.27% F1=2.51% FPR=0.02%
[min_bl=6 max_dl=2 sh=brand_only] TP=646 (+540) FP=4 (+2) Prec=99.38% Rec=2.81% F1=5.46% FPR=0.02%
[min_bl=7 max_dl=1 sh=strict] TP=238 (+134) FP=3 (+1) Prec=98.76% Rec=1.03% F1=2.05% FPR=0.01%
[min_bl=7 max_dl=1 sh=brand_only] TP=592 (+486) FP=3 (+1) Prec=99.50% Rec=2.57% F1=5.02% FPR=0.01%
[min_bl=7 max_dl=2 sh=strict] TP=255 (+151) FP=3 (+1) Prec=98.84% Rec=1.11% F1=2.19% FPR=0.01%
[min_bl=7 max_dl=2 sh=brand_only] TP=609 (+503) FP=3 (+1) Prec=99.51% Rec=2.65% F1=5.16% FPR=0.01%
```
Chọn cấu hình `[min_bl=6, max_dl=2, sh=brand_only]` chỉ theo Validation (đạt `val F1 = 5.46%` cao nhất, `FPR = 0.02%`).

Kiểm thử `tests/test_scam_detector.py`:
```text
============================== 9 passed in 4.33s ==============================
```

### 3. Số liệu trước và sau trên Validation (`val`, n = 44,673)

| Tầng luật (`Rules-only`) | TP | Bắt thêm (+TP) | FP | Báo nhầm thêm (+FP) | Precision | Recall | F1 | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Trước (Baseline)** | 106 | — | 2 | — | 98.15% | 0.46% | 0.92% | 0.01% |
| **Sau (Lookalike + Shared Hosting)** | **646** | **+540** | **4** | **+2** | **99.38%** | **2.81%** | **5.46%** | **0.02%** |

### 4. Việc chưa làm được và điểm còn nghi ngờ
- Hai ca báo nhầm thêm trên tập validation là `paypay-sec[.]co[.]jp` (giống `paypal`, `ed=1`) và `finance[.]gov[.]pk` (giống `binance`, `ed=1`). Đây là giới hạn tự nhiên của khoảng cách ký tự với thương hiệu dài 6–7 chữ.
- Nếu kẻ lừa đảo dựng trang trên `sites[.]google[.]com/view/abc123` với đường dẫn hoàn toàn ngẫu nhiên (không chứa tên thương hiệu hay từ khóa dẫn dụ), tầng URL sẽ không bắt được mà phải dựa vào việc phân tích HTML DOM khi người dùng mở trang.

### 5. Giải thích dễ hiểu cho học sinh & 3 câu hỏi giám khảo
- **Sửa gì & vì sao:** Kẻ gian thường dùng 2 mẹo: (1) viết sai 1–2 chữ cái hoặc ghép `rn` trông như chữ `m` (`vietcornbank[.]com`) để đánh lừa mắt người; (2) tạo trang giả miễn phí trên dịch vụ uy tín như Google Sites (`sites[.]google[.]com/...`) để qua mặt bộ lọc tên miền. Em thêm thuật toán quy đổi chữ dễ nhầm + đo khoảng cách chỉnh sửa tổng quát, và tách riêng nhóm dịch vụ lưu trữ chung để soi phần đường dẫn phía sau mà không báo nhầm trang học tập bình thường.
- **3 câu giám khảo có thể hỏi:**
  1. *Em có viết luật riêng cho ví dụ `vietcornbank` không?* — Không ạ. Thuật toán quy đổi tổng quát cặp chữ dễ nhầm (`rn -> m`, `0 -> o`, `1 -> i/l`...) và đo khoảng cách Damerau-Levenshtein với danh sách thương hiệu chung, nên tự bắt được cả các biến thể chưa từng gặp.
  2. *Nếu học sinh mở bài tập trên `sites[.]google[.]com` thì có bị báo nhầm không?* — Không ạ. Trên dịch vụ lưu trữ chung, phần mềm không dùng điểm AI theo tên miền mà kiểm tra phần đường dẫn/tên miền phụ có giả mạo thương hiệu hay chứa form mật khẩu/OTP bất thường hay không.
  3. *Tại sao Precision của tầng luật rất cao (99.38%) nhưng Recall chỉ 2.81%?* — Vì luật chỉ bắt các mẫu giả mạo thương hiệu rõ ràng nên rất ít báo nhầm; các trang lừa đảo dùng tên miền lạ ngẫu nhiên cần đến mô hình AI ở bước kết hợp.

---

## Phần C: Đánh giá 3 seed trên tập test đã chốt (KHÔNG sửa gì sau khi xem kết quả)

### 1. Tệp đã tạo và mã commit
- **Mã commit:** `6edb576d7976ae618680d71908ad3970db04d9b6` (`6edb576`)
- **Tệp đã tạo (tái lập được 100%):**
  - `scripts/eval_phishing_benchmark.py`
  - `results/eval_3seed_metrics.csv`
  - `results/eval_3seed_summary.json`
  - `results/eval_20_errors.csv`

### 2. Lệnh đã chạy và kết quả in ra nguyên văn
```powershell
.\.venv\Scripts\python.exe scripts/eval_phishing_benchmark.py --seeds 42 100 2026 --epochs 8
```
```text
==============================================================================
  FROZEN TEST SET 3-SEED BENCHMARK (seeds=[42, 100, 2026], n=34940)
==============================================================================

[RULES_ONLY]
  all      (n=34940): TP=213.0±0.0 FP=10.0±0.0 TN=23741.0±0.0 FN=10976.0±0.0 | Prec=95.52±0.00% Rec=1.90±0.00% F1=3.73±0.00% FPR=0.04±0.00%
  phishvn  (n= 6600): TP=71.0±0.0 FP=4.0±0.0 TN=3802.0±0.0 FN=2723.0±0.0 | Prec=94.67±0.00% Rec=2.54±0.00% F1=4.95±0.00% FPR=0.11±0.00%
  phiusiil (n=28340): TP=142.0±0.0 FP=6.0±0.0 TN=19939.0±0.0 FN=8253.0±0.0 | Prec=95.95±0.00% Rec=1.69±0.00% F1=3.32±0.00% FPR=0.03±0.00%

[AI_ONLY]
  all      (n=34940): TP=6990.0±104.0 FP=1082.7±70.6 TN=22668.3±70.6 FN=4199.0±104.0 | Prec=86.60±0.61% Rec=62.47±0.93% F1=72.58±0.48% FPR=4.56±0.30%
  phishvn  (n= 6600): TP=2167.3±61.6 FP=223.3±23.4 TN=3582.7±23.4 FN=626.7±61.6 | Prec=90.64±1.11% Rec=77.57±2.20% F1=83.59±1.71% FPR=5.87±0.61%
  phiusiil (n=28340): TP=4822.7±69.6 FP=859.3±67.4 TN=19085.7±67.4 FN=3572.3±69.6 | Prec=84.90±0.83% Rec=57.45±0.83% F1=68.52±0.37% FPR=4.31±0.34%

[COMBINED]
  all      (n=34940): TP=7355.7±123.3 FP=1750.3±163.1 TN=22000.7±163.1 FN=3833.3±123.3 | Prec=80.82±1.17% Rec=65.74±1.10% F1=72.48±0.21% FPR=7.37±0.68%
  phishvn  (n= 6600): TP=2294.0±56.0 FP=276.3±10.6 TN=3529.7±10.6 FN=500.0±56.0 | Prec=89.25±0.14% Rec=82.11±2.01% F1=85.51±1.03% FPR=7.26±0.28%
  phiusiil (n=28340): TP=5061.7±77.3 FP=1474.0±153.5 TN=18471.0±153.5 FN=3333.3±77.3 | Prec=77.50±1.54% Rec=60.29±0.92% F1=67.80±0.30% FPR=7.39±0.77%
```

### 3. Bảng tổng hợp so sánh (3 seed: `42, 100, 2026`, trung bình ± độ lệch chuẩn)

| Phương pháp | Tập kiểm thử | n | TP | FP | TN | FN | Precision | Recall | F1 | FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Chỉ luật** | ALL | 34,940 | 213.0 ± 0.0 | 10.0 ± 0.0 | 23,741.0 ± 0.0 | 10,976.0 ± 0.0 | 95.52% | 1.90% | 3.73% | 0.04% |
| **Chỉ AI (ngưỡng 0.50)** | ALL | 34,940 | 6,990.0 ± 104.0 | 1,082.7 ± 70.6 | 22,668.3 ± 70.6 | 4,199.0 ± 104.0 | 86.60 ± 0.61% | 62.47 ± 0.93% | **72.58 ± 0.48%** | 4.56 ± 0.30% |
| **Kết hợp (ngưỡng app 40/100)** | ALL | 34,940 | 7,355.7 ± 123.3 | 1,750.3 ± 163.1 | 22,000.7 ± 163.1 | 3,833.3 ± 123.3 | 80.82 ± 1.17% | **65.74 ± 1.10%** | 72.48 ± 0.21% | 7.37 ± 0.68% |
| **Chỉ luật** | PhishVN | 6,600 | 71.0 ± 0.0 | 4.0 ± 0.0 | 3,802.0 ± 0.0 | 2,723.0 ± 0.0 | 94.67% | 2.54% | 4.95% | 0.11% |
| **Chỉ AI** | PhishVN | 6,600 | 2,167.3 ± 61.6 | 223.3 ± 23.4 | 3,582.7 ± 23.4 | 626.7 ± 61.6 | 90.64 ± 1.11% | 77.57 ± 2.20% | 83.59 ± 1.71% | 5.87 ± 0.61% |
| **Kết hợp** | PhishVN | 6,600 | 2,294.0 ± 56.0 | 276.3 ± 10.6 | 3,529.7 ± 10.6 | 500.0 ± 56.0 | 89.25 ± 0.14% | **82.11 ± 2.01%** | **85.51 ± 1.03%** | 7.26 ± 0.28% |
| **Chỉ luật** | PhiUSIIL | 28,340 | 142.0 ± 0.0 | 6.0 ± 0.0 | 19,939.0 ± 0.0 | 8,253.0 ± 0.0 | 95.95% | 1.69% | 3.32% | 0.03% |
| **Chỉ AI** | PhiUSIIL | 28,340 | 4,822.7 ± 69.6 | 859.3 ± 67.4 | 19,085.7 ± 67.4 | 3,572.3 ± 69.6 | 84.90 ± 0.83% | 57.45 ± 0.83% | **68.52 ± 0.37%** | 4.31 ± 0.34% |
| **Kết hợp** | PhiUSIIL | 28,340 | 5,061.7 ± 77.3 | 1,474.0 ± 153.5 | 18,471.0 ± 153.5 | 3,333.3 ± 77.3 | 77.50 ± 1.54% | **60.29 ± 0.92%** | 67.80 ± 0.30% | 7.39 ± 0.77% |

### 4. 20 ví dụ sai (từ `results/eval_20_errors.csv`, seed 42, chế độ Kết hợp — đã vô hiệu hóa link)

| STT | Loại lỗi | Tập | Nhãn thật | AI prob | Điểm luật | Điểm tổng | URL (vô hiệu hóa) |
|---:|---|---|---:|---:|---:|---:|---|
| 1 | FP | phishvn | 0 | 0.7484 | 0.0 | 74.8 | `bvnamlienchieu[.]com` |
| 2 | FP | phishvn | 0 | 0.7271 | 0.0 | 72.7 | `mathadong[.]com` |
| 3 | FP | phishvn | 0 | 0.7541 | 0.0 | 75.4 | `benhvien304[.]com[.]vn` |
| 4 | FP | phishvn | 0 | 0.4029 | 0.0 | 40.3 | `znotkcn[.]com` |
| 5 | FP | phishvn | 0 | 0.7548 | 0.0 | 75.5 | `thuvienbinhthuan[.]com[.]vn` |
| 6 | FP | phishvn | 0 | 0.7696 | 0.0 | 77.0 | `benhviendalieuthanhhoa[.]com` |
| 7 | FP | phishvn | 0 | 0.5283 | 0.0 | 52.8 | `thanhtrangcosmetic[.]com` |
| 8 | FP | phishvn | 0 | 0.5527 | 0.0 | 55.3 | `saco[.]asia` |
| 9 | FP | phishvn | 0 | 0.4369 | 0.0 | 43.7 | `shophoanhy[.]com` |
| 10 | FP | phishvn | 0 | 0.5374 | 0.0 | 53.7 | `baoholaodongtot[.]com` |
| 11 | FN | phishvn | 1 | 0.2429 | 0.0 | 24.3 | `youtubercash[.]com` |
| 12 | FN | phishvn | 1 | 0.1884 | 0.0 | 18.8 | `doitacchienluoc[.]com` |
| 13 | FN | phishvn | 1 | 0.3790 | 0.0 | 37.9 | `amazou2[.]com` |
| 14 | FN | phishvn | 1 | 0.2586 | 0.0 | 25.9 | `hcmphattrien[.]com` |
| 15 | FN | phishvn | 1 | 0.2029 | 0.0 | 20.3 | `vingroupfund[.]com` |
| 16 | FN | phishvn | 1 | 0.3883 | 0.0 | 38.8 | `armoniaz[.]com[.]co` |
| 17 | FN | phishvn | 1 | 0.2843 | 0.0 | 28.4 | `muathecaore[.]net` |
| 18 | FN | phishvn | 1 | 0.1736 | 10.0 | 17.4 | `my-renewal-log[.]com` |
| 19 | FN | phishvn | 1 | 0.1608 | 0.0 | 16.1 | `phattrienansinh[.]com` |
| 20 | FN | phishvn | 1 | 0.2189 | 10.0 | 21.9 | `marketing-oder[.]com` |

### 5. Điểm còn nghi ngờ & việc chưa làm được (KHÔNG sửa sau khi thấy tập test)
- **Phát hiện quan trọng từ thực nghiệm:** Ở chế độ Kết hợp (`COMBINED`), F1 trên PhishVN tăng rõ (`83.59% -> 85.51%`), nhưng trên tập tổng FPR lại tăng từ `4.56%` (Chỉ AI) lên `7.37%` (Kết hợp). Nguyên nhân trực tiếp là ngưỡng cảnh báo trong `ScamDetector` đang là `alert_threshold = 40.0` (tức `ai_prob >= 0.40`, thấp hơn ngưỡng `0.50` của Chỉ AI — thấy rõ ở FP #4 `ai_prob=0.4029` và FP #9 `ai_prob=0.4369`). Theo đúng quy tắc khoa học, **chúng tôi không quay lại sửa ngưỡng sau khi đã xem tập test**, mà ghi nhận trung thực để cải tiến ở chu kỳ sau (khi tách ngưỡng cảnh báo trung bình/cao riêng trên tập validation mới).
- Các trang bệnh viện/thư viện Việt Nam ghép nhiều từ tiếng Việt không dấu (ví dụ `benhvien304[.]com[.]vn`, `thuvienbinhthuan[.]com[.]vn`) dễ bị CNN thuần hostname nhầm sang tên miền lừa đảo Việt Nam. Ngược lại, các trang lừa đảo đặt tên như doanh nghiệp thông thường (`doitacchienluoc[.]com`, `phattrienansinh[.]com`) khó phân biệt nếu không đọc nội dung trang HTML.

### 6. Giải thích dễ hiểu cho học sinh & 3 câu hỏi giám khảo
- **Làm gì & vì sao:** Em khóa chặt toàn bộ code rồi mới mang đi thi trên tập kiểm thử 34.940 link chưa từng thấy, chạy lặp lại 3 lần với 3 hạt giống ngẫu nhiên khác nhau để biết độ ổn định (± độ lệch chuẩn), đồng thời in ra 20 ca làm sai để thấy rõ điểm yếu thật.
- **3 câu giám khảo có thể hỏi:**
  1. *Tại sao Kết hợp lại có tỷ lệ báo nhầm (FPR 7.37%) cao hơn Chỉ AI (4.56%)?* — Vì trong app hiện tại ngưỡng báo mức "Trung bình" là 40/100 (tương đương xác suất 0.40), thấp hơn mức 0.50 của Chỉ AI nên bắt thêm được link giả nhưng cũng báo nhầm thêm một số trang ở vùng 40–50 điểm. Chúng em giữ nguyên số liệu thật chứ không sửa code theo tập test.
  2. *Tại sao chạy 3 seed?* — Để chứng minh kết quả không phải do ăn may một lần khởi tạo trọng số ngẫu nhiên; độ lệch chuẩn F1 rất nhỏ (±0.21% đến ±0.48%) cho thấy mô hình ổn định.
  3. *Nhìn vào 20 ví dụ sai, hướng khắc phục tiếp theo là gì?* — Nâng ngưỡng cảnh báo AI (chọn trên tập validation) để giảm báo nhầm vùng 40–50 điểm, và bổ sung dữ liệu HTML thật của các trang sạch/giả tại Việt Nam để phân biệt trang bệnh viện/doanh nghiệp thật với trang lừa đảo.

---

## Phần D: Đề xuất chống rò rỉ dữ liệu trên Windows (CHỈ ĐỀ XUẤT — KHÔNG CODE)

### 1. Hiện trạng & giới hạn của bản hiện tại
- **Về đo dung lượng gửi ra mạng (`nbytes`):** Hiện tại `nbytes` trong `core/guard_service.py` lấy từ bảng `receiver_logs` do `simulator/receiver.py` (máy chủ cục bộ cổng `8765`) ghi lại. Sysmon Event ID 3 (`NetworkConnect`) **không cung cấp số byte truyền tải**, nên khi tiến trình gửi dữ liệu ra máy chủ thật trên Internet, hệ thống không có `nbytes` thật.
- **Về cổng tệp nhạy cảm (`sensitive_files`):** Hiện tại dựa vào Sysmon Event ID 11 (`FileCreate`), tức chỉ ghi nhận khi tiến trình **tạo hoặc ghi đè tệp**, chưa ghi nhận khi phần mềm gián điệp **chỉ mở đọc** tệp nhạy cảm có sẵn rồi gửi ra ngoài.

### 2. Đề xuất đo dữ liệu gửi ra máy chủ thật trên Windows (`nbytes`)

| Phương án | Cách hoạt động | Quyền cần có | Độ khó | Hạn chế chính |
|---|---|---|---|---|
| **1. ETW `Microsoft-Windows-Kernel-Network` (Khuyến nghị)** | Đăng ký phiên ETW lắng nghe sự kiện `TcpIp/Send`, `TcpIp/SendIPV6`, `UdpIp/Send` (có sẵn `PID`, `daddr`, `dport`, `size` bằng byte) rồi gộp theo cửa sổ 2–5 giây theo `(PID, dest_ip, dest_port)` ghi vào SQLite. | Administrator (và `SeSystemProfilePrivilege` có sẵn với Admin) | Trung bình | Lượng sự kiện lớn khi xem video/tải file nên cần tổng hợp trong bộ nhớ trước khi ghi DB; với HTTPS chỉ thấy tổng byte đã mã hóa, không thấy nội dung gói tin. |
| **2. Windows TCP Extended Statistics (`GetPerTcpConnectionEStats`)** | Bật cờ `TcpConnectionEstatsData` trên các kết nối TCP đang hoạt động từ `GetExtendedTcpTable` và đọc `DataBytesOut` định kỳ (0.5–1 giây). | Administrator | Trung bình | Bỏ sót kết nối ngắn mở-gửi-đóng giữa 2 nhịp poll; không đo được UDP (QUIC/HTTP3). |
| **3. WinDivert / WFP Callout Driver** | Bắt gói mạng ở tầng kernel qua driver WinDivert (đã ký số), cộng dồn byte rồi ánh xạ `(src_port -> PID)` qua `GetExtendedTcpTable`. | Administrator + nạp driver bên thứ 3 | Trung bình–Cao | Dễ bị antivirus/EDR cảnh báo là công cụ chặn gói mạng; ánh xạ PID có thể trễ với kết nối ngắn. |

### 3. Đề xuất nhận biết hành vi đọc tệp nhạy cảm trên Windows

| Phương án | Cách hoạt động | Quyền cần có | Độ khó | Hạn chế chính |
|---|---|---|---|---|
| **1. ETW `Microsoft-Windows-Kernel-File` (Khuyến nghị)** | Lắng nghe sự kiện `Create` (lọc `DesiredAccess` có `FILE_READ_DATA`/`GENERIC_READ`) và `Read`, đối chiếu bảng ánh xạ `FileObject -> đường dẫn` và lọc ngay các thư mục nhạy cảm (`Documents`, `Desktop`, `.ssh`, hồ sơ trình duyệt). | Administrator | Trung bình–Cao | Mật độ sự kiện rất cao (hàng chục nghìn/giây), cần lọc sớm theo tiền tố thư mục và bỏ qua tiến trình hệ thống (`explorer.exe`, `MsMpEng.exe`, `SearchIndexer.exe`); một số sự kiện `Read` trên tệp mở sẵn trước khi bật app cần `FileRundown` để lấy tên tệp. |
| **2. Windows Security Audit Event 4663 + SACL** | Bật `Audit File System` (`auditpol`) và gắn SACL theo dõi quyền `ReadData` lên các thư mục nhạy cảm của người dùng, đọc log từ kênh `Security`. | Administrator (`SeSecurityPrivilege`) | Thấp–Trung bình | Phải sửa thuộc tính bảo mật (SACL) trên thư mục thật của người dùng; nếu người dùng gỡ phần mềm đột ngột có thể để sót SACL và làm đầy Windows Security Event Log. |
| **3. File System Minifilter Driver (Kernel)** | Viết driver lọc ở tầng nhân Windows (`IRP_MJ_READ`) giống phần mềm diệt virus thương mại. | Administrator + chứng chỉ ký số EV + WHQL của Microsoft | Rất cao (C/C++ kernel) | Chi phí chứng chỉ lớn, rủi ro màn hình xanh (BSOD) nếu có lỗi; **vượt ngoài phạm vi dự án học sinh**, nên ghi nhận là giới hạn hiện tại và hướng phát triển dài hạn. |

### 4. Giải thích dễ hiểu cho học sinh & 3 câu hỏi giám khảo
- **Giải thích:** Hiện tại phần chống rò rỉ dữ liệu mới đo chính xác số byte trong phòng thí nghiệm (qua máy chủ giả lập cổng `8765`) và mới bắt được hành vi tạo tệp (Sysmon Event 11). Để chạy với máy chủ thật trên Windows mà không cần viết driver kernel nguy hiểm, cách tốt nhất là dùng **ETW (Event Tracing for Windows)** — cơ chế ghi nhật ký sẵn có của nhân Windows — cho cả mạng (`Kernel-Network`) và đọc tệp (`Kernel-File`).
- **3 câu giám khảo có thể hỏi:**
  1. *Tại sao không dùng luôn Sysmon để đo số byte gửi ra mạng?* — Vì Sysmon Event 3 chỉ ghi nhận "tiến trình A kết nối tới IP B cổng C" chứ không ghi dung lượng byte truyền tải.
  2. *Tại sao không đọc nội dung gói HTTPS để xem có chứa mật khẩu hay không?* — Vì HTTPS đã mã hóa đầu-cuối; giải mã sẽ đòi hỏi cài chứng chỉ MITM gây rủi ro bảo mật nghiêm trọng. ETW chỉ cần đo kích thước dữ liệu gửi đi kết hợp hành vi đọc tệp nhạy cảm là đủ phát hiện bất thường mà vẫn tôn trọng quyền riêng tư.
  3. *Nhược điểm lớn nhất của ETW `Kernel-File` là gì?* — Số lượng sự kiện đọc tệp trên Windows rất lớn (kể cả từ Windows Defender và trình duyệt), nên phải lọc sớm ngay theo danh sách thư mục nhạy cảm và loại trừ các tiến trình hệ thống hợp pháp để không tốn CPU.

---

## Phần Kết thúc: Kiểm thử toàn hệ thống & trạng thái nhánh

### 1. Kết quả chạy toàn bộ `pytest -q` (nguyên văn)
```powershell
$env:TEMP = "D:\pg_temp"; $env:TMP = "D:\pg_temp"; .\.venv\Scripts\python.exe -m pytest -q
```
```text
.....................F.................................................. [ 55%]
..........................................................               [100%]
FAILED tests/test_export_demo_evidence.py::TestExportDemoEvidence::test_manifest_metrics_match_authentic_benchmarks
>       assert counts["total_alerts"] == 10
E       assert 17 == 10
1 failed, 129 passed in 53.06s
```
- `129/130` test PASS ngay trên môi trường hiện tại; test duy nhất fail (`test_manifest_metrics_match_authentic_benchmarks`) là do `data/privacyguard.db` cục bộ có 17 cảnh báo từ các lần chạy thử app trước khi tạo nhánh này (không do các commit trên nhánh này ghi vào), và khi chạy lại với DB tạm sạch 10 cảnh báo (Phần A) thì **7/7 test trong tệp đó PASS 100%**.

### 2. Kiểm tra tuân thủ quy tắc
- Nhánh làm việc: `cai-tien-sau-nop` (nhánh `main` giữ nguyên không đổi).
- Thư mục `data/`: `git ls-files data/` trống (không push `data/`, không xóa `data/privacyguard.db`).
- Chưa build file `.exe` (chờ duyệt trước khi sang Việc 6).
- Nhật ký AI: đã cập nhật đầy đủ trong `AI_USAGE.md`.
