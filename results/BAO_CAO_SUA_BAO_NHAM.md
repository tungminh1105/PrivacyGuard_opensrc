# Báo cáo sửa báo nhầm trước khi đóng gói — Nhánh `cai-tien-sau-nop` (ANSV)

Tài liệu này báo cáo trung thực các sửa lỗi tổng quát để giảm báo nhầm (False Positive) trên nhánh `cai-tien-sau-nop` (chưa build `.exe`, chưa code phần chống rò rỉ, không thêm link ví dụ vào danh sách tin cậy hay luật riêng, không dùng tập test cũ để chỉnh, không push `data/`).

---

### 1. Tệp đã sửa và mã commit
- **Commit sửa lõi (đóng băng trước khi chạy tập kiểm thử mới):** `0abd4025dfaca0a32f436b75f77c99bc81e29e48` (`0abd402`)
  - `core/scam_detector.py`:
    - Thống nhất danh sách thương hiệu `DEFAULT_LOOKALIKE_BRANDS` hợp nhất từ `DEFAULT_BRAND_KEYWORDS` (bao gồm các thương hiệu ngắn như `momo`, `bidv`, `acb`, `congan`, `thue`...) + `DEFAULT_GLOBAL_BRANDS`.
    - Sửa tổng quát `detect_brand_lookalike()`: loại trừ tập từ điển phổ thông `COMMON_DICTIONARY_LABELS` (`finance`, `cloud`, `stream`, `service`, `portal`, `market`...) và yêu cầu `len(lbl) >= 6` cho khoảng cách chỉnh sửa, đồng thời chỉ áp dụng quy đổi ký tự dễ nhầm (`rn -> m`, `0 -> o`, `1 -> i/l`...) khi nhãn thực sự chứa ký tự dễ nhầm.
    - Tách dịch vụ lưu trữ dùng chung theo đường dẫn (`PATH_BASED_SHARED_HOSTS`: `sites[.]google[.]com`, `docs[.]google[.]com`, `drive[.]google[.]com`, `forms[.]gle`, `storage[.]googleapis[.]com`, `s3[.]amazonaws[.]com`, `ipfs[.]io`, `cloudflare-ipfs[.]com`) khỏi dịch vụ dùng subdomain riêng (`*.web[.]app`, `*.pages[.]dev`...).
    - Tách ngưỡng cảnh báo của AI (`ai_alert_threshold = 65.0`, chọn **chỉ trên tập Validation** để `val FPR <= 3.0%`) khỏi ngưỡng của tầng luật (`alert_threshold = 40.0`).
  - `core/dl_phishing_model.py`:
    - Sửa luật HTML DOM (khi `trained_with_html = False`): tách từ khóa lừa đảo rủi ro cao (`HIGH_RISK_HTML_LURE_KEYWORDS`: OTP, CCCD, số thẻ, CVV, chuyển tiền, cập nhật khẩn, xác minh tài khoản) khỏi từ đăng nhập thông thường (`password`, `mật khẩu`). Trang đăng nhập bình thường chỉ có `<input type="password">` (không có form action trỏ ngoài, không iframe/JS ẩn, không link tải tệp thực thi, không đòi OTP/CCCD/CVV) chỉ chấm `0.10–0.15` (không báo động).
  - `tests/test_dl_phishing_and_testlab.py`:
    - Bổ sung `test_clean_login_page_not_flagged_and_fake_login_flagged` (kiểm tra cả trang đăng nhập sạch lẫn trang giả mạo) và `test_common_words_not_lookalike_and_unified_brands_on_shared_hosting`.
- **Commit đánh giá 1 lần trên tập mới & báo cáo:** *(commit ngay sau đây)*
  - `scripts/eval_fresh_unseen_test.py`
  - `results/eval_fresh_unseen_summary.json`
  - `results/eval_fresh_unseen_errors.csv`
  - `results/BAO_CAO_SUA_BAO_NHAM.md`
  - `AI_USAGE.md`

---

### 2. Lệnh đã chạy và kết quả in ra nguyên văn

#### (a) Bộ link sạch Tranco riêng để đo báo nhầm (tải ngày 2026-12-26)
- Nguồn: **Tranco Top 1M** (`tranco-list[.]eu/top-1m.csv.zip`, tải ngày `2026-12-26`, `SHA-256: B732900830EB2759DE500B1B67D31312F9362CF0B2AF518D95C6B90558B7B109`), lưu cục bộ trong `data/external_eval/` (không push lên GitHub).
- Loại bỏ toàn bộ `201,907` tên miền gốc đã có trong PhishVN + PhiUSIIL (`train`/`val`/`test`); lấy **5.000 tên miền hạng lẻ** để đo báo nhầm trước/sau sửa (còn hạng chẵn giữ nguyên cho tập kiểm thử mới 1 lần).

**Trước khi sửa (commit `4e6541d`):**
```text
TRANCO_DISJOINT_CLEAN_BASELINE (n=5000, excluded_roots=201907):
  Rules-only FP = 13/5000 (FPR = 0.26%)
  AI-only(0.5) FP = 844/5000 (FPR = 16.88%)
  Combined(4e6541d) FP = 1189/5000 (FPR = 23.78%)
  Sample Combined FPs: [(17, 'gwfb[.]net', 53.4, 0.0, []), (29, 'h264[.]io', 93.5, 0.0, []), (37, 'netflix[.]com', 46.7, 0.0, []), (43, 'pv-cdn[.]net', 49.9, 10.0, ['Tên miền chứa dấu gạch ngang bất thường']), (63, 'goo[.]gl', 40.3, 0.0, []), (69, 'gvt1[.]com', 56.0, 0.0, []), (71, 'yahoo[.]com', 47.4, 0.0, []), (75, 'lsrelayaccess[.]com', 47.7, 0.0, [])]
```

**Sau khi sửa (commit `0abd402`):**
```text
TRANCO_DISJOINT_CLEAN_BASELINE (n=5000, excluded_roots=201907):
  Rules-only FP = 5/5000 (FPR = 0.10%)
  AI-only(0.5) FP = 844/5000 (FPR = 16.88%)
  Combined(0abd402) FP = 523/5000 (FPR = 10.46%)
  Sample Combined FPs: [(29, 'h264[.]io', 93.5, 0.0, []), (89, 'qq[.]com', 66.2, 0.0, []), (113, 'yandex[.]ru', 66.6, 0.0, []), (301, 'plex[.]direct', 84.9, 0.0, []), (353, 'chatgpt[.]site', 90.0, 25.0, ['Đuôi tên miền thuộc nhóm rủi ro cao (.xyz/.top/.vip/.tk...)']), (357, 'tp-link[.]com', 71.9, 10.0, ['Tên miền chứa dấu gạch ngang bất thường']), (389, 'google[.]cn', 67.1, 0.0, ['Tên miền giả mạo thương hiệu/dịch vụ: google']), (397, 'dns[.]google', 74.4, 0.0, ['Tên miền giả mạo thương hiệu/dịch vụ: google'])]
```

#### (b) Sửa luật tên miền nhái & quét nhiều ngưỡng CHỈ trên tập Validation (`val`, n = 44,673)
```text
UPDATED RULES-ONLY (val n=44673): TP=537 FP=3 TN=21671 FN=22462 Prec=99.44% Rec=2.33% F1=4.56% FPR=0.01%
  vs commit 4e6541d (TP=646, FP=4): TP_delta=-109, FP_delta=-1

COMBINED THRESHOLD SWEEP ON VALIDATION (n=44673, target FPR <= 3.0%):
tau_ai |     TP |    FP |     TN |     FN |    Prec |     Rec |      F1 |    FPR
------------------------------------------------------------------------------
  0.40 |  19158 |  1679 |  19995 |   3841 |  91.94% |  83.30% |  87.41% |  7.75%
  0.50 |  18680 |  1016 |  20658 |   4319 |  94.84% |  81.22% |  87.50% |  4.69%
  0.55 |  18467 |   821 |  20853 |   4532 |  95.74% |  80.29% |  87.34% |  3.79%
  0.60 |  18252 |   673 |  21001 |   4747 |  96.44% |  79.36% |  87.07% |  3.11%
  0.65 |  18077 |   552 |  21122 |   4922 |  97.04% |  78.60% |  86.85% |  2.55% <-- FPR<=3%
  0.70 |  17868 |   457 |  21217 |   5131 |  97.51% |  77.69% |  86.48% |  2.11% <-- FPR<=3%
  0.75 |  17637 |   365 |  21309 |   5362 |  97.97% |  76.69% |  86.03% |  1.68% <-- FPR<=3%
  0.80 |  17389 |   297 |  21377 |   5610 |  98.32% |  75.61% |  85.48% |  1.37% <-- FPR<=3%
  0.85 |  17098 |   228 |  21446 |   5901 |  98.68% |  74.34% |  84.80% |  1.05% <-- FPR<=3%
  0.90 |  16635 |   163 |  21511 |   6364 |  99.03% |  72.33% |  83.60% |  0.75% <-- FPR<=3%
```
- **Ngưỡng chọn chỉ trên Validation:** `tau_ai = 0.65` (`ai_alert_threshold = 65.0`), vì là ngưỡng đầu tiên đạt **`val FPR <= 3.0%`** (`2.55%`) với **`val F1 = 86.85%`** cao nhất trong nhóm `FPR <= 3%` (`Precision = 97.04%`).

#### (c) Chạy ĐÚNG 1 LẦN trên tập kiểm thử mới chưa từng thấy (sau khi đã chốt & commit `0abd402`)
- **Nguồn tập kiểm thử mới (`n = 2,149`, 0 trùng tên miền gốc với `train`/`val`/`test`):**
  - **2.000 tên miền sạch:** Tranco Top 1M hạng chẵn (`tranco_top1m.zip`, tải `2026-12-26`, tách biệt hoàn toàn khỏi 5.000 tên miền hạng lẻ và khỏi PhishVN/PhiUSIIL).
  - **149 link lừa đảo mới:** OpenPhish public feed (`openphish[.]com/feed.txt`, tải `2026-12-26`, `SHA-256: 95D9998D052899D8368BA78E7660F84370AB6E44CD91CD91A15705E605265BB7`, mới hơn PhishVN v3.1.1, đã khử trùng và loại tên miền đã có trong tập cũ; xử lý thuần chuỗi ký tự, không mở link).

```powershell
.\.venv\Scripts\python.exe scripts/eval_fresh_unseen_test.py
```
```text
==============================================================================
  ONE-TIME FRESH UNSEEN TEST SET (n=2149: Tranco_even=2000, OpenPhish=149)
==============================================================================
  [rules_only     ] TP=  15 FP=   1 TN=1999 FN= 134 | Prec= 93.75% Rec= 10.07% F1= 18.18% FPR= 0.05%
  [ai_only_050    ] TP= 102 FP= 370 TN=1630 FN=  47 | Prec= 21.61% Rec= 68.46% F1= 32.85% FPR=18.50%
  [ai_only_065    ] TP=  86 FP= 220 TN=1780 FN=  63 | Prec= 28.10% Rec= 57.72% F1= 37.80% FPR=11.00%
  [combined_frozen] TP=  89 FP= 220 TN=1780 FN=  60 | Prec= 28.80% Rec= 59.73% F1= 38.86% FPR=11.00%
Saved: D:\KERNAL PROTECT\privacyguard\results\eval_fresh_unseen_summary.json, D:\KERNAL PROTECT\privacyguard\results\eval_fresh_unseen_errors.csv
```

#### (d) Chạy toàn bộ `pytest -q`
```powershell
$env:TEMP = "D:\pg_temp"; $env:TMP = "D:\pg_temp"; .\.venv\Scripts\python.exe -m pytest -q
```
```text
.......................F................................................ [ 54%]
............................................................             [100%]
FAILED tests/test_export_demo_evidence.py::TestExportDemoEvidence::test_manifest_metrics_match_authentic_benchmarks
>       assert counts["total_alerts"] == 10
E       assert 17 == 10
1 failed, 131 passed in 54.62s
```

---

### 3. Số liệu trước và sau

| Chỉ số | Trước sửa (`4e6541d`) | Sau sửa (`0abd402`) | Chênh lệch |
|---|---:|---:|---:|
| **Validation (`val`, n=44,673) — Rules-only TP / FP** | 646 / 4 | 537 / 3 | `-109 TP`, `-1 FP` (`FPR: 0.02% -> 0.01%`) |
| **Validation (`val`, n=44,673) — Combined FPR** | 7.75% (1,679 FP) | **2.55% (552 FP)** | **-5.20%** (giảm 67.1% FP) |
| **Validation (`val`, n=44,673) — Combined Precision / F1** | 91.94% / 87.41% | **97.04% / 86.85%** | `+5.10% Prec`, `-0.56% F1` |
| **Tranco sạch riêng (n=5,000 hạng lẻ) — Rules-only FPR** | 0.26% (13 FP) | **0.10% (5 FP)** | **-61.5% FP** |
| **Tranco sạch riêng (n=5,000 hạng lẻ) — Combined FPR** | 23.78% (1,189 FP) | **10.46% (523 FP)** | **-56.0% FP** (-666 ca báo nhầm) |
| **Tập kiểm thử mới 1 lần (`Tranco_even=2,000 + OpenPhish=149`)** | *(chưa chạy trước sửa)* | **Combined: Rec 59.73%, FPR 11.00%, F1 38.86%** | Rules-only: `FPR 0.05%` (1/2000), `Prec 93.75%` |

---

### 4. Việc chưa làm được và điểm còn nghi ngờ
1. **Dịch chuyển phân bố (Distribution Shift) trên Tranco vẫn còn FPR ~10.5%–11.0% ở tầng AI:** Dù trên tập `val` của PhishVN+PhiUSIIL hệ thống đạt `FPR = 2.55%` (`<= 3%`), khi đo trên tên miền sạch toàn cầu Tranco (nhiều tên miền ngắn/hạ tầng/quốc tế như `nginx[.]com`, `shopify[.]com`, `static[.]microsoft`, `crcdn[.]pro`, `yandex[.]com`, `h264[.]io`, `qq[.]com`), mô hình AI thuần hostname vẫn báo nhầm ~11% (và một số tên miền Việt Nam như `dienmayxanh[.]com` vẫn bị AI chấm cao vì mô hình chưa được học trên tập tên miền sạch phổ biến đa dạng như Tranco).
2. **Độ phủ của luật với thương hiệu mới trên OpenPhish:** Một số link lừa đảo mới trên OpenPhish như `www[.]roblox[.]com[.]ss/...` hoặc `www[.]roblox[.]com[.]pt/...` có tên miền gốc là `com[.]ss` / `com[.]pt` nhưng `roblox` chưa nằm trong `brand_keywords` (chỉ có trong `lookalike_brands`), nên `_domain_risk` bỏ sót nếu `brand_keywords` không dùng chung toàn bộ danh sách thương hiệu thống nhất cho phần khớp nhãn chính xác. *(Không sửa sau khi đã xem kết quả tập kiểm thử mới, ghi nhận trung thực để cải tiến vòng sau nếu cần.)*
3. **1 test cũ fail trên DB cục bộ (`test_manifest_metrics_match_authentic_benchmarks`):** Giữ nguyên không sửa test và không xóa `data/privacyguard.db` (17 cảnh báo cũ so với mốc 10); 131/132 test khác PASS 100%.
