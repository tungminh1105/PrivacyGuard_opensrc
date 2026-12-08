# HỒ SƠ KỸ THUẬT & SỐ LIỆU GỐC DỰ ÁN ANSV (AN NINH SỐ VIỆT)

> Tài liệu trích xuất trực tiếp từ mã nguồn và đo đạc thực nghiệm read-only phục vụ lập **Báo cáo kết quả thực hiện dự án kỹ thuật (Phụ lục IIIa)**, **Báo cáo tóm tắt (Phụ lục IIIb)**, **Dữ liệu gốc (Phụ lục V)** và **Khai báo công cụ số/AI (Phụ lục VI)** theo Thông tư 84/2026/TT-BGDĐT.

---

## MỤC 1 — THÔNG SỐ KIẾN TRÚC & QUY MÔ NGUYÊN MẪU

### 1.1. Quy mô mã nguồn theo phân hệ (đo trực tiếp từ các tệp `.py`)

| Phân hệ | Vai trò chính | Số tệp `.py` | Tổng dòng | Dòng lệnh thực tế (bỏ trống & comment) |
|---|---|---:|---:|---:|
| `core/` | Cảm biến thời gian thực, mô hình DL NumPy, bộ chấm điểm hành vi, lưu trữ SQLite | 11 | 5,450 | 4,607 |
| `collector/` | Thu thập Windows Sysmon (Event 1, 3, 5, 11, 22) & phân tích ADS `Zone.Identifier` | 2 | 1,174 | 1,009 |
| `ui/` | Giao diện Desktop Light Mode (`tkinter` + `ttk.Treeview`), System Tray, Test Lab | 6 | 4,093 | 3,577 |
| `scripts/` | Huấn luyện mô hình Học sâu, cấu hình Sysmon tự động, xuất báo cáo | 11 | 3,547 | 2,916 |
| `models/` | Bộ phát hiện rò rỉ dữ liệu dựa trên luật nhân quả & baseline đối chứng | 5 | 454 | 345 |
| `simulator/` | Bộ tạo tài liệu giả lập & TCP Receiver an toàn phục vụ kiểm thử | 6 | 1,301 | 1,077 |
| `eval/` | Kịch bản đánh giá hiệu năng & đo lường chi phí tài nguyên | 6 | 1,561 | 1,274 |
| `tests/` | Bộ kiểm thử tự động `pytest` (19 tệp test, 128 ca kiểm thử) | 20 | 4,669 | 3,704 |
| `(root)` | Điểm vào `cli.py`, `build.py` và các tiện ích gốc | 4 | 1,205 | 974 |
| **Tổng cộng** | **Toàn dự án** | **71** | **23,454** | **19,483** |

*(Ngoài ra có `privacyguard.spec`, `test_panel.spec`, `config.yaml`, `collector/sysmonconfig.xml`, `Start_ANSV.bat`, `scripts/setup_sysmon.ps1`.)*

### 1.2. Sơ đồ khối luồng xử lý đầu-cuối (End-to-End Data Flow)

```text
+-----------------------------------------------------------------------------+
|                    TẦNG THU THẬP ĐA CẢM BIẾN (3 LUỒNG ĐỘC LẬP)              |
|                                                                             |
|  [Luồng 1 - Nhanh: 0.4s]   [Luồng 2 - Trình duyệt: 1.2s]  [Luồng 3 - 2.0s]  |
|  - ClipboardScamSensor     - BrowserAndWindowSensor       - Sysmon Collector|
|    (GetClipboardSeqNum)      (Chrome/Edge/CocCoc/Brave      (Event 1, 3, 5, |
|  - RealtimeDownloadWatcher    History snapshot + Title)      11, 22 + ADS   |
|    (os.scandir ~/Downloads)  + safe_fetch_html (<=0.6s)      Zone.Identifier)|
+-------------+----------------------------+-------------------------+--------+
              |                            |                         |
              v                            v                         v
+-----------------------------------------------------------------------------+
|                    TẦNG PHÁT HIỆN LAI (HYBRID DETECTION ENGINE)             |
|                                                                             |
|  1. DLPhishingClassifier (Dual-Branch NumPy: URL 1D-CNN + HTML/DOM MLP)     |
|  2. ScamDetector (4 kịch bản Anti-Scam + Tin nhắn Clipboard + Whitelist)    |
|  3. RuleBasedDetector + Provenance Graph (6 cổng kiểm soát DATA_EXFIL)      |
+--------------------------------------+--------------------------------------+
                                       | (threading.Lock + Dedup/Cooldown)
                                       v
+-----------------------------------------------------------------------------+
|                    TẦNG LƯU TRỮ & HIỂN THỊ (LOCAL ONLY)                     |
|                                                                             |
|  - SQLite WAL (journal_mode=WAL, synchronous=NORMAL, busy_timeout=3000)     |
|  - Bảng: events, processes, file_zones, alerts, trusted_domains, scan_stats |
|  - Đẩy tức thì qua root.after(0, ...) -> FloatingAlertPopup + Treeview UI   |
|  - Close-to-Tray (pystray): bấm X ẩn xuống khay hệ thống chạy ngầm 24/7     |
+-----------------------------------------------------------------------------+

+-----------------------------------------------------------------------------+
|           KIẾN TRÚC KIỂM CHỨNG ĐỘC LẬP (DUAL-EXE ARCHITECTURE)              |
|  [ANSV.exe] (uac_admin=True, console=False)  <-- Quan sát hành vi thật --   |
|  [ANSV_TestLab.exe] (6 bài test: Web/Clipboard/Downloads/DNS/Remote/Exfil)  |
+-----------------------------------------------------------------------------+
```

### 1.3. Ràng buộc kỹ thuật đã giải quyết

1. **100% xử lý cục bộ (Zero Cloud Telemetry):** Toàn bộ dữ liệu duyệt web, Clipboard, tên tệp và nhật ký Sysmon được xử lý và lưu trong SQLite cục bộ, không gửi ra máy chủ bên ngoài.
2. **Tương thích máy Windows phổ thông không có GPU rời:** Mô hình Học sâu được huấn luyện bằng PyTorch nhưng suy luận bằng **NumPy thuần**, chạy trên CPU với độ trễ trung bình `0.616 ms`.
3. **Loại bỏ xung đột DLL PyTorch (`c10.dll` / `torch`) khi đóng gói `.exe`:** Loại `torch` khỏi gói PyInstaller (`excludes=['torch']`), giúp giảm dung lượng `ANSV.exe` và tránh lỗi thiếu DLL trên máy người dùng cuối, đồng thời giảm RAM tiến trình từ `496.06 MB` (khi nạp PyTorch) xuống **`35.31 MB`** (khi chạy NumPy thuần).
4. **Tránh nghẽn UI và khóa chéo SQLite đa luồng:** Tách 3 luồng cảm biến độc lập (`0.4s` / `1.2s` / `2.0s`), bật `PRAGMA journal_mode=WAL;`, `PRAGMA busy_timeout=3000;`, dùng `threading.Lock` khi ghi `alerts` và cập nhật UI qua `root.after(0, ...)`.
5. **Khắc phục Windows chặn Toast khi chạy quyền Admin:** Bổ sung `FloatingAlertPopup` (`tk.Toplevel` với `-topmost = True`) góc dưới bên phải màn hình kèm âm thanh cảnh báo `winsound.MessageBeep`.
6. **Giảm báo động giả (False Positive) cho CDN/game server:** Kết hợp 500 mẫu tên miền hạ tầng vào tập huấn luyện, danh sách `trusted_domains` (36 tên miền nền tảng lớn), quy tắc lọc Event 22 cho tiến trình non-browser, và nút **`Tin cậy nguồn này`**.

### 1.4. Bảng so sánh các phương án kỹ thuật

| Hạng mục | Phương án loại bỏ | Phương án được chọn | Lý do kỹ thuật & Số liệu đối chiếu |
|---|---|---|---|
| **Runtime Học sâu** | Nhúng PyTorch (`torch`) vào `.exe` | Huấn luyện PyTorch → xuất `.npz`, suy luận **NumPy thuần** | Giảm RAM tiến trình từ `496.06 MB` xuống `35.31 MB`; tốc độ suy luận `0.616 ms`; không lỗi `c10.dll`. |
| **Vòng lặp cảm biến** | 1 vòng lặp tuần tự quét tất cả mỗi 2s | **3 luồng độc lập** (`0.4s` / `1.2s` / `2.0s`) | Clipboard/Downloads không bị trễ bởi HTTP fetch hay Sysmon; phản hồi `< 0.5s`. |
| **Phát hiện lừa đảo** | Chỉ dùng blacklist tĩnh | **Học sâu đa nhánh (URL 1D-CNN + HTML MLP)** + luật hành vi | Bắt được tên miền biến thể mới (`xn--`, typosquatting) và cấu trúc form OTP/CCCD giả mạo. |
| **Giao diện & Kiểm thử** | Giao diện web Streamlit + nút test lẫn trong app chính | **Tkinter Light Mode** + `ttk.Treeview` + **2 file `.exe` độc lập** | Khởi động tức thì, không cần trình duyệt, bảng nhật ký mượt, tách bạch sản phẩm và kiểm thử. |

---

## MỤC 2 — CHI TIẾT TOÁN HỌC MÔ HÌNH HỌC SÂU & BỘ DỮ LIỆU

### 2.1. Kiến trúc mạng `DualBranchPhishingNet` (8,179 tham số)

- **Nhánh 1 — URL Character 1D-CNN:**
  - Đầu vào: Chuỗi URL chuẩn hóa độ dài cố định `L = 160` ký tự, từ điển `vocab.json` gồm `44` token (`<PAD>=0`, `<UNK>=1` và 42 ký tự URL).
  - `Embedding(44, 24)`: Tensor `(160, 24)` — `1,056` tham số.
  - `Conv1D(24 → 32, kernel_size=5, padding=2)` + `ReLU`: Tensor `(160, 32)` — `3,840` trọng số + `32` bias = `3,872` tham số.
  - `GlobalMaxPool1D`: Tensor `(32,)`.
  - Đầu phụ `url_head`: `Linear(32 → 1)` + `Sigmoid` — `33` tham số.
- **Nhánh 2 — Webpage HTML/DOM & Lexical MLP:**
  - Đầu vào: Vector 16 đặc trưng chuẩn hóa `(16,)`.
  - `Linear(16 → 32)` + `ReLU`: `512` trọng số + `32` bias = `544` tham số.
  - `Linear(32 → 24)` + `ReLU`: `768` trọng số + `24` bias = `792` tham số.
  - Đầu phụ `html_head`: `Linear(24 → 1)` + `Sigmoid` — `25` tham số.
- **Tầng hợp nhất (Fusion Layer):**
  - `Concat([b1_32, b2_24])` → `(56,)`.
  - `Linear(56 → 32)` + `ReLU` + `Dropout(0.2)`: `1,792` trọng số + `32` bias = `1,824` tham số.
  - `Linear(32 → 1)` + `Sigmoid`: `32` trọng số + `1` bias = `33` tham số.
- **Tổng tham số:** **`8,179` tham số** (`33,735 bytes = 32.94 KB` trong `models/artifacts/phishing_dl_weights.npz`; `vocab.json` = `529 bytes`).
- **Hàm mất mát & Tối ưu hóa:**
  $$\mathcal{L} = \text{BCE}(z_{\text{fuse}}, y) + 0.3\,\text{BCE}(z_{\text{url}}, y) + 0.3\,\text{BCE}(z_{\text{html}}, y)$$
  Bộ tối ưu `Adam(lr=0.003, weight_decay=1e-4)`, `batch_size=64`, `20 epochs`.

### 2.2. Danh sách đầy đủ 16 đặc trưng đầu vào của nhánh HTML/DOM & Lexical MLP

| STT | Tên đặc trưng | Ý nghĩa kỹ thuật | Phạm vi / Chuẩn hóa |
|---:|---|---|---|
| 1 | `url_length_norm` | Độ dài URL chuẩn hóa | `min(len(url), 200) / 200.0` $\in [0, 1]$ |
| 2 | `domain_entropy` | Entropy Shannon của tên miền | `min(H(host), 5.0) / 5.0` $\in [0, 1]$ |
| 3 | `has_ip_address` | Tên miền là địa chỉ IPv4 trực tiếp | `{0.0, 1.0}` |
| 4 | `num_subdomains_norm` | Số tầng tên miền phụ | `min(max(0, dots - 1), 5) / 5.0` $\in [0, 1]$ |
| 5 | `has_risky_tld` | Đuôi miền rủi ro (`.xyz`, `.top`, `.vip`, `.tk`...) | `{0.0, 1.0}` |
| 6 | `has_punycode` | Tên miền chứa mã hóa `xn--` | `{0.0, 1.0}` |
| 7 | `brand_typosquat_score` | Chứa từ khóa thương hiệu nhưng không phải tên miền chính thức | `{0.0, 1.0}` |
| 8 | `is_https` | Sử dụng giao thức `hxxps://` | `{0.0, 1.0}` |
| 9 | `has_html` | Có nội dung HTML của trang web | `{0.0, 1.0}` |
| 10 | `url_title_match_score` | Tỷ lệ trùng khớp từ khóa giữa `<title>` và tên miền (PhiUSIIL) | `[0.0, 1.0]` |
| 11 | `has_password_input` | Tồn tại `<input type="password">` trong HTML | `{0.0, 1.0}` |
| 12 | `sensitive_kw_ratio` | Mật độ từ khóa nhạy cảm (`otp`, `cccd`, `số thẻ`, `cvv`, `chuyển tiền`...) | `min(hits, 5) / 5.0` $\in [0, 1]$ |
| 13 | `external_form_action` | Thẻ `<form action="...">` gửi dữ liệu sang tên miền khác | `{0.0, 1.0}` |
| 14 | `hidden_iframe_or_obfuscated_script` | Tồn tại `<iframe>` ẩn hoặc `eval(`/`atob(`/`fromCharCode` | `{0.0, 1.0}` |
| 15 | `suspicious_download_link` | HTML chứa liên kết tới tệp `.exe`, `.apk`, `.msi`, `.bat`... | `{0.0, 1.0}` |
| 16 | `is_official_domain` | Thuộc danh sách tên miền chính thức (`.gov.vn`, `.edu.vn`, ngân hàng lớn) | `{0.0, 1.0}` |

### 2.3. Thống kê tập dữ liệu `data/phishing_corpus/phishvn_phiusiil_sample.csv`

- **Tổng số mẫu:** **`2,900` mẫu** (chia ngẫu nhiên `80%` Train = `2,320` mẫu; `20%` Validation = `580` mẫu).
- **Phân bổ nhãn:**
  - Hợp pháp (`label = 0`): **`1,700` mẫu** (`58.62%`), gồm `PhishVN_Benign` (`870`), `PhiUSIIL_Benign` (`330`) và `Infra_CDN_Benign` (`500` mẫu tên miền hạ tầng/CDN/API/game server có nhiều subdomain, dấu `-` và chữ số).
  - Lừa đảo (`label = 1`): **`1,200` mẫu** (`41.38%`), gồm `PhishVN_Phishing` (`600`) và `PhiUSIIL_Phishing` (`600`).
- **Kết quả hội tụ tại Epoch 20 trên tập Validation (`580` mẫu):**
  - `TP = 250`, `FP = 0`, `FN = 0`, `TN = 330`
  - `Accuracy = 100.00%`, `Precision = 100.00%`, `Recall = 100.00%`, `F1-score = 100.00%`
  - `train_loss = 0.000889`, `val_bce_loss = 0.000012` (chi tiết từng epoch lưu tại `report_pack/training_curve.csv`).

---

## MỤC 3 — QUÁ TRÌNH CHẾ TẠO & 4 VÒNG LẶP CẢI TIẾN QUA THỰC NGHIỆM

*(Ghi chú kiểm định: Workspace hiện tại không chứa thư mục `.git` nên không có `git log`; lịch sử tiến hóa dưới đây được đối chiếu trực tiếp từ các mô-đun kiến trúc và kết quả kiểm thử trong mã nguồn.)*

1. **Vòng lặp 1 — Tối ưu runtime Học sâu từ PyTorch sang NumPy thuần:**
   - *Vấn đề:* Đóng gói `torch` vào PyInstaller gây phình dung lượng và rủi ro lỗi `c10.dll` trên máy người dùng không có GPU/VC++ mới.
   - *Cải tiến:* Xuất trọng số sang `.npz` (`32.94 KB`) và viết tầng suy luận NumPy thuần (`_forward_numpy` trong `core/dl_phishing_model.py`).
   - *Kết quả đo:* RAM tiến trình lõi giảm từ `496.06 MB` xuống **`35.31 MB`** (giảm `14.0x`); thời gian suy luận trung bình đạt **`0.616 ms`**.
2. **Vòng lặp 2 — Triệt tiêu cảnh báo giả cho tên miền hạ tầng/CDN:**
   - *Vấn đề:* Tên miền hợp pháp có nhiều subdomain, dấu `-` và chữ số như `p2p-sgp1[.]discovery[.]steamserver[.]net` bị chấm `97/100`.
   - *Cải tiến:* Bổ sung `500` mẫu tên miền hạ tầng/CDN vào lớp `label=0`, mở rộng `36` `trusted_domains` trong `config.yaml`, thêm bộ lọc Event 22 non-browser TLD phổ thông, và thêm nút **`Tin cậy nguồn này`**.
   - *Kết quả đo:* Điểm dự đoán DL thuần cho `p2p-sgp1[.]discovery[.]steamserver[.]net` giảm từ `97/100` xuống `35.7/100` (`is_phishing=False`), và điểm Detector tổng hợp đạt **`0.0/100`**.
3. **Vòng lặp 3 — Tách 3 luồng cảm biến & chống lag/đè frame UI:**
   - *Vấn đề:* 1 vòng lặp tuần tự bị nghẽn khi gọi HTTP; vẽ nhiều thẻ `Frame` có chiều cao cứng gây lag và đè khung ở Light Mode.
   - *Cải tiến:* Tách thành 3 luồng nền (`0.4s` / `1.2s` / `2.0s`), bật SQLite WAL + `busy_timeout=3000`, giới hạn Tab chính tối đa `6` thẻ, chuyển Tab Nhật ký sang `ttk.Treeview`, dùng `wraplength` động và dải 5 cảm biến `grid()`.
   - *Kết quả đo:* Cảm biến Clipboard phản hồi trong **`1.368 ms`**, Downloads trong **`1.960 ms`** (tính cả chu kỳ quét `0.4s` là `< 0.5s`).
4. **Vòng lặp 4 — Tách Dual-EXE kiểm chứng & cho phép test lặp trang HTML:**
   - *Vấn đề:* Nút giả lập nằm chung với app chính dễ gây nhầm lẫn và cooldown 600s chặn lần test lại trang HTML cục bộ.
   - *Cải tiến:* Tách thành `ANSV.exe` và `ANSV_TestLab.exe`; gắn `?run=<timestamp>` cho mỗi lần Test 1 và đặt cooldown `10s` theo full URL cho địa chỉ cục bộ (`127.0.0.1` / `localhost`), đồng thời chặn đưa địa chỉ cục bộ vào whitelist vĩnh viễn.

---

## MỤC 4 — DỮ LIỆU ĐO ĐẠC THỰC NGHIỆM ĐA ĐIỀU KIỆN

### 4.1. Hiệu năng suy luận, cảm biến & đóng gói (`report_pack/benchmark_performance.csv`)

| Chỉ số đo đạc | Giá trị thực đo | Đơn vị |
|---|---:|---|
| Tốc độ suy luận DL (200 lượt) — Trung bình (`mean`) | `0.616` | ms |
| Tốc độ suy luận DL (200 lượt) — Trung vị (`median`) | `0.565` | ms |
| Tốc độ suy luận DL (200 lượt) — Phân vị `p95` | `0.844` | ms |
| Tốc độ suy luận DL (200 lượt) — Nhanh nhất / Chậm nhất (`min` / `max`) | `0.493` / `1.011` | ms |
| Thời gian xử lý `poll_fast` — Cảm biến Clipboard | `1.368` | ms |
| Thời gian xử lý `poll_fast` — Cảm biến Downloads | `1.960` | ms |
| Thời gian `analyze_url` (chỉ URL / URL + HTML) | `0.705` / `0.725` | ms |
| Bộ nhớ RAM tiến trình lõi (chế độ NumPy thuần, không PyTorch) | `35.31` | MB |
| Dung lượng bản đóng gói `dist\ANSV\` (`ANSV.exe`) | `281.14` (`31.57`) | MB |
| Dung lượng bản đóng gói `dist\ANSV_TestLab\` (`ANSV_TestLab.exe`) | `60.15` (`5.18`) | MB |

### 4.2. Đánh giá mở rộng đa điều kiện (`report_pack/multi_condition_eval.csv`)

- **Nhóm A — 15 tình huống sạch thực tế (8 CDN/hạ tầng, 4 trang chính thức VN, 2 tin nhắn Clipboard sạch, 1 tệp `.docx` sạch):**
  - **Số cảnh báo nhầm (`FP`):** **`0 / 15`** → **`FPR = 0.00%`**.
  - Các tên miền hạ tầng (`p2p-sgp1[.]discovery[.]steamserver[.]net`, `s3-ap-southeast-1[.]amazonaws[.]com`, `cdn-01[.]static[.]zdn[.]vn`, `edge-chat[.]messenger[.]com`...) đều đạt điểm Detector tổng hợp `0.0/100`.
- **Nhóm B — 15 tình huống lừa đảo & rò rỉ dữ liệu đa kịch bản (7 URL giả mạo, 2 trang HTML giả mạo có form mật khẩu + OTP + iframe ẩn, 2 tin nhắn lừa đảo Clipboard, 1 tệp tải về giả `VNeID_CapNhat_2026.exe` + `ZoneId=3`, 1 chuỗi `REMOTE_TAKEOVER`, 1 chuỗi `SUSPICIOUS_LOADER`, 1 luồng `DATA_EXFIL` cổng `8765`):**
  - **Số tình huống phát hiện đúng (`TP`):** **`15 / 15`** → **`TPR = 100.00%`**.

### 4.3. Tổng hợp kiểm thử tự động `pytest` (`report_pack/pytest_summary.csv`)

- Bộ kiểm thử gồm **19 tệp test**, tổng cộng **128 ca kiểm thử** (`128 passed, 0 failed` ở lần chạy xác nhận cuối cùng).

---

## MỤC 5 — CÔNG THỨC CHẤM ĐIỂM RỦI RO & CƠ CHẾ TƯƠNG QUAN HÀNH VI

1. **Phân tầng mức độ rủi ro (thang 0–100 trong `core/scam_detector.py`):**
   - `< 40.0`: **`Thấp`** (không phát cảnh báo cho luồng Anti-Scam vì ngưỡng mặc định `alert_threshold = 40.0`)
   - `40.0 – 64.9`: **`Trung bình`**
   - `65.0 – 84.9`: **`Cao`**
   - `>= 85.0`: **`Nghiêm trọng`**
2. **Hợp nhất điểm tên miền/URL:**
   $$\text{Score}_{\text{domain}} = \max\left(\text{Heuristic}_{\text{domain}},\; 100 \times p_{\text{DL}}(\text{URL}, \text{HTML})\right)$$
   - Các trọng số heuristic trong `_domain_risk()`: Blacklist đã biết (`+40`), Giả mạo từ khóa thương hiệu (`+30`), TLD rủi ro (`+25`), Punycode `xn--` (`+20`), Dấu `-` bất thường (`+10`), Từ khóa đánh lừa (`+10`), Độ dài `> 40` (`+5`), Có `>= 4` chữ số (`+5`), cắt ngưỡng tối đa `100`.
   - Nếu khớp `trusted_domains` hoặc `user_trusted_domains` (và không có HTML độc hại): ép về `0.0`.
3. **Chấm điểm Tệp tải về giả mạo (`FAKE_DOWNLOAD`):**
   - `ZoneId == 3` (`+15`), nằm trong `Downloads`/`Desktop`/`Temp` (`+10`), đuôi nguy hiểm (`+10`), tên tệp chứa từ khóa mạo danh (`+25`), nguồn tải rủi ro cao (`+25`) hoặc trung bình (`+10`), đã thực thi (`+30`), hai đuôi giả tài liệu (`+15`), tệp nén đáng ngờ (`+10`), giảm `-15` nếu nguồn thuộc `trusted_download_domains` và không mạo danh/chạy.
4. **Chấm điểm Tin nhắn lừa đảo Clipboard (`SCAM_MESSAGE`):**
   - Yêu cầu đồng thời `>= 1` từ khóa mạo danh cơ quan/ngân hàng **VÀ** `>= 1` từ khóa thúc giục/OTP/chuyển tiền:
     $$\text{Score}_{\text{msg}} = \min\left(95,\; 65 + 10 \times \min(3,\; n_{\text{impersonate}} + n_{\text{urgent}} - 1)\right)$$
5. **Chấm điểm Chiếm quyền điều khiển từ xa (`REMOTE_TAKEOVER`) & Trình nạp (`SUSPICIOUS_LOADER`):**
   - Công cụ điều khiển từ xa (`ultraviewer`, `anydesk`, `teamviewer`, `rustdesk`...) chạy trong cửa sổ **`600 giây` (10 phút)** sau khi tải tệp từ Internet (`ZoneId=3`) hoặc chạy trực tiếp từ `Downloads`/`Temp` hoặc có truy vấn tên miền đáng ngờ gần đó.
   - `RuleBasedDetector` (`DATA_EXFIL`, thang `0–1` quy đổi `0–100`): trọng số mặc định `causal_weight = 0.45`, `sensitive_weight = 0.25`, `network_weight = 0.20`, `new_dest_weight = 0.10`, giảm trừ `signed_discount = 0.20` nếu tiến trình có chữ ký số; kết hợp 6 cổng kiểm soát cứng (loại tiến trình hệ thống/tự thân, kiểm tra luồng nhân quả `File -> Process -> Socket`, ngưỡng `min_exfil_bytes = 1024 B`, chạm tệp nhạy cảm, ngưỡng điểm, cooldown `600s`).

---

## MỤC 6 — GIỚI HẠN KỸ THUẬT TRUNG THỰC & HƯỚNG PHÁT TRIỂN

1. **Quy mô tập dữ liệu huấn luyện mẫu (`2,900` mẫu):** Tập corpus tích hợp được tổng hợp chuẩn hóa theo schema PhishVN + PhiUSIIL để chạy nhanh và cân bằng, chưa bao phủ toàn bộ biến thể web lừa đảo thực tế ngoài tự nhiên. *Hướng phát triển:* Huấn luyện tăng cường trên tập full PhishVN (`53,116` URL) và PhiUSIIL (`235,795` mẫu).
2. **Hạn chế của Sysmon Event 22 khi trình duyệt bật DNS-over-HTTPS (DoH):** Một số trình duyệt mặc định dùng DoH khiến truy vấn DNS không đi qua bộ phân giải Windows tiêu chuẩn. *Cách khắc phục đã có & hướng mở:* Hiện ANSV đã bù đắp bằng `BrowserAndWindowSensor` (đọc snapshot `History` + tiêu đề cửa sổ); hướng tới có thể bổ sung extension trình duyệt nhẹ để đọc DOM trực tiếp trước khi người dùng nhập liệu.
3. **Yêu cầu quyền Administrator lần đầu cho Sysmon:** Để thu thập Sysmon Event ID 1/3/11/22 cần quyền UAC Admin; nếu chạy quyền thường, 3 cảm biến ứng dụng (Trình duyệt, Clipboard, Downloads) vẫn hoạt động nhưng cảm biến hệ thống/Exfil bị giới hạn.
4. **Hỗ trợ nền tảng Windows 64-bit và cơ chế phản ứng mức cảnh báo:** Nguyên mẫu hiện tập trung vào phát hiện đa tầng, bật popup cảnh báo và cung cấp lệnh Firewall tham khảo chứ chưa tự động ngắt tiến trình/chặn mạng ở tầng kernel driver (WFP) để tránh làm gián đoạn công việc do chặn nhầm.

---

## MỤC 7 — DANH MỤC CÔNG CỤ SỐ, THƯ VIỆN & GỢI Ý PHỤ LỤC VI

### 7.1. Phiên bản công cụ & thư viện thực tế đo từ `.venv`

| Thành phần | Phiên bản | Vai trò trong dự án |
|---|---|---|
| Python | `3.14.7` | Ngôn ngữ lập trình chính |
| PyTorch (`torch`) | `2.14.1` | Huấn luyện mạng `DualBranchPhishingNet` (offline) |
| NumPy (`numpy`) | `2.5.4` | Suy luận Forward Pass 1D-CNN + MLP lúc runtime (`< 1 ms`) |
| SQLite (chuẩn Python) | WAL mode | Lưu trữ sự kiện, cảnh báo và whitelist cục bộ |
| Tkinter / ttk (chuẩn Python) | Built-in | Giao diện Desktop Native Light Mode & Test Lab |
| `pystray` / `Pillow` | `0.19.5` / `13.0.0` | Biểu tượng & menu System Tray chạy ngầm |
| `winotify` / `pywin32` | `1.1.0` / `312` | Đọc Event Log Sysmon, Win32 Foreground/Clipboard, Toast |
| `psutil` / `pyyaml` / `networkx` | `7.2.2` / `6.0.3` / `3.7` | Quản lý tiến trình, cấu hình YAML, đồ thị nhân quả |
| `PyInstaller` | `6.22.3` | Đóng gói `ANSV.exe` và `ANSV_TestLab.exe` |
| `pytest` | `9.1.1` | Kiểm thử tự động 128 ca kiểm thử |
| Windows Sysmon (`Sysmon64`) | Schema `4.90` | Giám sát nhân hệ điều hành (Event ID 1, 3, 5, 11, 22) |

### 7.2. Gợi ý phân tách nội dung cho Phiếu khai báo công cụ số / AI (Phụ lục VI — Thông tư 84/2026/TT-BGDĐT)

- **Phần 1 — Công cụ hỗ trợ lập trình & huấn luyện (khai báo minh bạch):**
  - Môi trường Python, thư viện mã nguồn mở PyTorch (dùng để huấn luyện mô hình từ bộ dữ liệu nghiên cứu), NumPy, PyInstaller, và trợ lý lập trình AI (nếu có sử dụng trong quá trình gợi ý cú pháp/tái cấu trúc mã, đã được tác giả kiểm tra và chạy `pytest` xác thực).
- **Phần 2 — Phần mềm & mô hình do nhóm tác giả tự thiết kế, triển khai và kiểm chứng:**
  - Thiết kế kiến trúc 2 ứng dụng tách biệt (`ANSV.exe` và `ANSV_TestLab.exe`), 3 luồng cảm biến độc lập (`BrowserAndWindowSensor`, `ClipboardScamSensor`, `RealtimeDownloadWatcher`), thiết kế mạng `DualBranchPhishingNet` kết hợp 16 đặc trưng PhiUSIIL + PhishVN, chuyển đổi suy luận sang NumPy thuần, thiết kế công thức chấm điểm đa tín hiệu và thực hiện toàn bộ quy trình đo đạc thực nghiệm (`15` tình huống sạch `FPR = 0%`, `15` tình huống tấn công `TPR = 100%`, `128/128` tests đạt).
