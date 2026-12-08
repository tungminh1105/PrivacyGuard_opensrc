# 🛡️ Hướng Dẫn Sử Dụng Nhanh — ANSV (An Ninh Số Việt)

**ANSV (An Ninh Số Việt)** là phần mềm bảo vệ máy tính Windows theo thời gian thực giúp tự động phát hiện sớm **trang web/đường link giả mạo lừa đảo (VNeID, ngân hàng, dịch vụ công)**, **tin nhắn lừa đảo khi copy**, **tệp cài đặt giả mạo**, **phần mềm điều khiển từ xa đáng ngờ**, và **hành vi gửi trộm tài liệu cá nhân**.

---

## Cách sử dụng chỉ với 3 bước

### Bước 1: Mở phần mềm
- Bấm đúp vào **`Start_ANSV.bat`** (hoặc **`ANSV.exe`** trong thư mục `dist\ANSV\`).
- Khi hộp thoại xác nhận **User Account Control (UAC)** hiện ra, bấm **Yes** để cấp quyền bảo vệ hệ thống.

### Bước 2: Xem trạng thái trên cửa sổ ANSV — An Ninh Số Việt
- **Khung Xanh ngọc (`MÁY TÍNH ĐANG ĐƯỢC BẢO VỆ AN TOÀN`)**: Máy tính đang bình thường, 5 cảm biến đang tự động chạy ngầm.
- **Khung Vàng / Đỏ**: Có dấu hiệu bất thường hoặc nguy cơ lừa đảo/rò rỉ dữ liệu. Hãy đọc hộp **`⚠️ Khuyến nghị`** trên từng thẻ cảnh báo và làm theo hướng dẫn (không mở tệp lạ, không đọc mã OTP).
- **Muốn kiểm thử đầy đủ 6 kịch bản?** Mở **`ANSV_TestLab.exe`** (bảng kiểm thử độc lập) để chạy thử trình duyệt, Clipboard, Downloads, DNS, điều khiển từ xa và rò rỉ dữ liệu.

### Bước 3: Chạy ngầm 24/7 dưới khay hệ thống
- Khi bạn bấm nút **`X`** (đóng cửa sổ), **ANSV** **không tắt** mà tự thu nhỏ xuống **khay hệ thống (System Tray)** ở góc phải thanh tác vụ để tiếp tục bảo vệ bạn liên tục.
- Muốn mở lại cửa sổ: bấm đúp vào biểu tượng khiên dưới khay hệ thống (hoặc chuột phải → chọn **`Mở giao diện ANSV`**).
- Muốn thoát hẳn chương trình: chuột phải vào biểu tượng khiên → chọn **`Thoát hoàn toàn`** (hoặc vào mục **⚙️ Cài đặt** → bấm **`Thoát hoàn toàn chương trình`**).
