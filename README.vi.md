<div align="center">

<img src="assets/icons/yeager.png" width="88" alt="Yeager">

# Yeager

**Internet mượt và thông thoáng hơn trên Windows 11, chỉ với một nút bấm.**<br>
DNS mã hóa, chặn quảng cáo, engine kết nối và tối ưu TCP trong một ứng dụng nhỏ gọn. Không phải VPN: bạn vẫn vào thẳng trang web, bằng chính IP của mình.

[English](README.md) · **Tiếng Việt**

[![GitHub release](https://img.shields.io/github/v/release/iamcino/Yeager?label=GitHub&logo=github&color=0a7aff)](https://github.com/iamcino/Yeager/releases)
[![GitLab release](https://img.shields.io/gitlab/v/release/cino-group/yeager?label=GitLab&logo=gitlab&color=fc6d26)](https://gitlab.com/cino-group/yeager/-/releases)
![Nền tảng](https://img.shields.io/badge/n%E1%BB%81n%20t%E1%BA%A3ng-Windows%2011%20x64-0a7aff)
[![Giấy phép: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/gi%E1%BA%A5y%20ph%C3%A9p-PolyForm%20Noncommercial%201.0.0-lightgrey)](LICENSE)

### [⬇ Tải cho Windows 11](https://github.com/iamcino/Yeager/releases/latest/download/yeager-setup.exe)

[Tải từ GitLab](https://gitlab.com/cino-group/yeager/-/releases/permalink/latest/downloads/Yeager-Setup.exe) · [Có gì mới](CHANGELOG.vi.md) · [Hướng dẫn](docs/guide.vi.md) · [Báo lỗi](https://github.com/iamcino/Yeager/issues)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/home-dark-vi.png">
  <img src="assets/screenshots/home-light-vi.png" width="760" alt="Trang chính của Yeager: thị trấn nhỏ sau bức tường khổng lồ. Con đường đi từ máy này qua DNS, chặn quảng cáo và TCP, rồi chiếc cánh đưa kết nối bay qua tường tới trang web">
</picture>

</div>

---

## Bắt đầu trong một phút

1. **Cài đặt.** Chạy bộ cài và đồng ý cấp quyền quản trị.
2. **Bấm Bật Yeager** ở Trang chính, hoặc bấm vào chiếc cánh.
3. **Lướt web như bình thường.** Đóng cửa sổ thì Yeager vẫn chạy ở khay hệ thống.

Nếu Windows hiện "Windows protected your PC", xem [vì sao, và cách kiểm tra file đã tải](docs/troubleshooting.vi.md#cảnh-báo-của-windows-hoặc-phần-mềm-diệt-virus).

Không muốn cài? File `portable-x64.zip` ở [trang phát hành](https://github.com/iamcino/Yeager/releases/latest) chạy được từ thư mục bất kỳ.

## Yeager làm gì

- **Mở được những trang hay treo.** Engine giúp các kết nối HTTPS bị mạng ngắt giữa chừng đi qua được, cho mọi trang hoặc chỉ những trang bạn chọn.
- **Giữ riêng tư việc tra tên miền.** DNS mã hóa với Cloudflare, Google, AdGuard, Quad9, Control D, OpenDNS hoặc máy chủ riêng của bạn. Không bao giờ quay về DNS không mã hóa.
- **Chặn quảng cáo và theo dõi** trong mọi ứng dụng, bằng danh sách HaGeZi so khớp ngay trên máy.
- **Tối ưu TCP.** Đo đường truyền rồi chọn thuật toán của Windows hợp với nó.
- **Trả lại mọi thứ như cũ.** TCP và DNS trở về như trước khi bạn thoát Yeager. Nếu nó gặp lỗi và bị tắt ngang, DNS của bạn vẫn chạy.
- **Nhỏ gọn.** Một chương trình chạy thẳng trên Windows, không cần cài thêm gì, không tài khoản, không thu thập dữ liệu.

<table>
<tr>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/dns-dark-vi.png"><img src="assets/screenshots/dns-light-vi.png" alt="Trang DNS với các công tắc mã hóa và danh sách máy chủ"></picture></td>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/adblock-dark-vi.png"><img src="assets/screenshots/adblock-light-vi.png" alt="Trang Chặn quảng cáo với các mức chặn"></picture></td>
</tr>
<tr>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/engine-dark-vi.png"><img src="assets/screenshots/engine-light-vi.png" alt="Trang Engine với phạm vi và bốn chế độ"></picture></td>
<td><picture><source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/tcp-dark-vi.png"><img src="assets/screenshots/tcp-light-vi.png" alt="Trang TCP với các thuật toán và phần chẩn đoán"></picture></td>
</tr>
</table>

Thích gọn gàng hơn? **Classic** không có cảnh vật: một công tắc, bốn dịch vụ, một màu nhấn. Chọn ở Cài đặt > Giao diện.

<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="assets/screenshots/classic-dark-vi.png"><img src="assets/screenshots/classic-light-vi.png" width="760" alt="Yeager với giao diện Classic: trạng thái, công tắc và bảy ngày gần nhất ở bên trái, các dịch vụ ở bên phải"></picture></p>

Ảnh được vẽ từ chính giao diện của ứng dụng, với dữ liệu mẫu.

## Yêu cầu

- Windows 11 x64 hoặc Windows Server 2022. Không hỗ trợ Windows 10 vì thiếu các hàm DNS mã hóa mà Yeager dùng.
- Quyền quản trị, để đổi thiết lập DNS, TCP và nạp driver mạng.

## Hỏi đáp

**Đây có phải VPN không? Có giấu IP không?** Không. Bạn kết nối thẳng tới trang web bằng địa chỉ của mình.

**Có làm chậm game không?** Engine chỉ xem các gói mở đầu kết nối. Chế độ tương thích cho game và phần mềm điều khiển từ xa đi thẳng.

**Yeager gửi gì đi?** Không gửi gì về bạn. [Quyền riêng tư](PRIVACY.md#tiếng-việt) liệt kê mọi kết nối Yeager tạo ra.

**Có gì đó bị hỏng, hoàn tác thế nào?** Thoát Yeager từ menu ở khay hệ thống, DNS và TCP sẽ trở về như cũ. Xem thêm ở [Xử lý sự cố](docs/troubleshooting.vi.md).

## Tài liệu

| Bạn muốn | Xem |
|---|---|
| Biết từng trang và công tắc làm gì | [Hướng dẫn](docs/guide.vi.md) |
| Sửa lỗi hoặc gỡ Yeager | [Xử lý sự cố](docs/troubleshooting.vi.md) |
| Kiểm tra file đã tải, báo lỗ hổng | [Bảo mật](SECURITY.md#tiếng-việt) |
| Biết bên trong hoạt động thế nào | [Thiết kế](docs/DESIGN.vi.md) |
| Build hoặc phát hành | [Build và phát hành](docs/BUILD.vi.md) |
| Báo lỗi hoặc gửi thay đổi | [Đóng góp](CONTRIBUTING.md#tiếng-việt) |

## Giấy phép

Copyright (C) 2026 Cino and the Yeager contributors. Mã nguồn công khai theo [PolyForm Noncommercial 1.0.0](LICENSE): miễn phí cho mục đích phi thương mại, dùng thương mại cần được cấp quyền riêng. Các phần của bên khác như WinDivert, Slint và font Inter giữ giấy phép riêng, liệt kê ở [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

Yeager không kèm bảo đảm nào, và bạn tự chịu trách nhiệm dùng nó đúng pháp luật nơi bạn ở và điều khoản của nhà mạng. Dự án không liên kết với Microsoft, Cloudflare, Google, WinDivert, Slint hay *Attack on Titan*. Xem [miễn trừ trách nhiệm](DISCLAIMER.md).

<p align="center">
  <a href="https://slint.dev"><img alt="Made with Slint" src="assets/icons/made-with-slint.png" height="48"></a>
</p>
