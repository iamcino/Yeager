# Xử lý sự cố

[English](troubleshooting.md) · **Tiếng Việt**

## Hoàn tác tất cả

Thoát Yeager từ menu ở khay hệ thống. DNS và TCP trở về như trước khi dùng Yeager. **TCP › Khôi phục mặc định Windows** đưa riêng TCP về mặc định.

Nếu Yeager bị tắt ngang vì lỗi hoặc từ Task Manager, DNS tự chạy lại sau vài giây, phần còn lại được trả về ở lần mở Yeager tiếp theo.

## Một trang không vào được

Bắt đầu với **Trang chính › Trang không vào được?**. Mục này tìm xem trang dừng ở đâu và đưa sẵn cách sửa. Nếu muốn tự tìm:

1. Tạm dừng Yeager 5 phút từ menu ở khay. Nếu trang vẫn không mở được, nguyên nhân ở chỗ khác.
2. Nếu trang mở được, tìm nó ở **Chặn quảng cáo › Vừa bị chặn** và bỏ chặn.
3. Ở trang **Engine**, thử chế độ *Tăng cường*, hoặc thêm trang vào **Tên miền bỏ qua**.
4. Nếu **Áp dụng cho** đang là *Đã chọn*, hãy thêm trang đó. Trang web thường tải thêm từ tên miền khác; chuyển sang *Tất cả* thì gồm cả những tên đó.

## Quảng cáo vẫn hiện

- Xem phần đầu trang **Chặn quảng cáo**. Khi không chặn được, ở đó có ghi lý do.
- Tắt "DNS bảo mật" trong trình duyệt. Khi bật mục đó, trình duyệt đi vòng qua Yeager.
- Quảng cáo nằm trên chính tên miền của trang, như YouTube, thì không chặn được bằng DNS.
- "Có thể không chặn hết" nghĩa là một VPN khác hoặc chính sách của công ty đang giữ DNS trên máy này. Yeager nhường để tên trong mạng đó vẫn mở được.

## Tailscale, NetBird và VPN khác

- **Tailscale và NetBird** chạy cùng Yeager được. Tên trong hai mạng đó vẫn hỏi chúng, trang web hỏi Yeager. Máy chủ DNS mà chúng đặt cho mọi tên miền sẽ không được dùng cho trang web khi DNS của Yeager đang bật; muốn dùng thì tắt DNS mã hóa trong Yeager.
- **VPN khác có DNS riêng** được ưu tiên, để tên nội bộ của nó vẫn mở được. Trong lúc kết nối, có thể sót một số quảng cáo.

## Wi-Fi có trang đăng nhập

Khách sạn, quán cà phê và sân bay chặn DNS mã hóa cho tới khi bạn đăng nhập. Yeager nhận ra và mời bạn *Mở trang đăng nhập*: Yeager dùng DNS của Wi-Fi cho tới khi bạn vào được mạng, lâu nhất 10 phút, rồi bật lại DNS mã hóa. Nếu không thấy gì hiện ra, hãy tắt DNS mã hóa ở trang DNS, đăng nhập, rồi bật lại.

## Mạng có vẻ chậm hơn

Chạy **TCP › Chẩn đoán** rồi áp dụng đề xuất, hoặc bấm **Khôi phục mặc định Windows**. Khi đang trong VPN, dùng chế độ engine *Tự động* hoặc *Nhanh*.

## Cổng 53 đang bận

Một phần mềm DNS khác đang chạy trên máy, nên DNS cục bộ của Yeager không khởi động được. DNS vẫn được mã hóa qua Windows, nhưng Bộ nhớ đệm DNS, chặn quảng cáo và Tách DNS nội bộ không chạy cho tới khi bạn đóng phần mềm đó.

## Cảnh báo của Windows hoặc phần mềm diệt virus

Yeager được ký bằng chứng chỉ riêng của dự án, không phải chứng chỉ thương mại, nên Windows có thể báo "Windows protected your PC" hoặc "Unknown publisher". Bấm **More info › Run anyway**.

Một số phần mềm diệt virus theo dõi kỹ Yeager vì nó chạy quyền quản trị, nạp driver mạng WinDivert và chạy DNS cục bộ. Nếu bị chặn, hãy kiểm tra file trước rồi mới cho phép `yeager.exe`:

- Chỉ tải từ trang phát hành trên [GitHub](https://github.com/iamcino/Yeager/releases) hoặc [GitLab](https://gitlab.com/cino-group/yeager/-/releases).
- Mở PowerShell trong thư mục chứa file và chạy dòng dưới. Kết quả phải là `9131F99C0B198E81FBA0F5818D0637B4A14D4CF1`.

  ```powershell
  (Get-AuthenticodeSignature .\yeager.exe).SignerCertificate.Thumbprint
  ```

[Bảo mật](../SECURITY.md#kiểm-tra-bản-tải-về) có các cách kiểm tra khác và giải thích vì sao trình quét phản ứng.

## Không cập nhật được

Yeager hỏi cả GitHub và GitLab nên chỉ cần vào được một nơi. Nếu cả hai đều không được, tải bộ cài bằng trình duyệt rồi chạy đè lên bản đang có; thiết lập của bạn vẫn giữ nguyên. Bản 1.1.4 trở về trước chỉ biết GitHub, nên cần làm vậy một lần nếu GitHub bị chặn.

Lý do cập nhật lỗi nằm trong `%LOCALAPPDATA%\Yeager\update.log`. Nếu thấy `gone after writing` hoặc `os error 225` thì phần mềm diệt virus đã lấy mất bản mới; xem mục [Cảnh báo của Windows hoặc phần mềm diệt virus](#cảnh-báo-của-windows-hoặc-phần-mềm-diệt-virus). Nếu bản mới không mở được, Yeager tự quay về bản cũ.

## Gỡ Yeager

Vào **Cài đặt › Ứng dụng › Ứng dụng đã cài đặt › Yeager › Gỡ cài đặt**. Thiết lập của Windows được trả lại và tác vụ khởi động được xóa. Cài đặt của riêng bạn được giữ, trừ khi bạn đánh dấu ô xóa. Với bản portable, thoát rồi xóa thư mục của nó cùng `%LOCALAPPDATA%\Yeager` và `%APPDATA%\Yeager`.

## Vẫn chưa được?

[Mở một issue](https://github.com/iamcino/Yeager/issues) kèm phiên bản Yeager, phiên bản Windows (`winver`), và kết quả của **DNS › Kiểm tra** cùng **Trang không vào được?**.
