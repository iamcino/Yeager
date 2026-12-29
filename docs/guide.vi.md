# Hướng dẫn

[English](guide.md) · **Tiếng Việt**

Từng trang của Yeager làm gì. Khi gặp lỗi, xem [Xử lý sự cố](troubleshooting.vi.md).

## Trang chính

**Bật Yeager** (hoặc bấm vào chiếc cánh trong hình) bật DNS mã hóa và engine. Bấm lần nữa chỉ dừng engine: DNS mã hóa, chặn quảng cáo và tối ưu TCP có công tắc riêng và giữ nguyên như bạn đặt. Thoát Yeager thì thiết lập DNS và TCP của Windows trở về như cũ.

- **Bộ đếm**: số kết nối engine đã giữ ổn định, số lần mạng chen vào ngắt mà nó chặn được, và số kết nối đi thẳng.
- **Con đường**: kết nối đi từ máy bạn, qua DNS, chặn quảng cáo và TCP, vượt tường tới trang web. Mỗi vật ghi sẵn thiết lập đang dùng. Bấm vào để mở trang của nó ở bên cạnh, bấm vật khác để đi tiếp tới đó. Mũi tên hoặc phím Esc để quay lại.
- **Trang web: không vào được?** Nhập tên trang, Yeager mở trang đó như trình duyệt. Nó cho biết trang dừng ở đâu (chặn quảng cáo, DNS, nhà mạng hay chính trang đó) và đưa sẵn nút để sửa. Nếu kết nối bị cắt khi engine đang bật, Yeager thử các chế độ khác và giữ lại cách chạy được, chỉ cho trang đó. Các trang này hiện ở trang Engine, bấm **Quên** để bỏ. Trang chỉ vào được khi không qua engine sẽ vào **Tên miền bỏ qua**. Nếu trang có hỗ trợ HTTP/3, Yeager thử cả đường đó: có mạng chặn nó, và đôi khi chỉ nó còn thông.

Đóng cửa sổ thì Yeager vẫn nằm ở khay hệ thống. Menu ở đó dùng để bật tắt, tạm dừng engine và chặn quảng cáo trong 5 phút hoặc 1 giờ, và thoát hẳn.

## Engine

Một số mạng ngắt hoặc làm treo kết nối HTTPS ngay lúc mở. Engine gửi phần mở đầu kết nối theo cách đi qua được, và bỏ các gói ngắt không phải do máy chủ thật gửi. Engine cần DNS mã hóa và sẽ tự bật nó.

| Thiết lập | Tác dụng |
|---|---|
| **Áp dụng cho: Tất cả** | Mọi kết nối web đi qua engine |
| **Áp dụng cho: Đã chọn** | Chỉ các tên miền bạn thêm, gồm cả tên miền con |
| **Chế độ tương thích** | Game và phần mềm điều khiển từ xa đi thẳng, tránh lỗi đăng nhập |
| **Tên miền bỏ qua** | Các tên miền engine không bao giờ đụng tới |
| **Ứng dụng bỏ qua** | Các ứng dụng engine không bao giờ đụng tới, theo tên file như `discord.exe`. DNS mã hóa và chặn quảng cáo vẫn áp dụng |
| **Hoạt động** | Hôm nay và 7 ngày gần nhất: kết nối đã giữ ổn định, lần ngắt đã chặn, kết nối đi thẳng, truy vấn quảng cáo đã chặn |

| Chế độ | Khi nào dùng |
|---|---|
| **Tự động** | Nên bắt đầu ở đây. Hợp với hầu hết mạng, chạy cả trong VPN. Thường thêm khoảng 7 ms lúc mở kết nối, sau đó không thêm gì |
| **Nhanh** | Chơi game, đường hầm WireGuard hoặc NetBird |
| **Tăng cường** | Mạng hay ngắt kết nối. Lúc nào cũng thêm khoảng 7 ms lúc mở kết nối |
| **Chỉ quan sát** | Không thay đổi gì, chỉ đếm xem mạng làm gì |

Mạng trong nhà, các thiết bị trong đó và DNS không bao giờ bị đụng tới.

## TCP

Cách Windows gửi dữ liệu. Trang này chạy riêng, không cần engine hay DNS.

| Thuật toán | Hợp với |
|---|---|
| **Tự động** | Đa số mọi người. CUBIC khi mạng ổn định, BBRv2 khi mất gói hoặc đi xa. Đo lại khi bạn đổi mạng |
| **BBRv2** | Mạng hay mất gói. Cần Windows 11 22H2 trở lên |
| **CUBIC** | Mạng sạch. Mặc định của Windows |
| **CTCP** | Đường truyền xa, băng thông lớn |

- **Chẩn đoán** tải lên một tệp thử với từng thuật toán, khoảng 40 giây và tối đa 90 MB, rồi gợi ý loại tốt nhất. Mỗi thuật toán hiện tốc độ và độ trễ đo được, cho tới khi bạn đổi mạng. Nó cũng chấm mức tăng độ trễ khi mạng bận, từ A đến F.
- **Đo ping** cho biết giật là do mạng nhà hay do nhà mạng.
- **Độ trễ thấp** giảm giật khi chơi game và điều khiển từ xa. Mạng sẽ ngắt vài giây khi bạn đổi.
- **Kiểm tra thiết lập TCP** tìm các thiết lập Windows mà công cụ "tăng tốc mạng" hay làm sai và đưa về mặc định. Bạn hoàn tác được.
- **Khôi phục mặc định Windows** hoàn tác mọi thứ ở trang này.

## DNS

Mã hóa việc tra tên miền, tức là đổi một tên như `example.com` thành địa chỉ, để mạng không đọc hay sửa được.

**Máy chủ DNS.** Tự động dùng bên trả lời nhanh hơn giữa Cloudflare và Google.

| Máy chủ | Lọc sẵn |
|---|---|
| Cloudflare, Google, Control D, OpenDNS | Không lọc |
| AdGuard | Quảng cáo và theo dõi |
| Quad9 | Trang độc hại |
| Máy chủ riêng | Tùy bạn. Dán địa chỉ DoH của NextDNS, hồ sơ Control D hoặc máy chủ của bạn; Yeager thử trước khi dùng |

- **Bộ nhớ đệm DNS** trả lời ngay các tên đã tra và đổi máy chủ khi có lỗi. Chặn quảng cáo và Tách DNS nội bộ cần mục này.
- **Ưu tiên IPv4** có ích khi tuyến IPv6 quốc tế của nhà mạng chậm.
- **Máy chủ CDN gần nhất** gửi cho Google, và chỉ Google, ba phần đầu địa chỉ IPv4 của bạn để trang web tải từ máy chủ gần bạn. Mặc định tắt.
- **Kiểm tra** cho biết đang dùng máy chủ và giao thức nào.

**Tách DNS nội bộ** gửi tên trong mạng nhà, NetBird và Tailscale tới DNS riêng của chúng, nên các tên này không ra máy chủ công cộng. Khi Tailscale hoặc NetBird đặt máy chủ DNS cho mọi tên miền, hai mạng đó vẫn trả lời tên của mình, còn trang web dùng DNS của Yeager.

## Chặn quảng cáo

Chặn quảng cáo, theo dõi và trang độc hại ngay khi ứng dụng tra tên miền, nên có tác dụng trong mọi ứng dụng. Mục này cần DNS mã hóa và Bộ nhớ đệm DNS.

- **Mức chặn**: Pro hợp với đa số. Mức cao hơn chặn nhiều hơn và cũng dễ làm hỏng trang hơn. Các bản *mini* ngắn hơn và tốn ít bộ nhớ hơn.
- **Chặn trang độc hại** thêm danh sách tên miền lừa đảo, mã độc và đào tiền ảo.
- **Vừa bị chặn** hiện các tên mới bị chặn, mỗi tên có nút **Bỏ chặn**. Danh sách chỉ nằm trong bộ nhớ và mất khi thoát Yeager.
- **Tên miền bỏ chặn** không bao giờ bị chặn. Trang nào bị hỏng thì thêm tên miền của nó vào đây.

Trình duyệt bật "DNS bảo mật" riêng sẽ đi vòng qua Yeager. Hãy tắt mục đó trong trình duyệt.

## Cài đặt

- **Tự kết nối khi mở** bật Yeager ngay khi mở ứng dụng. **Khởi động cùng Windows** mở Yeager ở khay khi bạn đăng nhập, và cần bản cài đặt.
- **Cập nhật**: Yeager tìm bản mới lúc mở và mỗi 6 giờ, trên GitHub và GitLab. Bản mới hiện ở góc cửa sổ chính. Yeager chỉ cài khi bạn bấm **Cập nhật**, sau khi đối chiếu file tải về với mã kiểm tra của bản phát hành và chữ ký của Yeager.
- **Sao lưu cài đặt** lưu mọi lựa chọn và danh sách tên miền ra một file, nhập lại được ở máy khác.

## Giao diện

Ở **Cài đặt > Giao diện**. Cửa sổ làm bằng một trong năm chất liệu, và phản ứng theo chất đó khi bạn chạm vào:

| Chất liệu | Khi chạm vào |
|---|---|
| **Sứ** | Cứng, dừng dứt khoát, gợn men lam lan dưới lớp men |
| **Kính** | Giọt kính đi theo chuột và bẻ cong hình bên dưới, nhìn thấy màn hình mờ phía sau |
| **Giấy** | Gập lại rồi mở ra |
| **Mực** | Nét cọ hiện dần, giọt mực loang ra |
| **Cinder** | Than ấm lên ở chỗ con trỏ dừng rồi tự nguội. Chọn được một trong năm màu lửa |

**Classic** là giao diện phẳng bên cạnh các chất liệu: không có cảnh vật, trạng thái và công tắc ở bên trái, các dịch vụ ở bên phải, một màu nhấn do bạn chọn. Khi có bản mới, trang nào cũng có nút cài ngay. Classic giữ nguyên qua các mùa.

Từ ngày 1 tháng 12 đến 6 tháng 1 **Noel** bằng len là mặc định, và từ hai tuần trước mùng Một Tết đến một tuần sau đó là **Tết** bằng sơn mài. Tết 2027 đến sớm cùng bản 1.12.0 và ở lại tới hết 13 tháng 2. Bạn đổi sang chất liệu khác lúc nào cũng được. Hết mùa, cửa sổ trở về chất liệu bạn đã chọn, hoặc Sứ nếu chưa chọn.

Icon Yeager ở khay, trên thanh tác vụ, ngoài Desktop và trong Start menu đổi theo giao diện. Chế độ sáng tối và ngôn ngữ có thể để **Tự động** để đổi theo Windows. **Mật độ gọn** cho màn hình chứa được nhiều hơn. Khi Windows tắt hiệu ứng chuyển động, bật tương phản cao hay tắt trong suốt, Yeager làm theo.
