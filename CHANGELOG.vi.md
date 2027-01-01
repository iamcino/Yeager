# Nhật ký thay đổi

[English](CHANGELOG.md) · **Tiếng Việt**

Mọi thay đổi đáng chú ý của Yeager được ghi lại ở đây, theo định dạng
[Keep a Changelog](https://keepachangelog.com/vi/1.1.0/) và
[Semantic Versioning](https://semver.org/lang/vi/).

## [Unreleased]

### Thay đổi
- Classic có thêm màu nhấn thứ sáu, **Xanh nước**, và dùng nó làm màu mặc định. Màu xanh lá, cam, hồng hay tím bạn đã chọn vẫn giữ nguyên; nếu đang dùng xanh dương, chọn lại một lần ở Cài đặt > Giao diện.

## [1.13.0] - 2026-12-29

### Thêm mới
- Giao diện mới **Classic**: nền phẳng, một màu nhấn do bạn chọn, có sáng và tối. Trạng thái và công tắc luôn ở bên trái, các dịch vụ ở bên phải. Chọn ở Cài đặt > Giao diện. Classic có icon riêng và giữ nguyên qua các mùa.
- Trong Classic, bản mới hiện thành một nút ở mọi trang. Bấm một lần là tải và cài luôn.

### Thay đổi
- Máy dùng driver đồ họa Intel đời cũ sẽ vẽ cửa sổ bằng CPU, vì driver đó có thể làm hình bị ép về một bên.
- Trang đầu tiên sau khi máy thức dậy hoặc đổi Wi-Fi mở nhanh hơn: Yeager không còn chờ một kết nối DNS đã chết.
- Engine tự bật lại nếu bị dừng vì lỗi.
- Danh sách chặn quảng cáo không tải được lúc mất mạng sẽ được tải lại ngay khi có mạng, không phải chờ một giờ.

### Sửa lỗi
- Mở khi máy chưa có mạng, như lúc Windows khởi động nhanh hơn Wi-Fi, Yeager nằm im ở trạng thái tắt. Giờ nó tự chạy khi máy vào mạng.
- Tùy chọn Client Subnet chỉ có tác dụng sau khi bạn mở Cài đặt, và mất khi đổi DNS.
- Engine có thể vẫn báo đang bật sau khi phần mềm khác đã đóng driver của nó.
- Tắt rồi bật DNS mã hóa thật nhanh có thể làm nó nằm sai trạng thái.
- Máy chủ DNS riêng của bạn được tìm lại khi nó đổi địa chỉ, kể cả lúc cửa sổ đang đóng.

## [1.12.0] - 2026-12-27

### Thêm mới
- Tết đến sớm: Yeager khoác sơn mài từ bản này tới hết 13/2/2027, thay cho Noel, và icon cũng bằng sơn mài. Muốn chất liệu khác thì chọn ở Cài đặt > Giao diện.
- Bản mới hiện ở góc cửa sổ chính, bấm **Cập nhật** một lần là cài.
- TCP > Chẩn đoán cho thấy đang chạy tới đâu, và tốc độ, độ trễ từng thuật toán đạt được trên mạng của bạn.
- Engine > **Ứng dụng bỏ qua**: kết nối của các ứng dụng bạn chọn đi thẳng. DNS mã hóa và chặn quảng cáo vẫn áp dụng cho chúng.
- Engine > Hoạt động cho xem 7 ngày gần nhất, và số của hôm nay không mất khi Yeager khởi động lại. Các số này chỉ nằm trên máy bạn.
- **Trang không vào được?** thử cả HTTP/3, và cho biết khi mạng chặn HTTP/3 hoặc khi chỉ HTTP/3 còn thông.

### Thay đổi
- Cập nhật Cino UI lên 0.20.4. Các trang TCP, Engine, Chặn quảng cáo, DNS và Cài đặt gọn hơn.

### Sửa lỗi
- TCP: đề xuất biến mất khi bạn đã áp dụng hoặc đổi mạng. Trước đây nó còn nằm lại.
- Tên các vật trong thị trấn không còn bị trang đang mở cắt ngang.
- Bản cập nhật lấy từ GitLab chỉ tải khoảng 10 MB, không phải 27 MB.

## [1.11.1] - 2026-12-26

### Thay đổi
- Bản cập nhật còn được kiểm tra chữ ký của Yeager trước khi cài.
- Yeager giữ một nhật ký cập nhật nhỏ trên máy bạn, `%LOCALAPPDATA%\Yeager\update.log`. Nhật ký này không bao giờ được gửi đi.

### Sửa lỗi
- Cập nhật không còn dừng giữa chừng vì tệp của lần cập nhật trước đang được dùng.
- Nếu bản mới không mở được, Yeager quay về bản cũ và nói lý do. Trước đây nó tắt luôn.
- Tệp tải bị đứt hoặc hỏng thì được tải lại, lần lượt từ GitHub và GitLab.
- Khi Yeager mở mà chưa có mạng, nó tìm bản mới lại sau 1, 5 và 30 phút, không đợi 6 giờ.
- Khi cập nhật lỗi, thông báo nêu đúng lý do: mất mạng, ổ đĩa đầy, tệp đang được dùng hay phần mềm diệt virus.

## [1.11.0] - 2026-12-26

### Thay đổi
- Cài đặt, cập nhật và gỡ Yeager có cửa sổ riêng, tiếng Việt và tiếng Anh, với thị trấn theo chất liệu bạn thích. Bộ cài nay chính là Yeager nên lần tải đầu khoảng 27 MB; các lần cập nhật khoảng 10 MB.
- Gỡ Yeager thì giữ lại cài đặt của bạn, trừ khi bạn đánh dấu ô xóa.

### Sửa lỗi
- Cửa sổ Yeager không còn trống trên một số máy, như máy dùng Ryzen 7 7840HS. Nay cửa sổ vẽ bằng Direct3D 12, hoặc bằng CPU nếu không mở được.
- Khởi động cùng Windows: Yeager nằm chờ ở khay sau khi đăng nhập, đúng như phần cài đặt nói. Trước đây nó mở cửa sổ.
- Mục mở ra ở cuối trang tự cuộn vào tầm nhìn.

## [1.10.0] - 2026-12-26

### Thêm mới
- Tết, bằng sơn mài, là mặc định từ hai tuần trước mùng Một đến một tuần sau đó. Thị trấn có cây mai, đèn lồng, cây nêu, bánh chưng, cây quất và trống hội, cánh hoa rơi vài giây khi bạn mở hoặc bật Yeager. Nếu dịp Noel bạn đã chọn chất liệu khác, Tết vẫn đến.
- Chất liệu thứ năm, Cinder: than trên tro, ấm lên ở chỗ con trỏ dừng. Lửa có màu cam, đỏ, lục, lam hoặc tím.
- Wi-Fi cần đăng nhập (khách sạn, quán cà phê, sân bay): Yeager nhận ra, mở trang đăng nhập nếu bạn đồng ý, rồi tự bật lại DNS mã hóa khi bạn vào được mạng.
- Kính: giọt kính đi theo con trỏ và bẻ cong hình bên dưới, và bạn chọn được cửa sổ trong đến đâu.

### Thay đổi
- Thị trấn được dựng lại theo từng chất liệu: sứ vẽ lam, kính trong, giấy gấp, nét cọ, len đan, sơn mài. Nút, công tắc và danh sách cũng làm bằng chất đó.
- Mỗi trang có cách chọn riêng: máy chủ DNS xếp thành cột kèm tốc độ, máy chủ đang dùng là bảng chỉ đường, mức chặn quảng cáo là song chắn ở cổng, TCP là các làn đường, engine là đường bay qua tường. Chọn gì thì vật đó trong thị trấn đổi theo. Thứ ít dùng được gập lại.
- Trang chính: số kết nối đã giữ và số lần ngắt đã chặn nằm cạnh trang web và bức tường.
- Chiếc cánh Noel đội mũ ông già Noel.
- Mỗi lần cập nhật chỉ tải khoảng 7 MB thay vì 19 MB.
- Khi nằm ở khay, Yeager chờ Windows gọi thay vì tự thức hơn 30 lần mỗi giây.

### Sửa lỗi
- Trang chính: mọi vật đều phản hồi khi bạn rê chuột, trên toàn bộ hình của nó và ở mọi chất liệu. Trước đây lúc có lúc không.
- Trang chính: tên các vật đọc được khi Windows bật tương phản cao.

## [1.9.1] - 2026-12-24

### Thêm mới
- Noel về thị trấn: cây thông, dây đèn trên tường, tuyết trên mái nhà, hộp quà, người tuyết và xe tuần lộc của ông già Noel. Tuyết rơi vài giây khi bạn mở hoặc bật Yeager.

### Sửa lỗi
- Trang chính: các căn nhà đứng trước bức tường, không còn bị tường cắt mất, và đầu tường bên trái có đủ bề dày.
- Trang chính: nền tròn nằm đúng tâm với bức tường.
- Trang chính: TCP dễ bấm hơn, bấm vào đường dẫn cũng được. Trước đây vùng bấm của chặn quảng cáo lấn sang đó.
- Trang chính: dòng DNS cho biết máy chủ nào đang trả lời và nhanh cỡ nào ("Google · 48 ms"), không còn đè lên mép thị trấn.
- Trang chính: vành nền tròn là một dải liền, không còn gãy góc ở giữa.

## [1.9.0] - 2026-12-24

### Thêm mới
- "Trang không vào được?" tự thử các chế độ khác khi kết nối bị cắt, và giữ lại cách chạy được cho riêng trang đó. Các trang này hiện ở trang Engine, bạn có thể bấm Quên.
- Giao diện mới cho cả ứng dụng. Cửa sổ là một thị trấn nhỏ sau bức tường khổng lồ, và cho thấy con đường của kết nối: từ máy bạn, qua DNS, chặn quảng cáo và TCP, vượt tường tới trang web. Bấm vào vật nào để mở cài đặt của nó, bấm vào chiếc cánh để bật hoặc tắt Yeager.
- Bốn chất liệu để chọn: Sứ, Kính, Giấy và Mực. Mỗi chất liệu phản ứng theo cách riêng khi bạn chạm vào, và có chiếc cánh riêng trong cửa sổ, ở khay, trên thanh tác vụ và ở shortcut.
- Noel, bằng len, là mặc định đến ngày 6 tháng 1. Sau đó là chất liệu bạn đã chọn, hoặc Sứ nếu chưa chọn.

### Thay đổi
- Các chất liệu thay cho chủ đề Cinder, Liquid Glass và màu nhấn. Nếu đang dùng Liquid Glass, Kính được chọn sẵn cho bạn.
- Mô tả của chế độ Tự động và Tăng cường ghi đúng độ trễ thêm vào lúc mở kết nối.

### Sửa lỗi
- Trang đầu tiên mở sau khi Yeager khởi động có lúc phải chờ DNS trả lời từ 3 đến 12 giây.
- Engine bỏ sót đến khoảng một nửa số kết nối của Chrome và Edge bản mới, vì phần mở đầu của chúng không còn vừa một gói. Giờ engine xử lý được.
- "Lần ngắt bất thường đã chặn" không còn đếm cả những kết nối đóng bình thường.

## [1.8.0] - 2026-12-23

### Thêm mới
- Giao diện > Tự động cho chế độ sáng tối, ngôn ngữ và màu nhấn: đổi theo Windows. Máy cài mới bắt đầu ở Tự động, lựa chọn hiện tại của bạn được giữ nguyên.
- Giao diện > Mật độ gọn: nút, hàng và thanh bên thấp đi 4px để màn hình chứa được nhiều hơn. Mặc định tắt.
- "Trang không vào được?" ở Trang chính: nhập tên trang, Yeager thử mở, cho biết nó dừng ở đâu (chặn quảng cáo, DNS, nhà mạng hay chính trang đó) và đưa sẵn một nút để sửa.
- Chặn quảng cáo: mục "Vừa bị chặn" liệt kê các tên miền mới bị chặn, mỗi tên có nút Bỏ chặn. Danh sách chỉ nằm trong bộ nhớ, không ghi ra đĩa.
- Menu ở khay > Tạm dừng: tắt engine và chặn quảng cáo trong 5 phút hoặc 1 giờ rồi tự bật lại.
- DNS > Máy chủ riêng: dùng NextDNS, hồ sơ Control D hoặc máy chủ DoH bất kỳ bằng địa chỉ của nó. Yeager thử trước khi dùng.
- Chung > Sao lưu cài đặt: xuất mọi lựa chọn và danh sách tên miền ra một file, nhập lại ở máy khác.

### Thay đổi
- Bộ cài và bản portable nhẹ hơn bản 1.7.1 khoảng 1 MB.
- Kết nối DNS mã hóa nay chống được cả máy tính lượng tử trong tương lai, khi máy chủ DNS có hỗ trợ.
- Yeager ít chạy ngầm hơn khi ở khay: màu và ngôn ngữ đổi theo khi Windows báo có thay đổi, thay vì vài giây kiểm tra một lần.
- Cập nhật Cino-UI lên 0.15.4: các trang và hộp thoại hiện lên mượt, mờ dần rồi trượt lên (tắt theo cài đặt giảm hiệu ứng của Windows), nút phụ có viền dễ thấy hơn.
- Thuật toán TCP: chọn là đổi ngay, không còn nút Áp dụng riêng.
- Trang DNS: phần chọn máy chủ nằm ngay sau phần mã hóa, các mục của Tách DNS nội bộ mờ đi khi tính năng này tắt, và "Máy chủ CDN gần nhất" ghi rõ chỉ có tác dụng với Google DNS.
- Chặn quảng cáo: sửa tên miền bỏ chặn ngay trong Yeager thay vì mở Notepad. File `allow.txt` và các ghi chú trong đó được giữ nguyên.
- Chặn quảng cáo: ba bản "mini" được gom vào mục "Bản gọn nhẹ".
- Thuật toán TCP Tự động: Yeager đo lại sau khi bạn đổi mạng (từ Wi-Fi sang dây, sang Wi-Fi khác, bật VPN) và đổi thuật toán nếu có loại hợp hơn.
- Chặn quảng cáo bắt được cả máy chủ quảng cáo núp dưới tên miền của chính trang web (CNAME). Bỏ chặn trang đó thì các máy chủ này cũng được bỏ chặn.
- Khi mạng chậm hoặc chập chờn, các trang từng vào mở nhanh hơn: câu trả lời DNS gần đây được dùng sau 0,4 giây thay vì 1,5 giây.
- Số lớn có dấu phân cách hàng nghìn, và mỗi mục chỉ có một tên trên mọi trang.

### Sửa lỗi
- Tách DNS nội bộ hỏi đúng NetBird khi tìm tên trong mạng NetBird của bạn, không hỏi nhầm các máy chủ DNS công cộng đặt trong đó.
- Chữ "Nhập danh sách gợi ý" trong danh sách tên miền được xử lý không còn bị cắt: chữ nay nằm trên hàng nút.
- Chặn quảng cáo, bộ nhớ đệm DNS và Tách DNS nội bộ nay có tác dụng với mọi ứng dụng. Trước đây Windows 11 bỏ qua DNS cục bộ của Yeager và hỏi thẳng máy chủ DNS mã hóa, nên quảng cáo vẫn lọt.
- Chặn quảng cáo có tác dụng cả khi Tailscale hoặc NetBird giữ toàn bộ DNS. Tên trong các mạng đó vẫn hỏi đúng chỗ, còn trang web dùng DNS của Yeager thay cho máy chủ DNS đặt trong Tailscale hoặc NetBird.
- Nếu VPN khác mang theo DNS riêng, trang Chặn quảng cáo ghi rõ là có thể không chặn hết.
- Chặn quảng cáo không còn báo đang bật khi DNS cục bộ chưa chạy (tắt bộ nhớ đệm DNS, hoặc cổng 53 bị phần mềm khác dùng). Trang này nói rõ lý do và có nút mở trang DNS.
- Ở chế độ Chỉ quan sát, Trang chính không còn ghi là đang ổn định kết nối.
- Lựa chọn "Tên miền đã chọn" không còn bị cắt chữ ở tiếng Việt.
- Ưu tiên IPv4 không còn làm hỏng các trang chỉ có IPv6.
- Các nhãn trong thẻ ở Trang chính thấy rõ viền ở Liquid Glass sáng.

## [1.7.1] - 2026-12-20

### Thêm mới
- Mỗi bản phát hành nay cũng đăng bộ cài đã ký dưới tên cố định `yeager-setup.exe`, nên bộ cài mới nhất luôn nằm ở `https://github.com/iamcino/Yeager/releases/latest/download/yeager-setup.exe`. Workflow phát hành kiểm tra danh sách file đã đăng và thất bại nếu thiếu file này hoặc nó không trùng từng byte với `Yeager-Setup-<phiên bản>.exe`.

### Thay đổi
- Khi có bản cập nhật, biểu tượng ở khay hệ thống hiện chấm cập nhật kiểu Windows 11: chấm xanh có mũi tên trắng ở góc trên bên phải, cách biểu tượng một khe mảnh nên dễ thấy trên cả taskbar sáng lẫn tối. Chấm này thay cho mũi tên xanh lá nhỏ.
- Cập nhật Cino-UI lên 0.11.2: viền kính Liquid Glass của thẻ, hộp thoại, nút và công tắc không còn răng cưa ở góc khi màn hình để tỉ lệ 125-200%.
- Trình đọc màn hình đọc được tên ô Máy chủ DNS nội bộ.

### Sửa lỗi
- Trên taskbar sáng, biểu tượng ở khay không còn những vệt ngang mờ trên nền.
- Chữ "Sáng" của nút đổi giao diện không còn bị cắt ở cỡ chữ 225%, và biểu tượng Liquid Glass giữ nét viền ở chủ đề tương phản.

## [1.7.0] - 2026-12-20

### Thêm mới
- Yeager theo chủ đề tương phản của Windows (Cài đặt > Trợ năng > Chủ đề tương phản): mọi trang khi đó chỉ dùng màu của chủ đề bạn chọn.
- Yeager theo cỡ chữ của Windows (Cài đặt > Trợ năng > Cỡ chữ), đến 225%: các hàng, thanh bên và nút lớn theo chữ thay vì cắt chữ, các thẻ Tổng quan ở Trang chính xếp thành một cột khi hai cột không còn vừa.
- Trình đọc màn hình đọc được tên nút nguồn, các công tắc Tách DNS nội bộ và công tắc chặn quảng cáo.
- Logo Yeager và logo chặn quảng cáo theo chủ đề: nền sáng ở chế độ sáng, nền kính ở Liquid Glass, màu hệ thống ở chủ đề tương phản.
- Biểu tượng ở khay hệ thống theo màu taskbar: taskbar sáng thì nền sáng và đầu cánh tối, đổi chế độ Windows thì biểu tượng đổi theo sau vài giây.

### Thay đổi
- Cập nhật Cino-UI lên 0.11.0: mép cong mịn hơn, màu nhấn và chữ trạng thái dễ đọc hơn ở cả chế độ sáng lẫn tối, dùng được hộp thoại hoàn toàn bằng bàn phím, cỡ chữ theo Windows 11 (tiêu đề trang nhỏ hơn một chút, tiêu đề nhóm lớn hơn một chút).
- Đóng hộp thoại cập nhật hoặc danh sách tên miền thì con trỏ bàn phím quay về nút đã mở nó.
- Lựa chọn giao diện nay được lưu giống các app khác dùng Cino-UI, trong `%APPDATA%\Yeager\appearance.ini`. Sau khi cập nhật, Yeager mở với giao diện và ngôn ngữ mặc định, bạn chọn lại chủ đề, màu và ngôn ngữ ở trang Giao diện một lần.

## [1.6.1] - 2026-12-19

### Thay đổi
- Cập nhật Cino-UI lên phiên bản 0.10.0: vòng tròn ở ô màu và nút chọn mịn hơn, biểu tượng Liquid Glass rõ nét hơn và thanh bên gọn gàng hơn.

### Sửa lỗi
- Sửa lỗi Gemini Desktop bị chặn đăng nhập, tín hiệu kết nối và thông báo đẩy: các tên miền Google của ứng dụng nay đi thẳng như các dịch vụ AI khác.

## [1.6.0] - 2026-12-18

### Thêm
- Yeager ghi nhớ kiểu biểu tượng bạn đã chọn cho giao diện Liquid Glass khi bạn mở lại ứng dụng.

### Thay đổi
- Cập nhật Cino-UI lên phiên bản 0.9.1.

### Sửa lỗi
- Khắc phục lỗi cửa sổ đôi khi không hiện lại sau khi bạn thu nhỏ hoặc ẩn cửa sổ.
- Sửa lỗi hiển thị độ trong suốt của nền Mica và Liquid Glass trên Windows.

## [1.5.0] - 2026-12-17

### Thêm
- Hai chủ đề ở trang Giao diện: Cinder, kiểu đặc Windows 11 như Yeager hiện nay, và Liquid Glass, kính trong mờ thấy hình nền desktop phía sau. Liquid Glass có ba kiểu kính (Regular, Clear, Crystal) và thanh chỉnh độ đục.
- Công tắc Nền mờ: kính đục hơn ở Liquid Glass để chữ dễ đọc trên mọi hình nền, và lấy màu hình nền (Mica) ở Cinder trên Windows 11 khi góc cửa sổ bo mịn.
- Khi Windows tắt Hiệu ứng trong suốt hoặc bật Tương phản cao, Liquid Glass dùng bề mặt đặc, tương phản cao thay cho kính.

### Thay đổi
- Cino-UI 0.7.2: Cinder vẫn là mặc định và cấu hình cũ mở ra vẫn là Cinder, thẻ có mép trên sáng hơn như thẻ Windows 11, và vệt tối mảnh ở góc bo cửa sổ khi dùng giao diện tối không còn.
- Cino-UI 0.6.0: giao diện tối dùng màu xám than của Windows 11 thay cho nền gần đen pha xanh, giao diện sáng dùng màu nền xám của Windows 11.
- Cửa sổ không thu hẹp được nhỏ hơn mức trang chính cần, nên địa chỉ IPv6 công cộng trên thẻ Mạng luôn nằm trên một dòng, kể cả khi dài nhất. Cột Mạng ở trang chính được tính đủ rộng cho địa chỉ đó, chiều rộng tối thiểu khoảng 960 px.

### Sửa lỗi
- Các nhãn dưới trạng thái ở trang chính (nhà mạng, DNS, chặn quảng cáo) không còn tràn khỏi khung khi tên dài: nhãn xuống dòng và khung tự cao lên cho vừa.
- Nhãn Split DNS nay hiện đúng dấu tiếng Việt.

## [1.4.0] - 2026-12-16

### Thêm
- Trang Chặn quảng cáo với biểu tượng riêng: chọn mức danh sách chặn HaGeZi, bật thêm chặn trang độc hại và xem lần cập nhật gần nhất. Tính năng chạy qua DNS mã hóa và mặc định tắt.
- DNS cục bộ trả lời tên bị chặn ngay trên máy theo danh sách HaGeZi, tải mỗi ngày qua HTTPS. Một danh sách tải hoặc nạp lỗi thì danh sách còn lại vẫn chạy, và lỗi hiện trên trang.
- Thêm ba nhà cung cấp DNS mã hóa: Quad9, Control D và OpenDNS, đủ sáu nhà cung cấp.
- Trang TCP chấm hạng bufferbloat từ A đến F sau khi chẩn đoán, gợi ý bật SQM hoặc QoS trên router khi từ hạng C trở xuống, và có thể hủy chẩn đoán đang chạy.
- Mục kiểm tra thiết lập TCP của Windows trên trang TCP tìm các thiết lập mà công cụ "tăng tốc mạng" hay làm sai (tự động điều chỉnh cửa sổ nhận, Receive-Side Scaling, initial RTO), đặt lại về mặc định của Windows và có thể hoàn tác.
- Kiểm tra độ trễ trên trang TCP nay ping thêm qua IPv6 khi kết nối có tuyến IPv6, tìm gói lớn nhất kết nối chuyển được (path MTU) và ping router của đúng card mạng bạn dùng ra Internet.
- Chế độ độ trễ thấp nay chỉnh cả card mạng di động (WWAN).

### Thay đổi
- Giao diện gọn hơn trên token mới của Cino-UI: font Inter, lưới khoảng cách đều, tiêu đề trang lớn hơn và hàng tiêu đề hợp nhất theo phong cách macOS, vẫn giữ nút caption chuẩn Windows và Snap Layouts. Ghi chú cuối trang Giấy phép nay ghi font Inter.
- Biểu tượng mới: khối squircle màu graphite tối với cánh lớn hơn, chuyển từ màu nhấn sang màu kem. Thanh bên hiện logo và tên lớn hơn, số phiên bản ở cuối thanh bên.
- Trang chính mở đầu bằng khối trạng thái, ba ô số liệu và các thẻ tóm tắt Engine, DNS, TCP và mạng.
- Chữ trên mọi trang ngắn và dễ hiểu hơn ở cả tiếng Việt và tiếng Anh, trạng thái hiện bằng nhãn màu thay cho chữ thường.
- Cửa sổ dùng góc bo mịn do Windows 11 vẽ trên máy có card đồ hoạ thật, các máy khác giữ dạng cũ.
- Trang DNS hiện mỗi nhà cung cấp bằng biểu tượng vuông riêng cạnh tên, cùng một kiểu: Cloudflare, Google Public DNS, AdGuard DNS, Quad9, Control D và OpenDNS. Dòng Control D giờ ghi rõ là không lọc, đúng gói Yeager đang dùng.
- Chẩn đoán TCP nay so sánh CUBIC, CTCP và BBRv2 bằng tải lên (khoảng 40 giây, tối đa ~90 MB), vì thuật toán nghẽn chỉ điều tiết dữ liệu máy này gửi đi. Dòng CTCP nay ghi đúng tác dụng: tăng tốc nhanh trên đường truyền xa, băng thông lớn.
- Phần Thông tin trong trang Chung mở đầu bằng biểu tượng, tên, phiên bản, một dòng giới thiệu và tác giả, tiếp theo là liên kết GitHub, GitLab và giấy phép. Tiêu đề trang giấy phép dạng "Chung › Giấy phép" như breadcrumb của Windows 11 Settings, nội dung nằm trên một thẻ.
- Icon thanh bên và Trang chính nay vẽ dạng vector nên mép mượt ở mọi mức thu phóng. Trang chính có icon ngôi nhà tô màu cùng kiểu với các icon khác, thẻ Mạng có icon bộ định tuyến, mục Giấy phép có icon tài liệu kèm ruy băng.
- Cài mới nay để EDNS Client Subnet tắt. Nếu bạn đang dùng Yeager, thiết lập của bạn giữ nguyên; bạn có thể tắt ở trang DNS. Khi bật, nó chỉ gửi cho Google.
- Máy chủ DNS thứ hai cấp cho Windows nay là DNS mã hóa của nhà cung cấp đã chọn, nên không còn rơi về DNS thường.
- Phụ thuộc được làm mới hằng ngày: một tác vụ định kỳ nâng mọi crate lên bản tương thích mới nhất và Rust lên bản stable mới nhất, rồi mở một pull request để duyệt. Bản build nay dùng Rust 1.100.1.
- Biểu tượng khay và menu của nó dùng bản mới tray-icon 0.28 và muda 0.22, phần gọi API Windows chuyển lên windows-sys 0.101.
- Cino-UI lên bản main đã hợp nhất 84f74b7, phần gọi API Windows của nó dùng windows-sys 0.101.
- Khởi động cùng Windows chỉ bật được cho bản cài bằng bộ cài, trong Program Files. Bản portable giải thích lý do, để không chương trình nào khác mượn được quyền quản trị của nó.
- Chế độ Tự động trên trang TCP chọn cẩn thận hơn: máy đích chặn ICMP được bỏ qua, mất một phản hồi không còn bị tính là mất gói, và độ dao động lấy từ máy đích ổn định nhất.

### Sửa lỗi
- Khi bật Split DNS, truy vấn có thể lọt ra DNS thường của router, và một tên nội bộ không phân giải được có thể bị hỏi lại qua máy chủ DNS mã hóa công cộng.
- Máy chủ DNS và thiết lập DNS mã hóa riêng của từng card mạng nay được lưu và ghi lại đúng như cũ, kể cả sau khi app tắt đột ngột hoặc khi có card mạng mới. Card mạng không đọc hoặc không lưu được thiết lập thì được để nguyên.
- Câu trả lời "không tồn tại" được lưu đúng thời gian máy chủ cho phép, phản hồi không còn kèm tùy chọn app không yêu cầu, và câu trả lời chậm hoặc sai từ DNS nội bộ được xử lý đúng.
- So sánh và chuyển đổi nhà cung cấp nhanh và chính xác hơn, phát hiện mạng chạy song song.
- Khi engine tự dừng vì lỗi bên trong, công tắc engine nay tắt theo, cả trong cửa sổ lẫn khay hệ thống, và nhật ký cho biết chuyện gì đã xảy ra. Trước đây nó vẫn hiện là đang bật dù kết nối không còn đi qua engine.
- Hồ sơ Tự động của engine không còn làm hỏng kết nối bảo mật tới các trang có phần đệm trong lời chào TLS. Levi nay chỉ đổi chỗ chia đoạn TCP, không bao giờ đổi bản ghi TLS.
- Engine dừng gọn gàng: gửi nốt các gói còn giữ trước khi đóng, và nếu một phần của nó lỗi, lưu lượng đi qua nguyên vẹn thay vì bị treo.
- Lệnh reset do chính máy chủ gửi luôn được cho qua, và địa chỉ trong 100.64.0.0/10, dùng cho CGNAT và VPN mesh như NetBird hay Tailscale, nay được coi là nội bộ và đi thẳng.
- Bật rồi tắt tinh chỉnh TCP thật nhanh nay dừng ở đúng trạng thái bạn chọn sau cùng.
- Khôi phục thiết lập TCP và độ trễ thấp an toàn hơn: tiết kiệm điện Wi-Fi trở về đúng gói điện năng ban đầu, thiết lập khác kiểu mong đợi được để nguyên thay vì bị xoá, và card mạng cần khởi động lại sẽ báo rõ.
- Chẩn đoán khi tinh chỉnh TCP đang tắt không còn để lại tệp sao lưu, và tệp sao lưu hỏng được thay mới.

### Bảo mật
- Nâng serde_json, url và pulldown-cmark qua các cảnh báo đã biết (RUSTSEC-2026-0649, -0650, -0659, -0592, -0433), thay các bản serde đã bị gỡ, và CI nay báo lỗi khi có lỗ hổng RustSec đã biết.
- Tệp driver mạng của engine được so từng byte với bản đóng gói trong Yeager trước khi nạp, và được giữ ở chế độ chỉ đọc khi engine chạy.
- Các công cụ Windows mà Yeager gọi (netsh, powercfg, schtasks) được chạy từ System32 bằng đường dẫn đầy đủ.
- Bộ cài nay được ký bằng cùng chứng chỉ với yeager.exe và có trong SHA256SUMS.txt.

## [1.3.9] - 2026-12-15

### Thay đổi
- Thanh bên nay nổi thành một panel bo góc thẳng hàng với thẻ nội dung đầu tiên, với trạng thái di chuột, nhấn, tiêu điểm và đã chọn rõ ràng trên mục Trang chủ.

## [1.3.8] - 2026-12-14

### Đã thay đổi
- Trang Giới thiệu nay hiển thị tên giấy phép lấy từ metadata của gói kèm toàn văn điều khoản, và mục Trang chủ nằm dưới thanh tiêu đề cửa sổ.

## [1.3.7] - 2026-12-14
### Thay đổi
- Giấy phép thay đổi từ MIT sang PolyForm Noncommercial 1.0.0, áp dụng từ bản phát hành tiếp theo. Dùng phi thương mại vẫn miễn phí; dùng thương mại cần được cấp quyền riêng.

### Đã sửa
- Các mục điều hướng ở thanh bên lớn hơn và thanh bên nay cao hết cửa sổ, nên mọi mục đều dễ bấm tới.

## [1.3.6] - 2026-12-12
### Thay đổi
- Cửa sổ nay dùng khung native dùng chung, có nút phóng to và hỗ trợ Snap của Windows.
- Phần khung giao diện nay dùng chung bộ cino-ui, cách hoạt động không thay đổi.
- GitHub nay là nơi phát hành chính, GitLab giữ vai trò bản sao của cùng các tập tin.

### Đã sửa
- Nút thu nhỏ và phóng to trên thanh tiêu đề nay phản hồi ổn định.

## [1.3.5] - 2026-12-10
### Added
- Các ứng dụng AI (gồm Windsurf cho Devin) nay hoạt động bình thường khi Yeager đang bật - tên miền đăng nhập và API của chúng luôn đi qua Levi nguyên vẹn.

### Changed
- Dung lượng tải về và cài đặt nhỏ hơn: ứng dụng nay dùng bộ kết xuất phần mềm nhẹ.
- Các công cụ build, ký, phát hành và đồng bộ repository nay chạy bằng script Python thay vì PowerShell.

## [1.3.4] - 2026-12-09
### Changed
- Các biểu tượng điều hướng ở thanh bên nay sử dụng bộ biểu tượng màu thống nhất.

## [1.3.3] - 2026-12-08
### Changed
- Làm mới biểu tượng thanh bên bằng bộ biểu tượng cino-ui (sliders, shield, bolt, globe, appearance) qua thành phần Icon của kit.

## [1.3.2] - 2026-12-08
### Fixed
- Thanh tiêu đề gốc của Windows không còn xuất hiện lại trong cửa sổ frameless sau khi mở lại từ khay hệ thống, khi khung thay đổi, hay khi phóng to và khôi phục.
- Bitdefender nay cập nhật bình thường khi Yeager đang hoạt động - lưu lượng cập nhật của phần mềm diệt virus đi qua Levi nguyên vẹn.

## [1.3.1] - 2026-12-08
### Fixed
- **Góc cửa sổ bo tròn trên mọi máy:** trên một số máy, Windows không tự bo tròn cửa sổ frameless nên các góc vẫn có thể còn vết vuông hoặc quầng sáng nhạt ở mép. Nay Yeager cắt cửa sổ bằng vùng bo tròn bám theo thay đổi kích thước và tỉ lệ hiển thị, giữ các góc sạch ở cả giao diện tối và sáng trên mọi máy.

## [1.3.0] - 2026-12-07
### Added
- **Split DNS:** tên miền nay được định tuyến theo miền, không còn đi chung một đường công cộng. Tên LAN đi tới resolver nội bộ bạn chọn, tên NetBird và Tailscale đi tới resolver mesh của chúng, còn lại vẫn giữ đường mã hoá công cộng. NetBird và Tailscale được tự động phát hiện khi bật tính năng, và tên mesh không trả lời được vẫn giữ riêng tư - không bao giờ rơi xuống resolver công cộng.
- **DNS LAN tuỳ chỉnh:** đặt resolver của riêng bạn cho các tên nội bộ, kèm cảnh báo rõ ràng khi địa chỉ bạn nhập là địa chỉ công cộng.
### Fixed
- **Góc cửa sổ bo tròn thật:** cửa sổ frameless không còn vệt vuông hay quầng sáng ở mép góc; đường bo sạch ở cả giao diện tối và sáng.
- **Cài đặt DNS được giữ nguyên khi tắt Split DNS:** tắt tính năng sẽ khôi phục đúng cài đặt DNS của adapter trước khi nó tiếp quản, thay vì để sót một resolver dự phòng.

## [1.2.0] - 2026-12-01
### Added
- **Định tuyến CDN gần nhất (ECS):** DNS mã hoá nay có thể gửi subnet /24 của bạn tới nhà cung cấp hỗ trợ EDNS Client Subnet và ưu tiên Google ở chế độ Tự động, để các CDN như CloudFront, Akamai, BunnyCDN trả về máy chủ gần bạn nhất. Bật mặc định; tắt/mở ở trang DNS.
- **Ưu tiên IPv4:** công tắc DNS mới trả về rỗng bản ghi IPv6 (AAAA) để ứng dụng không bị treo khi tuyến IPv6 quốc tế của nhà mạng bị nghẽn. Tắt mặc định.
- **DNS nhanh hơn khi tải nặng:** các truy vấn trùng tên được gộp thành một yêu cầu, và tên phổ biến được làm mới ngầm trước khi đáp án hết hạn.
- Bản cài mới nay bắt đầu với chế độ nhà cung cấp DNS là Tự động.
- **Kết nối Adobe Creative Cloud và Delta Force, đã sửa:** các đầu mối cấp phép, đăng nhập và máy chủ game của chúng nay đi thẳng không can thiệp, chấm dứt lỗi ngoại tuyến và rớt kết nối mà lớp ổn định truyền tải có thể gây ra.

## [1.1.14] - 2026-12-01
### Fixed
- **Cửa sổ bị co nhỏ khi hiện lên, đã sửa:** cửa sổ frameless có thể co xuống dưới kích thước tối thiểu rồi giữ nguyên khi hiện lên. App nay ép kích thước trong tối thiểu 700x500 pixel logic, khôi phục cửa sổ về 860x600 khi nó mở ra quá nhỏ, và không còn ghi nhớ kích thước của cửa sổ đang thu nhỏ hay quá nhỏ.

## [1.1.13] - 2026-11-29
### Fixed
- **Kết nối máy chủ của Dota 2 và Marvel Rivals, đã sửa:** kết nối relay của Dota 2 cùng các dịch vụ đăng nhập và cập nhật của Marvel Rivals chưa được phủ nên game có thể không kết nối được. Nay các địa chỉ relay, dịch vụ và chống gian lận của chúng đã được phủ, và các dịch vụ cập nhật cùng thăm dò của nhà phát hành đi qua nguyên vẹn.

## [1.1.12] - 2026-11-21
### Fixed
- **Đăng nhập Riot Client ở Việt Nam, đã sửa:** một bản cập nhật Riot Client gần đây đã chuyển bước kiểm tra tài khoản tại Việt Nam sang địa chỉ dịch vụ phát hành mới của VNGGames chưa được phủ, và cách xử lý kết nối có thể làm hỏng bước kiểm tra đó. Nay địa chỉ mới đã được phủ, và các dịch vụ đăng nhập cùng tài khoản của nhà phát hành đi qua nguyên vẹn.

## [1.1.11] - 2026-11-20
### Fixed
- **Kết nối máy chủ của Riot Client, đã sửa:** ở Việt Nam, Riot Client đăng nhập qua hệ thống nhà phát hành VNGGames/Garena, và các dịch vụ đăng nhập cùng xác thực đó chưa được phủ nên client liên tục báo lỗi kết nối máy chủ. Nay các dịch vụ của nhà phát hành đã được phủ, và đường tải bản vá của VNGGames đi qua nguyên vẹn.

## [1.1.10] - 2026-11-19
### Fixed
- **Client Riot, trực tuyến trở lại:** client Riot và League of Legends có thể tự hiện offline dù kết nối vẫn khỏe, vì một phần họ dịch vụ của Riot chưa nằm trong vùng phủ của Yeager. Nay họ dịch vụ đã được phủ đầy đủ, và đường tải bản vá cùng tài nguyên của Riot đi qua nguyên vẹn như các đường tải nội dung game khác.

## [1.1.9] - 2026-11-19
### Fixed
- **Steam Cloud, nguyên vẹn:** các bucket lưu trữ đám mây và CDN nội dung nay đi qua nguyên trạng, chấm dứt lỗi reset làm đứt đồng bộ giữa chừng - còn nền tảng Steam vẫn nằm dưới sự che chở của Levi.
- **Lời chào đầu vững hơn:** các client có bắt tay không đệm nay đi đường lệch thứ tự với jitter đã hiệu chuẩn, để lời chào đầu tiên vượt qua được các middlebox.
## [1.1.8] - 2026-11-18
### Changed
- **Steam nay đi dưới sự che chở của Levi:** Chế độ tương thích không còn vẫy tay cho hệ sinh thái Steam đi thẳng nữa - bản lưu đám mây, nội dung và kết nối cộng đồng được Levi giữ ổn định như mọi kết nối khác, chấm dứt những lần đồng bộ thất bại lặng lẽ.
- **Một tên miền Steam, che chở cả hệ sinh thái:** ở phạm vi Danh sách chọn lọc, chỉ cần nêu một tên miền Steam là cả hệ sinh thái được bảo vệ - cửa hàng, cộng đồng, nội dung và kho lưu đám mây.
- **Lối tắt Steam:** tờ Danh sách chọn lọc có thêm nút nhập nhanh Steam.

## [1.1.7] - 2026-11-17
### Changed
- **Engine Levi được tinh chỉnh:** nghệ thuật kết nối của Levi được mài giũa thêm một lớp bóng — mỗi cái bắt tay mở đầu giờ trôi đi với một nhịp điệu mượt mà và duyên dáng hơn, dìu cả những kết nối cứng đầu nhất về một nhịp êm đềm, ổn định.

## [1.1.6] - 2026-11-13

### Changed
- **GitHub là bản sao của GitLab:** GitLab là repo chính; GitHub mang cùng commit và tag, và bản phát hành trên GitHub có đúng những file đã ký như trên GitLab, được `tools/release-github.py` chép sang và kiểm tra thay vì build và ký lại. `tools/sync-github.py` giữ hai nơi luôn khớp.

## [1.1.5] - 2026-11-09

### Changed
- **Cập nhật từ GitHub hoặc GitLab:** khi kiểm tra cập nhật, Yeager hỏi cả hai nơi cùng lúc và lấy phiên bản mới nhất, rồi tải từ nơi đó, hoặc từ nơi còn lại nếu tải không được. Không vào được một nơi thì vẫn cập nhật được.
- Mục **Thông tin** có link tới dự án trên GitHub và GitLab, kèm biểu tượng của từng nơi.

## [1.1.4] - 2026-11-09

### Changed
- **Chứng chỉ ký số mới:** các bản phát hành từ nay được ký bằng chứng chỉ Yeager mới, thumbprint `9131F99C0B198E81FBA0F5818D0637B4A14D4CF1` (`docs/signing/Yeager-codesign.cer`), thay cho `0E9C6BBE35AC13E58F951C446F2B524FA7297DCA` vì khóa riêng của chứng chỉ cũ không còn dùng được. Bản phát hành cũng được đăng trên [GitLab](https://gitlab.com/cino-group/yeager/-/releases).
- **Bắt buộc Windows 11 / Windows Server 2022 trở lên:**
  - DNS over HTTPS (Hange) và engine kết nối Levi dựa vào API DoH gốc của Windows 11 (`DNS_INTERFACE_SETTINGS3` / `SetInterfaceDnsSettings`).
  - Cả ứng dụng (`yeager.exe`) và bản dòng lệnh (`levi.exe`) kiểm tra hệ điều hành ngay khi khởi động và từ chối bản Windows cũ hơn build 20348 (Windows 10).
  - Các lệnh chỉ đọc của CLI (`--help`, `--version`, `--license`) vẫn chạy được trên mọi phiên bản Windows.
  - Khi bị từ chối, Yeager tự trả mọi thiết lập mạng, TCP và DNS còn sót về mặc định hệ thống trước khi thoát.
  - Bộ cài đặt `MinVersion=10.0.20348`, không cho cài trên Windows 10.

## [1.1.3] - 2026-11-03

### Added
- **Ký số Authenticode:** Toàn bộ các file thực thi phân phối (`yeager.exe`, `levi.exe`, và `Yeager-Setup-1.1.3.exe`) đã được ký số Authenticode với mã thumbprint cố định `0E9C6BBE35AC13E58F951C446F2B524FA7297DCA` kèm dấu thời gian RFC 3161 DigiCert.
- **Cải tiến Levi CLI:** `levi.exe` được nhúng đầy đủ metadata PE Windows: thông tin phiên bản (`VERSIONINFO`), biểu tượng ứng dụng chính thức, và manifest quyền `asInvoker` giúp thực thi mượt mà trong cả console thông thường lẫn quyền Administrator.
- **Báo cáo tham chiếu VirusTotal tự động:** Sidecar workflow độc lập tự động đối soát toàn vẹn SHA-256 sau phát hành và xuất bản tệp `virustotal-v1.1.3.json` minh bạch chi tiết từng vendor AV.
- **Mã kiểm tra toàn vẹn SHA-256 chuẩn hóa:** Tệp `SHA256SUMS.txt` định dạng POSIX LF chuẩn GNU coreutils để người dùng dễ dàng kiểm tra tính toàn vẹn của gói cài đặt và tệp nén di động.

### Changed
- Nâng cấp quy trình đóng gói installer với Inno Setup 7 và chuẩn hóa thông tin phiên bản nhị phân 4 phần (`1.1.3.0`).

## [1.1.2] - 2026-11-01

### Fixed
- UltraViewer lại lấy được ID ngay khi kết nối qua cổng 443. Kết nối có tên máy chủ không phải tên miền đầy đủ (chỉ một từ như "ultraviewer", "localhost" hoặc địa chỉ IP) giờ luôn được giữ nguyên.
- Bộ cài và ghi chú phát hành giờ ghi đúng yêu cầu: Windows 11 hoặc Windows Server 2022 (x64). Ghi chú cũ nói Windows 10 1809, nhưng DNS over HTTPS của Yeager dựa vào tính năng chỉ có trên Windows 11.

### Changed
- **Logo mới:** đôi cánh vút lên, chuyển màu từ xanh sang trắng, dùng cho ứng dụng, bộ cài, thanh tác vụ và khay hệ thống. Ở thanh bên logo đổi theo màu nhấn bạn chọn trong trang Giao diện, và khi Yeager đang bật, icon khay cũng sáng lên theo màu đó.
- Bật/tắt Chế độ tương thích và sửa danh sách tên miền giờ có hiệu lực ngay mà không cần khởi động lại engine, nên các kết nối đang mở (game, phiên điều khiển từ xa, tải xuống) không bị ngắt.
- Nút nhập "Game" và "Điều khiển từ xa" dùng danh sách của chính engine, nên công cụ từ xa mới không bị nhập nhầm thành game.

## [1.1.1] - 2026-11-01

### Added
- **Chế độ tương thích** (thay cho Game Shield, cài đặt cũ được giữ nguyên). Ngoài game và launcher, các công cụ hỗ trợ từ xa như UltraViewer, TeamViewer, AnyDesk, RustDesk, Parsec và Splashtop giờ cũng được giữ nguyên kết nối, khắc phục lỗi "Cannot get ID" của UltraViewer.
- Kết nối không ghi tên máy chủ (ví dụ ứng dụng kết nối thẳng tới địa chỉ IP) luôn được giữ nguyên.
- **Cửa sổ quản lý tên miền.** Tên miền loại trừ và danh sách tên miền được xử lý giờ mở trong cửa sổ riêng bằng nút Quản lý: Enter để thêm, Delete để xoá dòng đang chọn, Esc để đóng. Tên trùng được báo thay vì thêm hai lần, và `*.vi-du.com` được hiểu là `vi-du.com`.
- Danh sách tên miền được xử lý có thể nhập sẵn tên miền game và công cụ điều khiển từ xa chỉ với một cú bấm.
- Trang chính cho biết Chế độ tương thích đang bật hay tắt và có bao nhiêu kết nối được giữ nguyên.

### Changed
- Trang Engine gọn hơn: không còn hiện cả danh sách tên miền, chỉ hiện số lượng; danh sách tên miền được xử lý chỉ hiện khi phạm vi là "Theo tên miền".
- Sửa danh sách được lưu ngay khi gõ và áp dụng một lần khi đóng cửa sổ, thay vì khởi động lại engine sau mỗi thay đổi.

## [1.1.0] - 2026-10-31

### Added
- **Game Shield.** Kết nối của game và launcher (Ubisoft Connect, Riot, Steam, Battle.net, EA, Epic, Xbox) giờ đi qua engine nguyên vẹn, nên đăng nhập và anti-cheat không bị ảnh hưởng bởi việc ổn định kết nối. Mặc định bật, có công tắc ở trang Engine; trang chính cho biết đang bật hay tắt.
- **Tên miền để nguyên:** danh sách ở trang Engine cho các tên miền khác mà engine luôn để nguyên (kể cả tên miền con).
- Trang Engine đếm số kết nối được để nguyên.

## [1.0.9] - 2026-10-31

### Added
- **Mỗi lúc chỉ một Yeager.** Mở Yeager khi nó đang chạy, từ menu Start, shortcut ngoài desktop hay bấm đúp thêm lần nữa, sẽ đưa cửa sổ đang chạy lên trước, kể cả khi nó đang ẩn ở khay hệ thống, thay vì mở thêm bản thứ hai tranh nhau cùng thiết lập TCP và DNS.

### Changed
- **Cập nhật hoàn tất gọn gàng.** Sau khi cập nhật trong ứng dụng, bản mới chờ bản cũ đóng hẳn và trả thiết lập mạng về như cũ rồi mới chạy, nên cập nhật xong Yeager luôn chạy lại.
- **Thẻ Mạng:** trên mạng có địa chỉ IPv6 nhưng IPv6 không thông, nút Làm mới báo không lấy được IPv6 công khai sau khoảng 3 giây thay vì tới 10 giây. Mạng chỉ có IPv4 vẫn xong ngay.
- **Độ trễ thấp:** mô tả ngắn gọn hơn, nói rõ chế độ dùng để làm gì (chơi game, remote desktop), mạng ngắt vài giây khi bật/tắt, và một phần chỉ có hiệu lực sau khi khởi động lại máy.
- Thuộc tính file `yeager.exe` giờ mô tả Yeager là ứng dụng tối ưu mạng và tăng độ ổn định đường truyền cho Windows.

## [1.0.8] - 2026-10-30

### Changed
- DNS cục bộ giữ kết nối tới nhà cung cấp luôn sẵn sàng khi bạn đang dùng máy, nên lần tra cứu đầu tiên sau lúc nghỉ không phải chờ bắt tay lại. Khi máy không dùng thì không gửi gì.
- DNS cục bộ giữ câu trả lời ít nhất 60 giây, nên các trang đặt TTL rất ngắn không bị tra cứu lặp lại liên tục.
- Engine: xử lý kết nối mới nhanh hơn ở cấu hình Tự động và Tối ưu tốc độ; lưu lượng DNS của AdGuard được để nguyên như các nhà cung cấp DNS mã hoá khác.
- Thẻ Mạng: không còn tra cứu IPv6 trên mạng không có IPv6, nên nút Làm mới xong ngay trên kết nối chỉ có IPv4.

### Fixed
- Icon ở thanh bên giờ được vẽ bằng nét vector thay vì ảnh tô màu, nên không còn bị vỡ hay mất nét.

## [1.0.7] - 2026-10-30

### Added
- Engine: thêm cấu hình truyền tải **Giám sát**, không thay đổi gói tin nào, chỉ đếm kết nối và gói ngắt kết nối bị chèn, để kiểm tra an toàn xem mạng đang hoạt động ra sao.
- Trang chính: thẻ **Mạng** hiện địa chỉ IPv4 và IPv6 nội bộ lẫn công cộng, kèm nút Làm mới.
- Kéo mép và góc cửa sổ để đổi kích thước; lần sau mở lại đúng kích thước đã để.

### Changed
- Engine: gói ngắt kết nối bị chèn chỉ bị bỏ trong lúc kết nối đang được mở (khoảng 3,5 giây), nên máy chủ thật đóng một kết nối đã thiết lập không còn bị giữ lại.
- Engine: kết nối tới địa chỉ riêng, cục bộ và thiết bị IPv6 cùng mạng /64 với máy (NAS, TV…) đi thẳng với tốc độ mạng LAN.
- Cửa sổ mở to hơn (860 × 600).

### Fixed
- Giá trị dài ở trang chính, như trạng thái DNS mã hoá, được cắt bằng "…" thay vì tràn ra ngoài thẻ.
- Icon ở thanh bên được vẽ màu xám thay vì đen bên dưới màu hiển thị, để không hiện điểm đen.

## [1.0.6] - 2026-10-30

### Added
- Engine: ba cấu hình truyền tải. **Tự động** (mặc định) chọn **Tối ưu tốc độ**: chia phần mở đầu mỗi kết nối HTTPS thành ba đoạn gửi đúng thứ tự, không thêm độ trễ, chạy tốt cả trên đường truyền trực tiếp lẫn trong đường hầm WireGuard / NetBird. **Tăng cường** gửi các đoạn đảo thứ tự kèm một quãng nghỉ ngắn đã hiệu chỉnh (khoảng 3,4 ms), dành cho mạng can thiệp mạnh hơn. Chọn ở trang Engine; trang chính hiện cấu hình đang dùng.
- Trang Engine: bộ đếm trực tiếp số kết nối đã ổn định và số lần ngắt kết nối bất thường đã chặn; ô trạng thái ở thanh bên cũng hiện số lần đã chặn.
- `levi.exe`: thêm `--profile auto|fast|hardened` và in tóm tắt các bộ đếm khi dừng.

### Changed
- Engine: gói reset giả do mạng chèn vào giờ bị bỏ ngay ở tầng driver, trước khi tới socket của ứng dụng.
- Engine: phần việc của từng kết nối chạy trên một nhóm cố định 4–6 luồng xử lý thay vì tạo luồng mới cho mỗi kết nối, và tắt engine giờ mất chưa tới một giây.

## [1.0.5] - 2026-10-30

### Added
- Trang DNS: thêm nhà cung cấp **Tự động**, dùng bên trả lời nhanh hơn giữa Cloudflare và Google. AdGuard vẫn là lựa chọn riêng vì nó chặn quảng cáo.
- Mỗi nhà cung cấp DNS hiện giao thức và độ trễ đo được trên mạng của bạn (ví dụ "HTTP/2 · 35 ms"); trang chính hiện độ trễ của DNS đang dùng.
- Nếu nhà cung cấp DNS đã chọn không tới được quá 10 giây, một nhà cung cấp khác tạm thay cho tới khi nó trở lại, và ứng dụng có báo (với AdGuard: trong lúc đó không chặn quảng cáo).
- Khi máy chủ DNS không tới được, các trang vừa vào vẫn mở được nhờ bộ nhớ đệm.

### Changed
- "Tăng tốc bằng HTTP/3" đổi thành **DNS cục bộ**: thử cùng lúc mọi địa chỉ máy chủ qua HTTP/3 và HTTP/2 rồi giữ đường nhanh nhất, thay vì luôn ưu tiên IPv4 và HTTP/3.
- Độ trễ DNS ở trang chính được đo bằng truy vấn DNS thật thay vì ping.

### Fixed
- AdGuard DNS không còn bị khựng vài giây khi vừa chuyển sang hoặc khoảng mỗi phút một lần, và giờ dùng đường nhanh nhất của nó (thường là IPv6 qua HTTP/2).

## [1.0.4] - 2026-10-29

### Added
- Thêm AdGuard DNS làm nhà cung cấp DNS thứ ba, để chặn quảng cáo và trình theo dõi. Trang DNS giờ liệt kê Cloudflare, Google và AdGuard kèm logo.
- Icon khay hiện mũi tên nhỏ màu xanh lá khi có bản mới.

### Changed
- Logo đổi màu: cánh trắng phía sau, cánh xanh dương phía trước.
- Engine: kết nối ổn định hơn và nhẹ CPU hơn.
- Nhật ký thay đổi được tách thành bản tiếng Anh (`CHANGELOG.md`) và tiếng Việt (`CHANGELOG.vi.md`).

### Fixed
- Khi Yeager khởi động cùng Windows, icon khay sáng lên ngay khi thanh tác vụ sẵn sàng, không cần tắt rồi bật lại Yeager.

## [1.0.3] - 2026-10-29

### Changed
- Chẩn đoán đo thêm CTCP, bên cạnh CUBIC và BBRv2.
- "Khôi phục mặc định Windows" tắt luôn chế độ độ trễ thấp và trả các thiết lập đó về như cũ.

### Fixed
- Nhà mạng phía trên ô trạng thái đã hiện: dò theo số AS mà Cloudflare trả về khi cần, thử lại lúc mạng chưa sẵn sàng và ghi lý do nếu không dò được.
- Viền logo đều cả bốn cạnh.

## [1.0.2] - 2026-10-29

### Added
- Cập nhật ngay trong ứng dụng, giống EasyKey: Yeager kiểm tra bản mới trên GitHub khi mở và vài giờ một lần, hiện **↑ Cập nhật lên …** ở thanh bên và khay hệ thống, khi bấm **Cập nhật** thì tải `yeager.exe` mới, đối chiếu SHA-256, tự thay file và khởi động lại. Tắt được ở Hệ thống → Cập nhật.
- Bản phát hành kèm thêm file `yeager.exe` riêng, có trong `SHA256SUMS.txt`.
- Chế độ độ trễ thấp (trang TCP): tắt delayed ACK và Nagle trên card mạng đang dùng cùng chế độ tiết kiệm điện của card; tắt công tắc là trả lại như cũ.
- Kiểm tra ping ở trang TCP (router, 1.1.1.1, 8.8.8.8) cho biết độ trễ do mạng nhà hay nhà mạng; trang chính hiện ping tới máy chủ DNS đang dùng.
- Viền icon khay sáng lên theo màu nhấn khi Yeager đang bật; menu khay hiện phạm vi engine, thuật toán TCP và DNS đang dùng, theo giao diện sáng/tối và ngôn ngữ của app.

- Thanh bên hiện nhà mạng, lấy từ Cloudflare một lần khi mở và cập nhật lại khi Chẩn đoán.

### Changed
- Icon mới từ logo Cino hoàn thiện, nét ở mọi cỡ.
- Huy hiệu phiên bản và link tải trong README luôn theo bản phát hành mới nhất.

### Fixed
- Màu nhấn được giữ lại sau khi mở lại ứng dụng.

## [1.0.1] - 2026-10-28

### Changed
- Cập nhật engine Levi (PR #12).
- Workflow phát hành dùng các action chạy trên Node.js 24 và có thể phát hành từ một lần chạy thủ công.

## [1.0.0] - 2026-10-28

Bản phát hành công khai đầu tiên.

### Added

**Levi: engine kết nối**
- Engine Rust gốc nằm ngay trong `yeager.exe`, không có tiến trình phụ.
- Nhúng sẵn driver WinDivert 2.2 và tự giải nén, không phải cài thêm gì.
- Phạm vi *Toàn bộ* (mọi kết nối HTTPS đi ra) hoặc *Theo tên miền* (chỉ các tên miền trong danh sách và tên miền con).
- Vòng lặp xử lý gói không chặn và hàng đợi driver lớn, chịu được nhiều kết nối song song và tải nặng.
- Không can thiệp DNS (cổng 53) hay kết nối DNS mã hóa của Yeager; không chèn gói tin giả.
- Bật và tắt dưới hai giây, không để lại tiến trình hay driver.
- Bản dòng lệnh `levi.exe` độc lập để chạy không cần giao diện.

**Erwin: tối ưu TCP**
- Chọn thuật toán điều khiển tắc nghẽn: Tự động, BBRv2, CUBIC, CTCP. Tự động chọn dựa trên ping, độ dao động và mất gói đo được.
- Chẩn đoán: đo băng thông và độ trễ khi tải cho từng thuật toán và đề xuất thuật toán tốt nhất.
- Sao lưu thiết lập trước lần thay đổi đầu tiên, khôi phục khi tắt, thoát hoặc sau khi bị tắt đột ngột; nút "Khôi phục mặc định Windows".
- Chạy độc lập với engine và DNS.

**Hange: DNS mã hóa**
- DNS over HTTPS với Cloudflare hoặc Google, qua bộ phân giải cục bộ có cache dùng HTTP/3, lùi về HTTP/2 khi cần.
- Dùng DoH tích hợp của Windows làm đường dự phòng, không bao giờ lùi về DNS không mã hóa.
- Cấu hình card mạng qua IP Helper API; tin cậy kho chứng chỉ Windows.
- Nút "Kiểm tra" và `tools/test-dns.ps1` để xác minh mã hóa và rò rỉ.

**Ứng dụng**
- Giao diện tiếng Việt và tiếng Anh, có nút chuyển ngôn ngữ.
- Chế độ sáng/tối, màu nhấn, khay hệ thống, tự kết nối khi mở, khởi động cùng Windows.
- Engine cần DNS mã hóa: bật engine sẽ bật DoH, tắt DoH sẽ dừng engine.

**Tài liệu**
- README, tài liệu thiết kế song ngữ, giấy phép, thông báo bên thứ ba, miễn trừ trách nhiệm, quyền riêng tư, bảo mật và hướng dẫn đóng góp.

### Fixed
- Nút "Khôi phục mặc định Windows" ở trang TCP.

[Unreleased]: https://github.com/iamcino/Yeager/compare/v1.13.0...HEAD
[1.13.0]: https://github.com/iamcino/Yeager/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/iamcino/Yeager/compare/v1.11.1...v1.12.0
[1.11.1]: https://github.com/iamcino/Yeager/compare/v1.11.0...v1.11.1
[1.11.0]: https://github.com/iamcino/Yeager/compare/v1.10.0...v1.11.0
[1.10.0]: https://github.com/iamcino/Yeager/compare/v1.9.1...v1.10.0
[1.9.1]: https://github.com/iamcino/Yeager/compare/v1.9.0...v1.9.1
[1.9.0]: https://github.com/iamcino/Yeager/compare/v1.8.0...v1.9.0
[1.8.0]: https://github.com/iamcino/Yeager/compare/v1.7.1...v1.8.0
[1.7.1]: https://github.com/iamcino/Yeager/compare/v1.7.0...v1.7.1
[1.7.0]: https://github.com/iamcino/Yeager/compare/v1.6.1...v1.7.0
[1.6.1]: https://github.com/iamcino/Yeager/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/iamcino/Yeager/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/iamcino/Yeager/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/iamcino/Yeager/compare/v1.3.9...v1.4.0
[1.3.9]: https://github.com/iamcino/Yeager/compare/v1.3.8...v1.3.9
[1.3.8]: https://github.com/iamcino/Yeager/compare/v1.3.7...v1.3.8
[1.3.7]: https://github.com/iamcino/Yeager/compare/v1.3.6...v1.3.7
[1.3.6]: https://github.com/iamcino/Yeager/compare/v1.3.5..v1.3.6
[1.3.5]: https://github.com/iamcino/Yeager/compare/v1.3.4..v1.3.5
[1.3.4]: https://github.com/iamcino/Yeager/compare/v1.3.3..v1.3.4
[1.3.3]: https://github.com/iamcino/Yeager/compare/v1.3.2..v1.3.3
[1.3.2]: https://github.com/iamcino/Yeager/compare/v1.3.1..v1.3.2
[1.3.1]: https://github.com/iamcino/Yeager/compare/v1.3.0..v1.3.1
[1.3.0]: https://github.com/iamcino/Yeager/compare/v1.2.0..v1.3.0
[1.2.0]: https://github.com/iamcino/Yeager/compare/v1.1.14..v1.2.0
[1.1.14]: https://github.com/iamcino/Yeager/compare/v1.1.13..v1.1.14
[1.1.13]: https://github.com/iamcino/Yeager/compare/v1.1.12..v1.1.13
[1.1.12]: https://github.com/iamcino/Yeager/compare/v1.1.11..v1.1.12
[1.1.11]: https://github.com/iamcino/Yeager/compare/v1.1.10..v1.1.11
[1.1.10]: https://github.com/iamcino/Yeager/compare/v1.1.9..v1.1.10
[1.1.9]: https://github.com/iamcino/Yeager/compare/v1.1.8..v1.1.9
[1.1.8]: https://github.com/iamcino/Yeager/compare/v1.1.7..v1.1.8
[1.1.7]: https://github.com/iamcino/Yeager/compare/v1.1.6..v1.1.7
[1.1.6]: https://github.com/iamcino/Yeager/compare/v1.1.5..v1.1.6
[1.1.5]: https://github.com/iamcino/Yeager/compare/v1.1.4..v1.1.5
[1.1.4]: https://github.com/iamcino/Yeager/compare/v1.1.3..v1.1.4
[1.1.3]: https://github.com/iamcino/Yeager/compare/v1.1.2..v1.1.3
[1.1.2]: https://github.com/iamcino/Yeager/compare/v1.1.1..v1.1.2
[1.1.1]: https://github.com/iamcino/Yeager/compare/v1.1.0..v1.1.1
[1.1.0]: https://github.com/iamcino/Yeager/compare/v1.0.9..v1.1.0
[1.0.9]: https://github.com/iamcino/Yeager/compare/v1.0.8..v1.0.9
[1.0.8]: https://github.com/iamcino/Yeager/compare/v1.0.7..v1.0.8
[1.0.7]: https://github.com/iamcino/Yeager/compare/v1.0.6..v1.0.7
[1.0.6]: https://github.com/iamcino/Yeager/compare/v1.0.5..v1.0.6
[1.0.5]: https://github.com/iamcino/Yeager/compare/v1.0.4..v1.0.5
[1.0.4]: https://github.com/iamcino/Yeager/compare/v1.0.3..v1.0.4
[1.0.3]: https://github.com/iamcino/Yeager/compare/v1.0.2..v1.0.3
[1.0.2]: https://github.com/iamcino/Yeager/compare/v1.0.1..v1.0.2
[1.0.1]: https://github.com/iamcino/Yeager/compare/v1.0.0..v1.0.1
[1.0.0]: https://github.com/iamcino/Yeager/releases/tag/v1.0.0
