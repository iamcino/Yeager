# Thiết kế

[English](DESIGN.md) · **Tiếng Việt**

Cấu trúc của Yeager và các nguyên tắc mã nguồn tuân theo. Cách dùng ứng dụng xem
ở [Hướng dẫn](guide.vi.md); cách build xem ở [Build và phát hành](BUILD.vi.md).

> Viết cho phiên bản 1.12.0 · Windows 11 x64 · Rust, Slint và WinDivert

## 1. Nguyên tắc

Yeager là công cụ hỗ trợ mạng cục bộ, **không phải** VPN, proxy hay công cụ ẩn
danh.

1. **Trong suốt.** Trình duyệt và ứng dụng không cần cấu hình proxy hay cài
   thêm chứng chỉ. Lưu lượng đi thẳng tới đích bằng IP của chính người dùng và
   vẫn được mã hóa đầu cuối.
2. **Chính xác.** Chỉ tác động ở nơi có ích (một cổng, danh sách tên miền tùy
   chọn); mọi thứ khác chạy với tốc độ gốc.
3. **Hoàn tác được.** Mọi thay đổi hệ thống đều được lưu trước, và trả lại khi
   tắt, khi thoát và ở lần mở sau khi bị tắt đột ngột.
4. **Nhẹ.** Một file chạy gốc ở khay hệ thống, tốn ít bộ nhớ khi rảnh, CPU chỉ
   tăng ngắn lúc thiết lập kết nối.
5. **Thân thiện với phần mềm bảo mật.** Dùng Windows API thay vì PowerShell ẩn
   hay ghi registry trực tiếp; không gói tin giả, không cờ TCP bất thường.

## 2. Kiến trúc

Một Cargo workspace với các crate đặt tên theo nhân vật *Attack on Titan*:

```
yeager/
├── crates/
│   ├── app/                 Yeager: giao diện Slint, khay hệ thống, điều phối (yeager.exe)
│   ├── levi/                Levi:   thư viện engine kết nối + CLI levi.exe
│   ├── erwin/               Erwin:  tối ưu TCP, kiểm tra trang, cấu hình, khởi động cùng Windows
│   ├── hange/               Hange:  phân giải DNS over HTTPS, đặt DNS cho Windows, danh sách chặn
│   ├── common/              kiểu dùng chung, mô hình cấu hình, lỗi, tiện ích tiến trình
│   ├── shots/               vẽ ảnh README từ chính giao diện của ứng dụng
│   └── icu-segmenter-data/  bảng ngắt dòng đã bỏ từ điển (xem Dung lượng)
├── assets/                  file driver, icon, ảnh chụp
├── tools/                   phát hành, ký số, các bước kiểm tra của CI
└── docs/
```

### Luồng dữ liệu

```
 Trình duyệt / ứng dụng
       │
       ▼
 Ngăn xếp TCP/IP Windows ── Erwin: điều khiển tắc nghẽn (BBRv2 / CUBIC / CTCP)
       │
       ├── DNS (cổng 53) ──► stub Hange 127.0.0.1:53 ──► DoH qua HTTP/3 (→ HTTP/2) ──► nhà cung cấp
       │
       └── HTTPS (443) ────► Levi: Tất cả / Đã chọn ──► Internet
```

### Phụ thuộc giữa các tính năng

- Engine cần DNS mã hóa: bật engine sẽ bật DoH trước; tắt DoH sẽ dừng engine.
- DoH và tối ưu TCP mỗi thứ chạy độc lập.

## 3. Các module

### app — Yeager

- Các trang Slint: Trang chính, Engine, TCP, DNS, Chặn quảng cáo, Cài đặt và Giao
  diện, cùng các trang sửa tên miền, kiểm tra trang web và giấy phép. Mọi chữ
  đều có bản tiếng Việt và tiếng Anh.
- **Cino-UI** vẽ khung cửa sổ (thu nhỏ, phóng to, đóng, Snap Layouts), các điều
  khiển và các chất liệu. `cino_ui::bootstrap!` nạp và lưu lựa chọn giao diện
  trong `%APPDATA%\Yeager\appearance.ini`, và theo chế độ sáng tối, ngôn
  ngữ, độ trong suốt, tương phản và cỡ chữ của Windows khi Windows báo có thay
  đổi. Rust chỉ lo phần ngoài cửa sổ: `backdrop-changed` đặt nền DWM,
  `min-size-changed` đặt kích thước tối thiểu.
- **Cỡ chữ.** Các chiều cao cố định cộng thêm `Theme.line-grow`, bề ngang
  nhỏ nhất của cửa sổ tăng theo cỡ chữ.
- **Giao diện** (`look.rs`, `ui/surfaces.slint`, `ui/home.slint`): sứ, kính, giấy,
  mực và cinder của Cino-UI, nút và hàng cũng làm bằng chất đó, thêm len trong mùa Noel và sơn mài dịp Tết, là mặc định khi đang mùa. `Config` giữ lựa chọn.
  Chiếc cánh (`tools/wing.py`) và thị trấn ở Trang chính (`tools/route_map.py`) được
  làm riêng theo từng chất liệu (`tools/crafts.py`), sáng và tối; icon ở khay và thanh tác vụ thu nhỏ từ
  chính cánh đó. File exe chứa một icon cho mỗi chất liệu: icon
  của chính nó là icon của bản phát hành, còn `shortcuts.rs` cho shortcut ở
  Desktop, Start menu và thanh tác vụ dùng icon của chất liệu đang chọn.
- **Classic** (`ui/classic.slint`, `ui/classic-parts.slint`): giao diện không có chất
  liệu, là `look::CLASSIC` trong `Config` và `Theme.classic` của kit. Trang đầu là của
  riêng nó (`ClassicState`, `ClassicServices`); các trang khác dùng chung, chỉ lựa chọn
  chính của mỗi trang (`ui/signs.slint`) đổi thành hàng hoặc thanh trượt.
- **Bố cục**: cửa sổ là con đường kết nối đi qua (`RouteMap`), mỗi vật trên đường
  là lối vào cài đặt của nó. Bản đồ trượt để vật đang mở đứng cạnh tờ cài đặt.
  `road.rs` vẽ các file SVG một lần cho mỗi chất liệu và tỉ lệ màn hình, vì Slint
  sẽ vẽ lại chúng ở mọi khung hình. File này cũng cho biết vật nào nằm dưới con trỏ,
  nên mỗi vật phản hồi đúng trên hình của nó. Vật mới cần có chỗ trong `PLACES`.
- **Cách chọn** (`ui/signs.slint`): mỗi trang có cách chọn riêng và vật trong thị
  trấn đổi theo: máy chủ DNS đang dùng là bảng trên cột chỉ đường (`tools/boards.py`), mức
  chặn là song chắn của cổng, thuật toán TCP là làn đường, chế độ engine là đường
  bay qua tường. Thứ ít dùng thì gập lại.
- **Hàng tiêu đề**: Windows dùng cả hàng này để kéo cửa sổ, nên nút quay lại nằm
  bên dưới.
- **Khay hệ thống** (`tray-icon` và `muda`): đóng cửa sổ thì ẩn xuống khay,
  *Thoát* mới tắt hẳn. *Tạm dừng* ngừng engine và chặn quảng cáo trong 5 phút
  hoặc 1 giờ.
- **Kiểm tra trang web**: hỏi danh sách chặn trước, rồi `erwin::site` mở trang
  đúng một lần qua TCP và TLS. `site_check.rs` đổi kết quả thành một câu và nhiều
  nhất một nút.
- **Sao lưu cài đặt**: một file JSON gồm cấu hình, giao diện và các danh sách
  tên miền. Nhập xong thì Yeager khởi động lại.
- Việc lâu chạy ở luồng nền rồi báo kết quả về luồng giao diện.
- Khi thoát: dừng engine, khôi phục TCP, trả lại thiết lập DNS.
- Engine chỉ được gọi qua `crates/app/src/engine.rs`.
- Kèm manifest `requireAdministrator` và icon qua `embed-resource`.

### levi — engine kết nối

- Thư viện Rust gốc liên kết vào `yeager.exe`, cùng bản dòng lệnh `levi.exe`
  độc lập.
- Nhúng driver WinDivert 2.2 đã ký số và giải nén khi khởi động; không cần cài
  riêng. Các file trong `%TEMP%\Yeager_bin` được so từng byte với bản nhúng và
  được giữ mở chỉ đọc khi engine chạy, nên không thể bị tráo; file sai được
  thay mới, và nếu thư mục cũ không đáng tin thì dùng thư mục mới `Yeager_bin-*`.
- Hỗ trợ 4 Cấu hình Truyền tải (`ResilienceProfile`):
  - `Auto` (Tự động, mặc định của `start`): ClientHello có extension
    padding dùng cách tách của `Fast`, phần còn lại dùng cách tách của
    `Hardened`. Trình duyệt có khóa hậu lượng tử không còn padding nên dùng
    `Hardened`.
  - `Fast` (Nhanh): Phân mảnh 3 đoạn In-Order, 0ms trễ thêm, tối ưu cho Gaming và WireGuard VPN.
  - `Hardened` (Tăng cường): Phân mảnh chống can thiệp luồng (Disorder + Jitter 3.3ms..3.5ms).
  - `Observe` (Chỉ quan sát): thụ động; đếm handshake, không bỏ gói reset nào và
    gửi mọi gói tin nguyên vẹn.
- `set_site_profiles` cho từng trang một cấu hình riêng, đứng trên cấu hình của
  engine và Chế độ tương thích; `Observe` ở đây nghĩa là đi thẳng.
- Levi chỉ đổi chỗ bắt đầu và kết thúc của các đoạn TCP, không bao giờ sửa nội
  dung ClientHello, vì máy chủ băm các byte đó vào bản ghi bắt tay. Mỗi đoạn tự
  tạo mang tối đa 1200 byte dữ liệu.
- Phạm vi: `All` (mọi kết nối TCP 443 đi ra) hoặc `HostList` (chỉ tên miền
  trong danh sách và tên miền con).
- Không chặn: nhóm 4 đến 6 worker threads chuyên trách giao tiếp qua hàng đợi
  `sync_channel(256)`, loại bỏ hoàn toàn chi phí cấp phát luồng của Windows.
- Chiều đi, bộ lọc trong kernel chỉ cho qua gói mở đầu một TLS ClientHello
  (`tcp.Payload[0] == 0x16`, `[5] == 0x01`), nên dữ liệu HTTPS thường, ACK và
  keepalive không lên tới user space. Bộ lọc cũng cho qua gói kết thúc giống
  ClientHello của trình duyệt (extension GREASE rỗng hoặc PSK binder của TLS
  1.3), vì ClientHello hậu lượng tử dài hai gói. Nếu gói đầu chưa có tên trang,
  Levi giữ nó tối đa 5 ms (`hold.rs`), ghép hai gói rồi tách như một; không có
  gói nào theo sau thì gói đầu được gửi nguyên vẹn. Đường xử lý trực tiếp không cấp phát bộ
  nhớ; chỉ việc giao cho worker mới sao chép gói tin.
- Chống can thiệp: cơ chế Inbound RST Silencer bỏ các gói reset giả mạo trên
  cổng 443 trước khi tới socket ứng dụng. Chỉ xét reset của kết nối mà Levi vừa
  tách ClientHello trong 3,5 giây, và reset có TTL / Hop Limit khớp với SYN-ACK
  của máy chủ (lệch tối đa 2) vẫn được cho qua, vì đó là reset thật của máy chủ.
- Không động tới lưu lượng nội bộ: đích riêng và cục bộ (RFC 1918, dải dùng
  chung 100.64.0.0/10, loopback, link-local, ULA) và đích IPv6 cùng /64 với
  nguồn đi thẳng.
- Giám sát thời gian thực: công khai các atomic counters (`STATS_HANDSHAKES`,
  `STATS_STABILIZED`, `STATS_DROPPED_RSTS`, `STATS_ABNORMAL_RSTS` (bị bỏ trước
  khi máy chủ trả lời; số mà ứng dụng hiển thị), `STATS_SERVER_RSTS_PASSED`,
  `STATS_JOINED_HELLOS`,
  `STATS_MULTI_SEGMENT_HELLOS`, `STATS_SNI_BEYOND_FIRST_SEGMENT`,
  `STATS_QUEUE_FULL`, `STATS_SEND_ERRORS`, `STATS_FAULTS`) cho giao diện người dùng.
- Máy chủ DNS mã hóa (DoH) và danh sách dịch vụ nhạy cảm dựng sẵn luôn đi
  nguyên vẹn; Levi cũng bỏ qua gói tin do chính nó gửi ra (`!impostor`). Gói bắt
  được trả lại đúng như khi nhận.
- `start(&Config)`, `start_with_profile(&Config, ResilienceProfile)`, `stop()`,
  `is_running()` và `last_error()`. `stop()` dừng bắt gói mới trước, trả lại mọi
  gói đang chờ và đợi worker xong việc, rồi mới đóng handle. Nếu luồng bắt gói
  gặp lỗi, Levi ngừng bắt và cho mọi lưu lượng đi thẳng; `last_error()` cho biết
  lý do.
- Do chủ dự án duy trì.

### erwin — tối ưu TCP và cấu hình

- Đặt thuật toán điều khiển tắc nghẽn cho mẫu TCP `internet` của Windows qua
  `netsh int tcp set supplemental`, cùng với pacing profile.
- **Tự động:** ping 1.1.1.1 và 8.8.8.8; đường truyền sạch, ổn định dùng CUBIC;
  mất gói, dao động hoặc đường xa dùng BBRv2.
- **Tự động** chỉ tính là mất gói khi mất từ hai phản hồi trở lên, bỏ qua máy
  đích chặn ICMP và lấy độ dao động từ máy đích ổn định nhất.
- **Chẩn đoán:** tải lên có giới hạn thời gian (`POST /__up`) tới
  `speed.cloudflare.com` với từng thuật toán, hai vòng với vòng sau đảo thứ tự,
  so sánh băng thông và độ trễ khi tải, rồi đề xuất thuật toán tốt nhất (thuật
  toán nghẽn chỉ điều tiết dữ liệu máy này gửi đi). Chấm hạng mức tăng độ trễ
  khi tải từ A đến F (bufferbloat) và có thể hủy; ứng dụng hủy nó khi thoát.
- **Kiểm tra độ trễ:** ping router của card mạng trên tuyến ra Internet
  (`GetBestInterface`), 1.1.1.1 và 8.8.8.8, và Cloudflare qua IPv6 khi có tuyến
  IPv6; tìm path MTU bằng ping không phân mảnh.
- **Sức khoẻ TCP** (`health.rs`): đọc tự động điều chỉnh cửa sổ nhận, RSS và
  initial RTO từ `netsh`, đặt về mặc định của Windows sau khi lưu
  `tcp-health-backup.json`, và có thể trả bản lưu đó lại. Các giá trị này không
  được hoàn tác khi thoát hay gỡ cài đặt, vì chúng là mặc định của Windows.
- Áp dụng, khôi phục và đặt lại mang số thế hệ, nên bật tắt nhanh sẽ dừng ở
  trạng thái được yêu cầu sau cùng. `netsh`, `powercfg` và `schtasks` chạy từ
  System32 bằng đường dẫn đầy đủ.
- Sao lưu thuật toán và pacing gốc vào `tcp-backup.json` trước lần thay đổi đầu
  tiên; `restore()` trả lại; *Khôi phục mặc định Windows* khôi phục bản sao lưu,
  hoặc nếu không có thì đặt CUBIC và tắt pacing.
- Quản lý `Config` (`%LOCALAPPDATA%\Yeager\config.json`, ghi nguyên tử) và tác
  vụ đăng nhập có quyền quản trị dùng cho khởi động cùng Windows, chỉ tạo cho
  exe nằm trong Program Files.

### hange — DNS mã hóa

- Stub cục bộ ở `127.0.0.1:53` và `[::1]:53` (UDP và TCP) với cache LRU 4096 bản
  ghi theo TTL. Câu trả lời có kết quả được giữ ít nhất 60 giây (TTL 0 không bao
  giờ được lưu). Máy chủ phân giải được gọi bằng IP nên không có bước khởi tạo
  bằng DNS không mã hóa.
- Giữ kết nối ấm: nếu có truy vấn trong 15 phút gần nhất, kết nối nào rảnh 40
  giây sẽ được gửi một truy vấn nhỏ (kiểm tra mỗi 45 giây), để lần tra cứu sau
  không phải bắt tay TLS/QUIC lại. Khi máy không dùng thì không gửi gì.
- Mỗi kết nối upstream mới được đua cùng lúc trên mọi địa chỉ máy chủ, qua cả
  DNS over HTTP/3 và HTTP/2 (3 giây để kết nối, 1,5 giây mỗi truy vấn). Câu trả
  lời đầu tiên được dùng ngay; trong các đường trả lời thêm trong 1 giây sau đó,
  đường nhanh nhất được giữ lại. HTTP/3 bị loại khỏi cuộc đua 2 phút khi không
  đường nào của nó trả lời, nhân đôi dần tới 30 phút; đường đang dùng được đua
  lại ngầm mỗi 10 phút.
- Kết nối đã im 10 giây có thể chết khi máy ngủ: nếu nó không trả lời trong 0,3
  giây thì kết nối mới được đua song song. Khi Windows báo đã sang mạng khác, mọi
  kết nối được bỏ, cùng những gì đã biết về HTTP/3, máy chủ dự phòng và bên nhanh
  hơn.
- Mở khi chưa có mạng thì DNS vẫn được dựng sẵn, và mỗi card mạng được trỏ về
  stub ngay khi nó vào mạng.
- Khi upstream lỗi hoặc chậm quá 0,4 giây, bản ghi đã hết hạn (trong vòng một
  ngày) được trả với TTL 30 giây rồi làm mới ngầm (RFC 8767).
- Nhà cung cấp: Cloudflare, Google, AdGuard, Quad9, Control D, OpenDNS, và máy
  chủ riêng của người dùng theo địa chỉ DoH. Ứng dụng gửi thử một truy vấn trước
  khi lưu máy chủ đó.
- TLS dùng rustls với aws-lc-rs. Kết nối đề nghị trao đổi khóa hậu lượng tử
  (X25519MLKEM768) trước.
- Upstream nằm trong một nhóm: nhà cung cấp đã chọn và một dự phòng (Cloudflare
  dự phòng bằng Google, mọi nhà cung cấp khác bằng Cloudflare), dự phòng trả lời
  sau khi nhà cung cấp chính lỗi quá 10 giây; nhà cung cấp chính được thử lại mỗi
  30 giây. Ở chế độ Tự động, nhóm gồm Cloudflare và Google; lần đầu cả hai trả
  lời được lần đo thì chọn bên nhanh hơn, sau đó chuyển sang bên kia khi bên đó
  nhanh hơn trên 20% (và ít nhất 5 ms) trong 2 lần đo liên tiếp, đo mỗi 30 phút.
  Nhà cung cấp có lọc nội dung không bao giờ được chọn tự động.
- Split DNS gửi tên mạng nội bộ và mạng mesh (NetBird, Tailscale) tới máy chủ
  riêng của chúng. Các câu trả lời này được nhớ từ 5 đến 60 giây; khi lỗi thì
  trả NXDOMAIN kèm SOA 5 giây, không bao giờ SERVFAIL, để Windows không hỏi máy
  chủ kế tiếp (máy chủ DoH công cộng) về một tên nội bộ.
- EDNS Client Subnet mặc định tắt; khi bật chỉ gửi cho Google, là địa chỉ IPv4
  của bạn cắt còn /24.
- Chặn quảng cáo và theo dõi bằng danh sách HaGeZi, tùy chọn (mặc định tắt, mức
  Pro khi bật): danh sách được tải qua HTTPS, kiểm tra mỗi 24 giờ bằng ETag và
  Last-Modified, lưu ở `%LOCALAPPDATA%\Yeager\blocklists`. Tên bị chặn nhận
  `0.0.0.0` hoặc `::`. Mỗi danh sách được nạp riêng, nên một file hỏng không làm
  tắt danh sách còn lại; file đó được nêu trong trạng thái và tải lại ngay.
- Ứng dụng hiện đường đi và độ trễ của từng nhà cung cấp: bên đang dùng lấy từ
  chính các truy vấn thật, các bên khác đo bằng một truy vấn nhỏ cho mỗi địa chỉ
  và giao thức khi trang DNS đang mở (tối đa 2 phút một lần).
- Mỗi card mạng đang hoạt động đặt stub lên đầu, sau đó là máy chủ của nhà cung
  cấp với DoH của Windows bắt buộc (không lùi về UDP), nên khi stub dừng thì
  dùng DoH của Windows, không bao giờ là DNS không mã hóa. Nếu cổng 53 đã bị
  chiếm hoặc tắt *Bộ nhớ đệm DNS*, chỉ dùng DoH của Windows. Ở chế độ Tự động,
  Windows đặt Cloudflare phía sau stub.
- Windows 11 hỏi các máy chủ DoH của card mạng trước những máy chủ khác, bất kể
  thứ tự, nên chỉ xếp stub lên đầu thì stub không được dùng. Một luật cho mọi
  tên miền trong bảng NRPT của Windows chỉ định riêng stub. Khóa registry của
  luật là loại tạm (mất khi khởi động lại hoặc mất điện), và một tiến trình
  Yeager thứ hai không có cửa sổ chờ tiến trình chính kết thúc rồi gỡ luật, kể
  cả khi bị lỗi. Khi NetBird hoặc Tailscale có luật cho mọi tên miền, Yeager đặt
  luật cho từng tên miền cấp cao nhất: tên riêng của họ vẫn hỏi họ, còn web hỏi
  stub. Luật không được đặt khi loại VPN khác có máy chủ DNS riêng, hoặc phần
  mềm hay chính sách khác đã có luật cho mọi tên miền; trang Chặn quảng cáo sẽ
  ghi rõ.
- DNS của card mạng được đặt qua IP Helper API (`GetAdaptersAddresses`,
  `SetInterfaceDnsSettings` với thuộc tính DoH cho từng máy chủ).
- Dùng kho chứng chỉ Windows nên vẫn chạy khi phần mềm diệt virus quét TLS.
- Trước lần thay đổi đầu tiên, máy chủ DNS và thiết lập DoH riêng của từng card
  mạng được lưu vào `dns-backup.json`; nếu không đọc được hoặc không ghi được
  file thì card đó được để nguyên. Khi tắt, chúng được ghi lại đúng như cũ (card
  không có bản lưu thì về DHCP); phần sót lại sau khi bị tắt đột ngột được dọn ở
  lần mở tiếp theo. Bộ kiểm thử nội bộ kiểm tra kết quả từ bên
  ngoài ứng dụng.

### common

`Config`, `Scope`, `Congestion`, `DohProvider`, kiểu `Error` dùng chung và các
tiện ích chạy công cụ hệ thống không bật cửa sổ console.

## 4. Dung lượng

Người dùng chỉ tải và chạy một file, nên megabyte nào cũng đáng kể.

- Cấu hình release tối ưu theo dung lượng, liên kết bằng LTO đầy đủ trong một
  codegen unit và bỏ ký hiệu gỡ lỗi.
- Slint ngắt dòng bằng ICU4X, trong đó từ điển tiếng Trung, Nhật, Thái, Lào,
  Khmer và Miến Điện chiếm 3 MB. Giao diện chỉ có tiếng Việt và tiếng Anh, nên
  `[patch.crates-io]` thay bằng `crates/icu-segmenter-data`, cùng các bảng đó
  nhưng bỏ từ điển. `tools/trim_icu_data.py` tạo bản này, và CI báo lỗi nếu bản
  đầy đủ quay lại.
- Không dùng trình nén như UPX, vì phần mềm diệt virus không tin file bị nén.
- Yeager vẫn dùng unwind khi panic dù abort sẽ nhỏ hơn. Engine cần cơ chế này để
  cho lưu lượng đi thẳng nếu luồng bắt gói gặp lỗi.

## 5. Các quy tắc cần giữ

- Driver `.sys` của WinDivert được tác giả ký số; giữ nguyên bản chính thức
  trong `assets/engine/`.
- README và trang phát hành phải có huy hiệu "Made with Slint" (xem
  [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md)).
- Không để địa chỉ IP thật trong ảnh công bố. `crates/shots` dùng dữ liệu mẫu
  thuộc các dải dành cho tài liệu.
