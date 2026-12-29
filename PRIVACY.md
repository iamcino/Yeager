# Privacy · Quyền riêng tư

**English** · [Tiếng Việt](#tiếng-việt)

_Last updated: 27 December 2026_

Yeager does not collect, store or send any personal data to its authors.
There is no account, telemetry, analytics, crash reporting or advertising.

## What stays on your computer

| Item | Location |
|------|----------|
| Settings (`config.json`) | `%LOCALAPPDATA%\Yeager` |
| Appearance choices: light or dark, density, language (`appearance.ini`) | `%APPDATA%\Yeager` |
| TCP settings backup (`tcp-backup.json`) | `%LOCALAPPDATA%\Yeager` |
| DNS settings backup (`dns-backup.json`), used to put your adapters' DNS back after a crash, shutdown or sign-out | `%LOCALAPPDATA%\Yeager` |
| Ad and tracker blocklist and your allow list (`allow.txt`), only if you turn blocking on | `%LOCALAPPDATA%\Yeager\blocklists` |
| Log of update checks and updates (`update.log`, 256 KB at most) | `%LOCALAPPDATA%\Yeager` |
| What Yeager did each day of the last 7 days (`stats.json`): four counts a day, no names, no sites, no times | `%LOCALAPPDATA%\Yeager` |
| Unpacked network driver | Windows temporary folder |
| Launch-at-login task (if enabled) | Windows Task Scheduler, task `Yeager` |

Uninstalling Yeager puts Windows' TCP and DNS settings back and removes the
launch-at-login task. Your settings stay for a later install, unless you tick
"Delete my settings too" while uninstalling.

## Connections Yeager makes

- **Encrypted DNS** (when DoH is on): your DNS queries go, encrypted, to the
  provider you choose: Cloudflare (`cloudflare-dns.com`, 1.1.1.1), Google
  (`dns.google`, 8.8.8.8), AdGuard (`dns.adguard-dns.com`, 94.140.14.14),
  Quad9 (`dns.quad9.net`, 9.9.9.9), Control D (`freedns.controld.com`,
  76.76.2.0) or OpenDNS (`doh.opendns.com`, 208.67.222.222). This replaces the
  DNS server your Internet provider would otherwise see. Each provider sees the
  names you look up and your IP address. Quad9 and Control D say they keep no
  logs of queries or IP addresses; OpenDNS is run by Cisco under Cisco's general
  data terms and makes no such promise. See the
  [Cloudflare](https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/),
  [Google](https://developers.google.com/speed/public-dns/privacy),
  [AdGuard](https://adguard-dns.io/en/privacy.html),
  [Quad9](https://quad9.net/privacy/policy),
  [Control D](https://controld.com/free-dns) and
  [OpenDNS](https://www.opendns.com/consumer-terms/) pages. With your own server,
  the queries go to the address you entered. If the chosen server stops
  answering, Cloudflare (or Google, when you chose Cloudflare) stands in until it
  is back.
- **EDNS Client Subnet** (off by default): when you turn it on, Yeager tells
  Google only (never the other providers) the first three parts of your public
  IPv4 address (a /24), so Google can pick servers near you. To know that
  address, it asks `speed.cloudflare.com/meta` once per network you join.
  Earlier versions had it on by default; if you used one of them, your
  setting is kept, so check the DNS page if you want it off.
- **Ad and tracker blocking** (off by default): when you turn it on, Yeager
  downloads the [HaGeZi DNS blocklist](https://github.com/hagezi/dns-blocklists)
  you pick once a day from `cdn.jsdelivr.net`, or from
  `raw.githubusercontent.com` or `codeberg.org` if that fails. These sites see
  your IP address, as with any download; see the
  [jsDelivr privacy policy](https://jsdelivr.com/privacy-policy-jsdelivr-net).
  Matching happens on your computer: blocked names are answered locally and
  never sent to any DNS provider. The names under *Recently blocked* are
  kept in memory only; of blocked queries, `stats.json` keeps the count per day.
- **TCP Auto and Diagnose** (only when you use them): pings to 1.1.1.1 and
  8.8.8.8, and, for Diagnose, test uploads to `speed.cloudflare.com`.
- **Site won't open?** (only when you press Check): Yeager opens the site you
  typed as a browser would, again in other modes if the connection is cut, and
  over HTTP/3 (UDP) if the site offers it. Its name goes to your DNS server and
  the site itself, nowhere else.
- **Wi-Fi sign-in** (when DoH is on, after start and when you join a network):
  one test query to your DNS server. Only if it does not get through, Yeager
  opens `http://1.1.1.1` to see whether a sign-in page answers instead. If you
  then choose *Open sign-in page*, your browser opens
  `www.msftconnecttest.com`, the address Windows uses for this, and your DNS
  queries go unencrypted to that Wi-Fi's DNS server until you are online, or
  for 10 minutes at most.
- **ISP name** (once a few seconds after start, and when you run Diagnose): a
  request to `speed.cloudflare.com/meta`, which answers with the network
  (AS number and its owner) your connection comes from, shown in
  Settings.
- **Network card** (in Settings: when you press Refresh, and at most every
  10 minutes while Settings shows): one request to
  `speed.cloudflare.com/meta` over IPv4 and one over IPv6, to show your public
  addresses. The local addresses are read from Windows; nothing is sent for
  them.
- **Update check** (at start and every few hours, unless you turn it off under
  General → Updates): one request to `github.com` and one to `gitlab.com` to
  read the latest release number, asked again a few times within the first
  hour if neither answers. Only when you press **Update** are the new
  version and its checksum list downloaded, from whichever of the two has
  the newest version, or the other one if that fails. Both see your IP address, as with any visit; see the
  [GitHub privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement)
  and the [GitLab privacy statement](https://about.gitlab.com/privacy/).

The connection engine works locally on your own traffic and sends nothing
anywhere by itself. Yeager does not read or record the content of your
connections. With *Skipped apps* in use, it asks Windows which app opened a
connection; the answer is not kept.

---

## Tiếng Việt

_Cập nhật lần cuối: 27/12/2026_

Yeager không thu thập, lưu trữ hay gửi bất kỳ dữ liệu cá nhân nào cho tác giả.
Không có tài khoản, không thu thập dữ liệu sử dụng, không phân tích, không báo
cáo lỗi tự động và không quảng cáo.

### Dữ liệu nằm trên máy bạn

| Mục | Vị trí |
|-----|--------|
| Thiết lập (`config.json`) | `%LOCALAPPDATA%\Yeager` |
| Lựa chọn giao diện: sáng hay tối, mật độ, ngôn ngữ (`appearance.ini`) | `%APPDATA%\Yeager` |
| Bản sao lưu thiết lập TCP (`tcp-backup.json`) | `%LOCALAPPDATA%\Yeager` |
| Bản sao lưu DNS (`dns-backup.json`), dùng để trả DNS của card mạng về như cũ khi app bị tắt đột ngột, tắt máy hay đăng xuất | `%LOCALAPPDATA%\Yeager` |
| Danh sách chặn quảng cáo, theo dõi và danh sách cho phép của bạn (`allow.txt`), chỉ khi bạn bật chặn | `%LOCALAPPDATA%\Yeager\blocklists` |
| Nhật ký kiểm tra và cài bản cập nhật (`update.log`, tối đa 256 KB) | `%LOCALAPPDATA%\Yeager` |
| Số việc Yeager đã làm mỗi ngày trong 7 ngày gần nhất (`stats.json`): bốn con số một ngày, không có tên, trang hay giờ giấc nào | `%LOCALAPPDATA%\Yeager` |
| Driver mạng đã giải nén | Thư mục tạm của Windows |
| Tác vụ khởi động cùng Windows (nếu bật) | Task Scheduler, tác vụ `Yeager` |

Khi gỡ, Yeager trả lại thiết lập TCP và DNS cho Windows và xoá tác vụ khởi động
cùng Windows. Cài đặt của bạn được giữ cho lần cài sau, trừ khi bạn đánh dấu ô
xoá cài đặt lúc gỡ.

### Các kết nối Yeager tạo ra

- **DNS mã hóa** (khi bật DoH): truy vấn DNS của bạn được gửi, đã mã hóa, tới
  nhà cung cấp bạn chọn: Cloudflare (`cloudflare-dns.com`, 1.1.1.1), Google
  (`dns.google`, 8.8.8.8), AdGuard (`dns.adguard-dns.com`, 94.140.14.14),
  Quad9 (`dns.quad9.net`, 9.9.9.9), Control D (`freedns.controld.com`,
  76.76.2.0) hoặc OpenDNS (`doh.opendns.com`, 208.67.222.222), thay cho máy chủ
  DNS của nhà mạng. Mỗi nhà cung cấp thấy tên miền bạn tra và địa chỉ IP của
  bạn. Quad9 và Control D cho biết họ không lưu nhật ký truy vấn hay địa chỉ
  IP; OpenDNS do Cisco vận hành theo điều khoản dữ liệu chung của Cisco và
  không cam kết như vậy. Xem trang của
  [Cloudflare](https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/),
  [Google](https://developers.google.com/speed/public-dns/privacy),
  [AdGuard](https://adguard-dns.io/en/privacy.html),
  [Quad9](https://quad9.net/privacy/policy),
  [Control D](https://controld.com/free-dns) và
  [OpenDNS](https://www.opendns.com/consumer-terms/). Với máy chủ riêng, truy vấn
  được gửi tới địa chỉ bạn nhập. Nếu máy chủ đã chọn không trả lời, Cloudflare
  (hoặc Google, khi bạn chọn Cloudflare) tạm thay cho tới khi nó trở lại.
- **EDNS Client Subnet** (mặc định tắt): khi bạn bật, Yeager chỉ gửi cho Google
  (không gửi nhà cung cấp nào khác) ba phần đầu địa chỉ IPv4 công cộng của bạn
  (một dải /24), để Google chọn máy chủ gần bạn. Để biết địa chỉ đó, Yeager
  hỏi `speed.cloudflare.com/meta` một lần cho mỗi mạng bạn vào.
  Các bản trước bật sẵn; nếu bạn từng dùng một bản đó, thiết lập của bạn được
  giữ, nên hãy xem trang DNS nếu muốn tắt.
- **Chặn quảng cáo và theo dõi** (mặc định tắt): khi bạn bật, Yeager tải
  [danh sách chặn HaGeZi](https://github.com/hagezi/dns-blocklists) bạn chọn
  mỗi ngày một lần từ `cdn.jsdelivr.net`, hoặc từ `raw.githubusercontent.com`
  hay `codeberg.org` nếu lỗi. Các trang này thấy địa chỉ IP của bạn như mọi lần
  tải; xem [chính sách của jsDelivr](https://jsdelivr.com/privacy-policy-jsdelivr-net).
  Việc so khớp diễn ra trên máy bạn: tên miền bị chặn được trả lời ngay tại
  máy, không gửi tới nhà cung cấp DNS nào. Các tên ở mục *Vừa bị chặn* chỉ nằm trong
  bộ nhớ; về truy vấn bị chặn, `stats.json` chỉ giữ số lượng mỗi ngày.
- **TCP Tự động và Chẩn đoán** (chỉ khi bạn dùng): ping tới 1.1.1.1 và 8.8.8.8,
  và với Chẩn đoán là các lần tải lên thử tới `speed.cloudflare.com`.
- **Trang không vào được?** (chỉ khi bạn bấm Kiểm tra): Yeager mở trang bạn nhập
  như trình duyệt, mở lại bằng chế độ khác nếu kết nối bị cắt, và thử qua HTTP/3
  (UDP) nếu trang có hỗ trợ. Tên trang chỉ gửi tới máy chủ DNS của bạn và chính
  trang đó.
- **Wi-Fi cần đăng nhập** (khi bật DoH, lúc mở Yeager và khi bạn vào một mạng):
  một truy vấn thử tới máy chủ DNS của bạn. Chỉ khi truy vấn đó không qua được,
  Yeager mở `http://1.1.1.1` để xem có trang đăng nhập nào trả lời thay không.
  Nếu bạn chọn *Mở trang đăng nhập*, trình duyệt mở `www.msftconnecttest.com`,
  địa chỉ Windows dùng cho việc này, và truy vấn DNS của bạn đi không mã hóa tới
  máy chủ DNS của Wi-Fi đó cho tới khi bạn vào được mạng, lâu nhất 10 phút.
- **Tên nhà mạng** (một lần vài giây sau khi mở, và khi bạn bấm Chẩn đoán):
  một yêu cầu tới `speed.cloudflare.com/meta`, trả về mạng (số AS và đơn vị sở
  hữu) mà kết nối của bạn đi ra, hiện ở Cài đặt.
- **Thẻ thông tin mạng** (ở Cài đặt: khi bạn bấm Làm mới, và tối đa 10 phút
  một lần khi đang mở Cài đặt): một yêu cầu tới
  `speed.cloudflare.com/meta` qua IPv4 và một qua IPv6, để hiện địa chỉ công
  cộng của bạn. Địa chỉ nội bộ đọc từ Windows, không gửi gì đi.
- **Kiểm tra cập nhật** (khi mở và vài giờ một lần, trừ khi bạn tắt ở Chung
  → Cập nhật): một yêu cầu tới `github.com` và một tới `gitlab.com` để đọc số
  phiên bản mới nhất, hỏi lại vài lần trong giờ đầu nếu cả hai không trả lời. Chỉ khi bạn bấm **Cập nhật** thì bản mới và danh
  sách mã kiểm tra mới được tải, từ nơi có bản mới nhất, hoặc nơi còn lại nếu nơi đó lỗi. Cả hai thấy địa chỉ IP
  của bạn như mọi lần truy cập; xem
  [tuyên bố quyền riêng tư của GitHub](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement)
  và [của GitLab](https://about.gitlab.com/privacy/).

Engine kết nối chỉ làm việc cục bộ trên lưu lượng của chính bạn và không tự gửi
gì đi đâu. Yeager không đọc hay ghi lại nội dung kết nối của bạn. Khi bạn
dùng *Ứng dụng bỏ qua*, nó hỏi Windows ứng dụng nào mở kết nối và không lưu lại
câu trả lời.
