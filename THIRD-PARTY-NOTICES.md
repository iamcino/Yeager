# Third-party notices · Thông báo phần mềm bên thứ ba

**English** · [Tiếng Việt](#tiếng-việt)

Yeager's own source code is licensed under the [PolyForm Noncommercial 1.0.0](LICENSE). The
Yeager binaries also contain or are built with the third-party components below,
which remain under their own licenses. Full license texts are in the
[`licenses/`](licenses) folder.

## Components shipped inside `yeager.exe`

### WinDivert 2.2

- **Files:** `assets/engine/WinDivert.dll`, `assets/engine/WinDivert64.sys`
  (embedded in `yeager.exe` and `levi.exe` and unpacked at runtime)
- **Copyright:** © basil00 and WinDivert contributors
- **License:** GNU Lesser General Public License v3 (Yeager uses WinDivert under
  the LGPL v3 option of its LGPL v3 / GPL v2 dual license).
  See [`licenses/LGPL-3.0.txt`](licenses/LGPL-3.0.txt) and
  [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt).
- **Source:** <https://github.com/basil00/WinDivert>
- WinDivert is used unmodified, as a separate DLL and driver. You may replace
  the embedded copies with your own build of WinDivert by placing your files in
  `assets/engine/` and rebuilding Yeager from source.

### Slint 1.19

- **Use:** user interface toolkit
- **Copyright:** © SixtyFPS GmbH
- **License:** Slint Royalty-free Desktop, Mobile, and Web Applications License
  2.0 (Slint is triple-licensed as GPL-3.0-only, Royalty-free 2.0 or the Slint
  Software License; Yeager uses the Royalty-free 2.0 option). See
  [`licenses/Slint-Royalty-free-2.0.md`](licenses/Slint-Royalty-free-2.0.md).
  The attribution this license requires is the "Made with Slint" badge shown in
  [README.md](README.md) and on the release page.
- **Source:** <https://github.com/slint-ui/slint>

### Inter

- **Files:** `Inter-Regular.ttf`, `Inter-Medium.ttf`, `Inter-SemiBold.ttf`,
  `Inter-Bold.ttf`, shipped in the Cino-UI kit (`ui/fonts/`) and embedded in
  the app
- **Copyright:** © 2016 The Inter Project Authors
  (<https://github.com/rsms/inter>)
- **License:** SIL Open Font License 1.1. See
  [`licenses/OFL-1.1.txt`](licenses/OFL-1.1.txt).

### Fluent UI System Icons

- **Use:** the one-colour arrows and buttons inside Cino-UI controls (row
  chevrons, close and remove buttons), shipped in the Cino-UI kit
  (`ui/fluent.slint`) and embedded in the app
- **Copyright:** © 2020 Microsoft Corporation
- **License:** MIT. See
  [`licenses/MIT-Fluent-UI-System-Icons.txt`](licenses/MIT-Fluent-UI-System-Icons.txt).
- **Source:** <https://github.com/microsoft/fluentui-system-icons>

### Rust crates

Yeager links a number of open-source Rust crates from
[crates.io](https://crates.io). At version 1.4.0 their licenses are:

| License | Notable crates |
|---------|----------------|
| MIT OR Apache-2.0 (most crates) | `serde`, `serde_json`, `wgpu`, `futures-util`, `hickory-proto`, `hickory-net`, `tray-icon`, `muda`, `windows-sys`, `raw-window-handle`, `rustls-platform-verifier` |
| MIT | `tokio`, `lru` and others |
| Apache-2.0 OR ISC OR MIT | `rustls` |
| ISC AND (Apache-2.0 OR ISC) and, for the AWS-LC code it builds, MIT and BSD-3-Clause | `aws-lc-rs`, `aws-lc-sys` |
| ISC | `rustls-webpki`, `untrusted`, `libloading` |
| Apache-2.0 | `winit`, `glutin`, `accesskit_winit`, `unicode-linebreak` |
| BSD-3-Clause | `tiny-skia`, `subtle` |
| Zlib | `foldhash`, `slotmap`, `zlib-rs` |
| BSL-1.0 | `clipboard-win`, `error-code` |
| Unicode-3.0 | `icu_*`, `zerovec`, `tinystr` and related Unicode data crates |
| CDLA-Permissive-2.0 | `webpki-roots` (Mozilla's list of certificate authorities) |
| Unlicense OR MIT | `memchr`, `aho-corasick` |

The license of every crate is recorded in its own package metadata. To produce
a complete, per-crate list with full texts, run
[`cargo about`](https://github.com/EmbarkStudios/cargo-about) or
`cargo license` in the repository root. The Apache License 2.0 text is in
[`licenses/Apache-2.0.txt`](licenses/Apache-2.0.txt); the MIT, BSD, ISC, Zlib
and BSL notices require keeping each crate's copyright line, which these tools
collect.

## Data downloaded at runtime (not shipped)

### HaGeZi DNS Blocklists

- **Use:** the optional ad and tracker blocking. Off by default; when you turn
  it on, Yeager downloads the list you pick (the `wildcard/*-onlydomains.txt`
  files) into `%LOCALAPPDATA%\Yeager\blocklists` and refreshes it daily. The
  lists are not part of `yeager.exe` or the installer and are used unmodified.
- **Copyright:** © Gerd Hagezi and contributors
- **License:** GNU General Public License v3. See
  [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt).
- **Source:** <https://github.com/hagezi/dns-blocklists>

## Names and artwork

The names "Yeager", "Levi", "Erwin" and "Hange" are fan references to *Attack on Titan* (*Shingeki no Kyojin*) by
Hajime Isayama, published by Kodansha. Yeager is an independent project and is
not affiliated with or endorsed by the creator, the publisher or any licensee.
All trademarks belong to their respective owners. The wing logo
(`assets/logo/yeager.svg`) and the ad-blocking mark (`assets/logo/adblock.svg`)
are original artwork made for Yeager. Yeager is not affiliated with or endorsed
by any DNS provider it lists (Cloudflare, Google Public DNS, AdGuard DNS, Quad9,
Control D, OpenDNS). Each icon in `assets/dns/` only names that provider's
server. Every icon sits on the same square canvas beside the provider's name set
in Inter, so the list reads as one style; the artwork itself is not changed:

- Cloudflare: `cloudflare.svg` is the cloud from Cloudflare's color logo in its own
  repository `cloudflare/workerd` (`site/public/brand/cloudflare-logo-color.svg`,
  commit a28e38f), without the wordmark. Cloudflare and the Cloudflare logo are
  trademarks of Cloudflare, Inc.
- Google Public DNS: `google-public-dns.svg` is the Google Public DNS server icon,
  redrawn as vector shapes. Google is a trademark of Google LLC.
- AdGuard DNS: `adguard-dns.svg` is the blue cloud and check from the AdGuard DNS
  logo in AdGuard's repository `AdguardTeam/KnowledgeBaseDNS` (`static/img/logo.svg`,
  commit fe8af01), without the wordmark. TM and © Adguard Software Ltd.
- Quad9: `quad9.svg` is the Quad9 icon from Simple Icons
  (<https://github.com/simple-icons/simple-icons>, `icons/quad9.svg`, CC0 1.0) in
  Quad9's brand color #DC205E. Quad9 is a trademark of the Quad9 Foundation.
- Control D: `controld.svg` and `controld-dark.svg` are the Control D mark, redrawn
  as vector shapes from the published icon (navy on light, light blue on dark).
  Control D is a trademark of Control D Inc.
- OpenDNS: `opendns.svg` is the OpenDNS icon from selfh.st/icons
  (<https://github.com/selfhst/icons>, `svg/opendns.svg`), licensed under CC BY 4.0
  (<https://creativecommons.org/licenses/by/4.0/>); it is placed on the square
  canvas with a margin and otherwise unchanged. OpenDNS is a trademark of Cisco
  Systems, Inc.

---

## Tiếng Việt

Mã nguồn của Yeager theo [Giấy phép PolyForm Noncommercial 1.0.0](LICENSE). Các file chạy của Yeager còn
chứa hoặc được build cùng những thành phần bên thứ ba dưới đây, và các thành
phần này giữ nguyên giấy phép riêng. Toàn văn giấy phép nằm trong thư mục
[`licenses/`](licenses).

### Thành phần nằm trong `yeager.exe`

**WinDivert 2.2**
- File: `assets/engine/WinDivert.dll`, `assets/engine/WinDivert64.sys` (nhúng
  trong `yeager.exe` và `levi.exe`, giải nén khi chạy).
- Bản quyền: © basil00 và các tác giả WinDivert.
- Giấy phép: GNU LGPL v3 (WinDivert có giấy phép kép LGPL v3 / GPL v2, Yeager
  dùng theo LGPL v3). Xem [`licenses/LGPL-3.0.txt`](licenses/LGPL-3.0.txt) và
  [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt).
- Mã nguồn: <https://github.com/basil00/WinDivert>
- WinDivert được dùng nguyên bản, dưới dạng DLL và driver riêng. Bạn có thể thay
  bằng bản WinDivert tự build bằng cách đặt file vào `assets/engine/` và build
  lại Yeager từ mã nguồn.

**Slint 1.19**
- Dùng cho: giao diện người dùng.
- Bản quyền: © SixtyFPS GmbH.
- Giấy phép: Slint Royalty-free License 2.0 (Slint có ba lựa chọn giấy phép:
  GPL-3.0-only, Royalty-free 2.0 hoặc Slint Software License; Yeager dùng
  Royalty-free 2.0). Xem
  [`licenses/Slint-Royalty-free-2.0.md`](licenses/Slint-Royalty-free-2.0.md).
  Giấy phép này yêu cầu ghi công, được đáp ứng bằng huy hiệu "Made with Slint"
  trong [README](README.vi.md) và trên trang phát hành.
- Mã nguồn: <https://github.com/slint-ui/slint>

**Inter**
- File: `Inter-Regular.ttf`, `Inter-Medium.ttf`, `Inter-SemiBold.ttf`,
  `Inter-Bold.ttf`, có sẵn trong bộ Cino-UI (`ui/fonts/`) và nhúng trong app.
- Bản quyền: © 2016 The Inter Project Authors (<https://github.com/rsms/inter>).
- Giấy phép: SIL Open Font License 1.1. Xem
  [`licenses/OFL-1.1.txt`](licenses/OFL-1.1.txt).

**Fluent UI System Icons**
- Dùng cho: mũi tên và nút một màu bên trong các control của Cino-UI (mũi tên
  cuối hàng, nút đóng và nút xóa), có sẵn trong bộ Cino-UI (`ui/fluent.slint`)
  và nhúng trong app.
- Bản quyền: © 2020 Microsoft Corporation.
- Giấy phép: MIT. Xem
  [`licenses/MIT-Fluent-UI-System-Icons.txt`](licenses/MIT-Fluent-UI-System-Icons.txt).
- Mã nguồn: <https://github.com/microsoft/fluentui-system-icons>

**Các thư viện Rust**

Yeager dùng nhiều thư viện Rust mã nguồn mở từ crates.io, phần lớn theo
MIT hoặc Apache-2.0; một số theo ISC, BSD-3-Clause, Zlib, BSL-1.0, Unicode-3.0
(xem bảng ở phần tiếng Anh). Để có danh sách đầy đủ kèm toàn văn giấy phép của
từng thư viện, chạy `cargo about` hoặc `cargo license` ở thư mục gốc.

### Dữ liệu tải về khi chạy (không đóng gói)

**HaGeZi DNS Blocklists**
- Dùng cho: tính năng chặn quảng cáo và theo dõi (tùy chọn, mặc định tắt). Khi
  bạn bật, Yeager tải danh sách bạn chọn (các file `wildcard/*-onlydomains.txt`)
  về `%LOCALAPPDATA%\Yeager\blocklists` và cập nhật mỗi ngày. Các danh sách
  không nằm trong `yeager.exe` hay bộ cài và được dùng nguyên bản.
- Bản quyền: © Gerd Hagezi và các cộng tác viên.
- Giấy phép: GNU GPL v3. Xem [`licenses/GPL-3.0.txt`](licenses/GPL-3.0.txt).
- Mã nguồn: <https://github.com/hagezi/dns-blocklists>

### Tên gọi và hình ảnh

Các tên "Yeager", "Levi", "Erwin" và "Hange" là sự tri ân dành cho *Attack on Titan* (*Shingeki no Kyojin*) của tác
giả Hajime Isayama, do Kodansha phát hành. Yeager là dự án độc lập, không liên
kết và không được tác giả, nhà phát hành hay bên được cấp phép nào bảo trợ. Mọi
nhãn hiệu thuộc về chủ sở hữu tương ứng. Logo đôi cánh (`assets/logo/yeager.svg`)
và biểu tượng chặn quảng cáo (`assets/logo/adblock.svg`) là hình vẽ riêng của
Yeager. Yeager không liên kết và không được nhà cung cấp DNS nào trong danh sách
bảo trợ (Cloudflare, Google Public DNS, AdGuard DNS, Quad9, Control D, OpenDNS).
Mỗi biểu tượng trong `assets/dns/` chỉ để gọi tên máy chủ của bên đó. Các biểu
tượng đặt trên cùng một khung vuông, cạnh tên nhà cung cấp viết bằng font Inter,
để danh sách đồng bộ một kiểu; bản thân hình vẽ không bị thay đổi:

- Cloudflare: `cloudflare.svg` là đám mây trong logo màu của Cloudflare, lấy từ kho
  `cloudflare/workerd` của chính Cloudflare (`site/public/brand/cloudflare-logo-color.svg`,
  commit a28e38f), bỏ phần chữ. Cloudflare và logo Cloudflare là nhãn hiệu của
  Cloudflare, Inc.
- Google Public DNS: `google-public-dns.svg` là biểu tượng máy chủ của Google Public
  DNS, vẽ lại thành hình vector. Google là nhãn hiệu của Google LLC.
- AdGuard DNS: `adguard-dns.svg` là đám mây xanh và dấu tích trong logo AdGuard DNS,
  lấy từ kho `AdguardTeam/KnowledgeBaseDNS` của AdGuard (`static/img/logo.svg`, commit
  fe8af01), bỏ phần chữ. TM and © Adguard Software Ltd.
- Quad9: `quad9.svg` là biểu tượng Quad9 từ Simple Icons
  (<https://github.com/simple-icons/simple-icons>, `icons/quad9.svg`, CC0 1.0) với màu
  thương hiệu #DC205E của Quad9. Quad9 là nhãn hiệu của Quad9 Foundation.
- Control D: `controld.svg` và `controld-dark.svg` là biểu tượng Control D, vẽ lại thành
  hình vector từ biểu tượng công bố (xanh đậm trên nền sáng, xanh nhạt trên nền tối).
  Control D là nhãn hiệu của Control D Inc.
- OpenDNS: `opendns.svg` là biểu tượng OpenDNS từ selfh.st/icons
  (<https://github.com/selfhst/icons>, `svg/opendns.svg`), cấp phép CC BY 4.0
  (<https://creativecommons.org/licenses/by/4.0/>); chỉ đặt vào khung vuông có lề,
  ngoài ra giữ nguyên. OpenDNS là nhãn hiệu của Cisco Systems, Inc.
