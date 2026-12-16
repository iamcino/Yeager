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

### Slint 1.18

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

### Rust crates

Yeager links a number of open-source Rust crates from
[crates.io](https://crates.io). At version 1.0.0 their licenses are:

| License | Notable crates |
|---------|----------------|
| MIT OR Apache-2.0 (most crates) | `serde`, `serde_json`, `futures-util`, `hickory-proto`, `hickory-net`, `tray-icon`, `muda`, `windows-sys`, `raw-window-handle`, `rustls-platform-verifier` |
| MIT | `tokio`, `lru` and others |
| Apache-2.0 OR ISC OR MIT | `rustls` |
| Apache-2.0 AND ISC | `ring` |
| ISC | `rustls-webpki`, `untrusted`, `libloading` |
| Apache-2.0 | `winit`, `glutin`, `accesskit_winit`, `unicode-linebreak` |
| BSD-3-Clause | `tiny-skia`, `subtle` |
| Zlib | `foldhash`, `slotmap`, `zlib-rs` |
| BSL-1.0 | `clipboard-win`, `error-code` |
| Unicode-3.0 | `icu_*`, `zerovec`, `tinystr` and related Unicode data crates |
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
Control D, OpenDNS). Each logo in `assets/dns/` only names that provider's
server, and is used as published by its owner:

- Cloudflare: `cloudflare.svg` is Cloudflare's color logo from its own repository
  `cloudflare/workerd` (`site/public/brand/cloudflare-logo-color.svg`, commit
  a28e38f). `cloudflare-dark.svg` is the same file with the dark wordmark set to
  white for dark mode, as in Cloudflare's own white-text version. Cloudflare and
  the Cloudflare logo are trademarks of Cloudflare, Inc.
- AdGuard DNS: `adguard-dns.svg` and `adguard-dns-dark.svg` are unaltered copies of
  the AdGuard DNS logo from AdGuard's repository `AdguardTeam/KnowledgeBaseDNS`
  (`static/img/logo.svg` and `logo_dark.svg`, commit fe8af01). TM and © Adguard
  Software Ltd.
- Quad9: `quad9.svg` and `quad9-dark.svg` are unaltered copies of the Quad9 logo
  from Quad9's repository `Quad9DNS/documentation` (`docs/images/quad9_logo_dark.svg`
  and `quad9_logo_light.svg`, commit 66107219). Quad9 is a trademark of the Quad9
  Foundation.
- Google Public DNS, Control D and OpenDNS are shown by name only.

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

**Slint 1.18**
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
Mỗi logo trong `assets/dns/` chỉ để gọi tên máy chủ của bên đó, và được dùng
đúng như chủ sở hữu công bố:

- Cloudflare: `cloudflare.svg` là logo màu của Cloudflare lấy từ kho
  `cloudflare/workerd` của chính Cloudflare (`site/public/brand/cloudflare-logo-color.svg`,
  commit a28e38f). `cloudflare-dark.svg` là cùng file đó với chữ tối đổi sang trắng
  cho chế độ tối, giống bản chữ trắng của Cloudflare. Cloudflare và logo Cloudflare
  là nhãn hiệu của Cloudflare, Inc.
- AdGuard DNS: `adguard-dns.svg` và `adguard-dns-dark.svg` là bản sao nguyên vẹn logo
  AdGuard DNS từ kho `AdguardTeam/KnowledgeBaseDNS` của AdGuard (`static/img/logo.svg`
  và `logo_dark.svg`, commit fe8af01). TM and © Adguard Software Ltd.
- Quad9: `quad9.svg` và `quad9-dark.svg` là bản sao nguyên vẹn logo Quad9 từ kho
  `Quad9DNS/documentation` của Quad9 (`docs/images/quad9_logo_dark.svg` và
  `quad9_logo_light.svg`, commit 66107219). Quad9 là nhãn hiệu của Quad9 Foundation.
- Google Public DNS, Control D và OpenDNS chỉ hiện bằng tên.
