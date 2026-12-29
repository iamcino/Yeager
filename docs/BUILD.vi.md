# Build và phát hành

[English](BUILD.md) · **Tiếng Việt**

Cách build Yeager, ký số và phát hành. Bên trong hoạt động thế nào thì xem
[Thiết kế](DESIGN.vi.md).

## Build từ mã nguồn

Cần Windows 11, [bộ công cụ Rust](https://rustup.rs) và một trình biên dịch tài
nguyên: `rc.exe` của Windows SDK, hoặc `windres` nếu dùng toolchain GNU.

```powershell
python build.py                  # build và chép ứng dụng ra dist\yeager.exe
cargo test --workspace           # cần cửa sổ dòng lệnh có quyền quản trị
copy dist\yeager.exe dist\yeager-setup.exe   # mang tên này thì là bộ cài
cargo build --release -p levi    # levi.exe, engine không cần giao diện
```

Trên Linux, `cargo check --target x86_64-pc-windows-gnu` kiểm tra kiểu cho bản
Windows (cần `mingw-w64`).

## Ảnh và icon

```bash
cargo run --release -p yeager-shots -- assets/screenshots --screens home,engine,tcp,dns,adblock,general --scale 2 --material lacquer
```

Lệnh này vẽ ảnh README từ chính giao diện của ứng dụng với dữ liệu mẫu, đủ sáng
và tối, tiếng Việt và tiếng Anh. Không cần cửa sổ và chạy được trên Linux. Trang
web lấy chính các file này từ `master`, nên hãy giữ nguyên tên.

`--material` là giao diện mà máy cài mới bắt đầu: `wool` mùa Noel, `lacquer` dịp Tết, còn lại
là sứ (bỏ tham số này). Dùng `glass`, `paper`, `ink`, `cinder`, `classic` cũng được.
`--film X,Y` bấm vào điểm đó và lưu các khung hình tiếp theo,
`--hover X,Y` để con trỏ đứng ở đó.

Bốn ảnh `classic-*` của README là `home` với `--material classic`, đổi tên.

`tools/wing.py` vẽ chiếc cánh theo từng chất liệu, cho app và làm icon của file
exe cùng các shortcut (cần numpy, scipy và Pillow). `RELEASE` trong đó là icon
của bản phát hành kế tiếp.
`tools/route_map.py` vẽ thị trấn ở Trang chính, `tools/crafts.py` là cách làm từng chất liệu,
`tools/festive.py` và `tools/tet.py` vẽ phần thêm vào dịp Noel và Tết.

## Thư viện phụ thuộc

`deps.yml` mỗi ngày mở một pull request nâng crate và Rust lên bản tương thích mới
nhất. Cino-UI được ghim và nâng bằng tay. `crates/icu-segmenter-data` là bản rút
gọn của một crate: `python3 tools/trim_icu_data.py` tạo lại nó theo phiên bản
trong `Cargo.lock` (xem [Dung lượng](DESIGN.vi.md#4-dung-lượng)).

## Phát hành

1. Đặt phiên bản trong `Cargo.toml` (`[workspace.package]`) rồi cập
   nhật `Cargo.lock`.
2. Trong `CHANGELOG.md` và `CHANGELOG.vi.md`, chuyển phần *Unreleased* xuống dưới
   `## [x.y.z] - YYYY-MM-DD` và sửa các link so sánh. Ghi chú phát hành lấy từ hai
   mục này.
3. Merge vào `master` khi `CI` của pull request đã đạt.
   CI chỉ thử phần mà thay đổi có thể ảnh hưởng (`tools/ci_scope.py`). Muốn thử tất cả và
   lấy một bản `yeager.exe` thì chạy tay ở trang Actions.
4. Đẩy tag `v<phiên bản>`. `release.yml` sẽ build, ký và đăng. Chạy tay với
   `dry_run` để build và đóng gói mà không đăng.
5. Chép sang GitLab: `python tools\mirror-to-gitlab.py -Push`.

Mỗi bản phát hành có các file sau:

| File | Dùng để |
|---|---|
| `Yeager-Setup-<phiên bản>.exe` | Bộ cài: chính là file `yeager.exe`, mang tên này thì nó tự cài |
| `yeager-setup.exe` | Chính bộ cài đó dưới một tên không đổi, cho các link tới bản mới nhất |
| `Yeager-<phiên bản>-portable-x64.zip` | Chạy không cần cài |
| `yeager.exe` | Trình cập nhật trong ứng dụng |
| `SHA256SUMS.txt` | Kiểm tra các file trên |
| `LICENSE`, `THIRD-PARTY-NOTICES.md` | Giấy phép |
| `virustotal-v<phiên bản>.json` | Báo cáo quét, thêm vào sau, chỉ có trên GitHub |

`tools/release_assets.py` kiểm tra bộ file trước và sau khi đăng, thiếu file thì
lần chạy báo lỗi.

## Ký số

Bản phát hành được ký bằng chứng chỉ riêng của dự án (ECDSA P-256, SHA-256, dấu
thời gian RFC 3161), [`Yeager-codesign.cer`](signing/Yeager-codesign.cer). Các
script từ chối file ký bằng khóa khác. Thumbprint hiện tại:
`9131F99C0B198E81FBA0F5818D0637B4A14D4CF1`.

| Script trong `tools/signing` | Việc nó làm |
|---|---|
| `new-cert.py` | Tạo chứng chỉ: khóa vào `CurrentUser\My`, một bản PFX vào `.signing\` (git bỏ qua), mật khẩu ngẫu nhiên vào `%LOCALAPPDATA%\Yeager-signing` (DPAPI), file `.cer` công khai vào `docs\signing\` |
| `sign.py` | Ký và đóng dấu thời gian một file |
| `verify.py` | Kiểm tra chữ ký với thumbprint đã ghim |
| `ci-secrets.py` | Lần lượt đưa các secret của CI vào clipboard, xong thì xóa |
| `trust-dev.py` | Cho máy tin chứng chỉ này, chỉ dùng trên máy phát triển |

> [!IMPORTANT]
> Hãy sao lưu file PFX và mật khẩu của nó, ví dụ trong trình quản lý mật khẩu. Bản
> DPAPI chỉ mở được bằng đúng tài khoản Windows đó trên đúng máy đó. Mất mật khẩu
> thì phải chuyển sang chứng chỉ mới, như đã xảy ra tháng 11/2026.

**Chuyển sang chứng chỉ mới:** chạy `new-cert.py -Force`, commit file `.cer` mới,
sửa thumbprint trong `SECURITY.md`, `docs/troubleshooting*.md`, trang này và
các workflow có ghi nó, rồi cập nhật `CODESIGN_PFX_BASE64` và `CODESIGN_PFX_PASSWORD` trong
environment `release` của GitHub. Giữ thumbprint cũ trong `SECURITY.md`.

## GitHub và GitLab

[GitHub](https://github.com/iamcino/Yeager) là repo chính: issue, pull request, CI
và bản phát hành. [GitLab](https://gitlab.com/cino-group/yeager) là bản sao có cùng
`master`, tag `v*` và file phát hành, cho người dùng mạng không vào được GitHub. Job
CI duy nhất ở đó kiểm tra `master` hai bên giống nhau.

`tools/mirror-to-gitlab.py` cập nhật GitLab sau mỗi lần merge hoặc phát hành:

```powershell
python tools\mirror-to-gitlab.py                   # xem trước sẽ làm gì
python tools\mirror-to-gitlab.py -Push             # thực hiện
python tools\mirror-to-gitlab.py -Tag v1.7.1 -Push # một bản phát hành
```

Script không bao giờ ghi đè: nếu GitLab có commit, tag hoặc file khác với GitHub,
nó dừng và báo lỗi. Token (scope `api`) lấy từ `GITLAB_TOKEN` hoặc
`%LOCALAPPDATA%\Yeager-signing\gitlab-token.clixml`. Chạy lại lần nữa cũng không
thay đổi gì.

Link tới bộ cài mới nhất trên GitLab là
`https://gitlab.com/cino-group/yeager/-/releases/permalink/latest/downloads/Yeager-Setup.exe`.
