# Build và phát hành

[English](BUILD.md) · **Tiếng Việt**

Cách build Yeager từ mã nguồn, ký số và phát hành. GitHub là repo chính và là
nơi phát hành; GitLab được giữ làm bản sao của cùng các commit, tag và file phát
hành, với đầu nhánh master của hai nơi luôn bằng nhau. Muốn biết Yeager hoạt động
bên trong ra sao, xem [tài liệu thiết kế](DESIGN.vi.md).

## Build từ mã nguồn

Cần Windows 11, [bộ công cụ Rust](https://rustup.rs) và một trình biên dịch tài
nguyên để nhúng biểu tượng và manifest quyền Admin: `rc.exe` của Windows SDK
cho toolchain MSVC, hoặc `windres` từ
[w64devkit](https://github.com/skeeto/w64devkit) hay MSYS2 cho toolchain GNU.

```powershell
python build.py                      # build và chép ứng dụng ra dist\yeager.exe

cargo build --release            # target\release\yeager.exe
cargo build --release -p levi    # target\release\levi.exe, engine bản dòng lệnh
cargo test --workspace --exclude levi
```

Test của `yeager` cần cửa sổ dòng lệnh có quyền Admin, vì file test mang cùng
manifest quyền Admin như ứng dụng.

Build bộ cài bằng [Inno Setup](https://jrsoftware.org/isinfo.php) 6 trở lên:

```powershell
iscc installer\setup.iss         # dist\Yeager-Setup-<phiên bản>.exe
```

Từ Linux có thể kiểm tra kiểu cho bản Windows bằng
`cargo check --target x86_64-pc-windows-gnu` (cần `mingw-w64`).

Logo là file vector `assets/logo/yeager.svg`. `tools/make_icons.py` vẽ nó ra
ảnh gốc 1024 px và mọi kích thước biểu tượng (cần Pillow, numpy và
`rsvg-convert`).

## Ký số

Bản phát hành được ký bằng chứng chỉ tự cấp của dự án (ECDSA P-256, SHA-256,
dấu thời gian RFC 3161). Chứng chỉ công khai là
[`docs/signing/Yeager-codesign.cer`](signing/Yeager-codesign.cer); thumbprint
của nó được ghim cho mọi chữ ký, nên các script ký từ chối file ký bằng khóa
khác. Thumbprint hiện tại: `9131F99C0B198E81FBA0F5818D0637B4A14D4CF1`.

Các script nằm trong `tools/signing`:

| Script | Việc nó làm |
|---|---|
| `new-cert.py` | Tạo chứng chỉ mới: khóa vào `CurrentUser\My` (không xuất ra được), một bản PFX vào `.signing\` (bị git bỏ qua) với mật khẩu ngẫu nhiên lưu ở `%LOCALAPPDATA%\Yeager-signing` (DPAPI), và file `.cer` công khai vào `docs\signing\`. |
| `sign.py` | Ký và đóng dấu thời gian một file, bằng khóa trong kho chứng chỉ hoặc `-PfxPath`. |
| `verify.py` | Kiểm tra chữ ký với thumbprint đã ghim, có thể ghi báo cáo JSON. |
| `ci-secrets.py` | Lần lượt đưa các giá trị cho CI (`CODESIGN_PFX_BASE64`, `CODESIGN_PFX_PASSWORD`, `CODESIGN_EXPECTED_THUMBPRINT`) vào clipboard để dán, rồi xóa clipboard. |
| `trust-dev.py` | Cho máy phát triển tin chứng chỉ này. Chỉ dùng trên máy phát triển. |

> [!IMPORTANT]
> Hãy sao lưu file PFX và mật khẩu của nó ở nơi an toàn, ví dụ trình quản lý
> mật khẩu. Bản DPAPI chỉ đọc được bởi đúng user Windows đó trên đúng máy đó,
> và mất mật khẩu nghĩa là phải chuyển sang chứng chỉ mới, như đã xảy ra vào
> tháng 11/2026.

**Đổi chứng chỉ:** chạy `new-cert.py -Force`, commit file `.cer` mới, cập nhật
thumbprint trong `SECURITY.md`, các README và changelog, rồi cập nhật hai secret
`CODESIGN_PFX_BASE64` và `CODESIGN_PFX_PASSWORD` trong Environment `release` của GitHub mà
`.github/workflows/release.yml` dùng. Job mirror bên GitLab không giữ secret ký nào. Giữ thumbprint cũ trong
`SECURITY.md` để người dùng vẫn kiểm tra được các bản tải cũ.

## Yeager nằm ở đâu

| | |
|---|---|
| [github.com/iamcino/Yeager](https://github.com/iamcino/Yeager) | Repo chính: issue, pull request, bộ CI trong `.github/workflows/ci.yml` và workflow build, ký và phát hành trong `.github/workflows/release.yml`. |
| [gitlab.com/cino-group/yeager](https://gitlab.com/cino-group/yeager) | Bản sao công khai: cùng các commit `master` và tag `v*`. `.gitlab-ci.yml` của nó chỉ chạy job `mirror-integrity`, job này báo lỗi khi đầu nhánh `master` của GitLab khác GitHub. |

Job mirror bên GitLab (`.gitlab-ci.yml`, quyết định của owner 2026-12-10) kiểm tra đầu nhánh `master` của hai nơi bằng nhau; nó không chạy job check, guard, phát hành hay VirusTotal nào và không giữ secret ký. Trước đây `tools/sync-github.py` đẩy `master` của GitLab và các tag `v*` sang GitHub trong luồng lấy GitLab làm chính cũ; giờ nó là script legacy, còn việc đẩy mirror từ GitHub sang GitLab và đồng bộ file phát hành trên GitLab thuộc gói CI/tooling riêng.

## Các bước phát hành

1. Đặt phiên bản trong `Cargo.toml` (`[workspace.package] version`).
2. Viết mục mới ở cả `CHANGELOG.md` và `CHANGELOG.vi.md` dưới tiêu đề
   `## [x.y.z] - YYYY-MM-DD`. Ghi chú phát hành được lấy từ đây.
3. Merge vào `master` trên GitHub và chờ workflow `CI` chạy qua: các job `check`, junk guard và author guard (author guard chỉ chạy khi đẩy lên `master`).
4. Đẩy tag `v<phiên bản>` lên GitHub, hoặc chạy thủ công workflow `Release` với tag đó. `.github/workflows/release.yml` build, ký và đăng bản phát hành GitHub, với ghi chú lấy từ cả hai changelog.
5. Workflow `VirusTotal reference` quét bản phát hành GitHub và đính kèm báo cáo. GitLab giữ bản sao git; job `mirror-integrity` kiểm tra đầu nhánh `master` của GitLab bằng với GitHub.

Mỗi bản phát hành có cùng bộ file ở cả hai nơi: `Yeager-Setup-<phiên bản>.exe`,
`Yeager-<phiên bản>-portable-x64.zip`, file `yeager.exe` riêng mà trình cập nhật
trong ứng dụng tải về, `SHA256SUMS.txt`, các báo cáo `*-signature.json`,
`Yeager-codesign.cer`, `LICENSE` và `THIRD-PARTY-NOTICES.md`. Trên GitHub còn
có thêm báo cáo VirusTotal (`virustotal-v<phiên bản>.json`) được đính kèm sau.

> **Tài liệu tham khảo luồng phát hành thủ công cũ (legacy).** Hai mục bên dưới mô tả
> luồng thủ công lấy GitLab làm chính trước khi lật: `tools/release-gitlab.py` build, ký và
> tạo bản phát hành cùng tag trên GitLab; `tools/sync-github.py` mirror `master`
> và tag sang GitHub; `tools/release-github.py` tải bản phát hành GitLab về và đăng lại
> trên GitHub. Đường dẫn chính hiện tại là workflow GitHub Actions `Release` trong danh sách
> các bước ở trên; không workflow hiện tại nào gọi các script này. Việc cho nghỉ hoặc sắp xếp
> lại chúng, cùng đồng bộ file phát hành trên GitLab, thuộc gói CI/tooling riêng.

## Đăng trên GitLab

Bản phát hành trên [gitlab.com/cino-group/yeager](https://gitlab.com/cino-group/yeager/-/releases)
được tạo bằng `tools/release-gitlab.py`. Script build từ một worktree tạm,
sạch, của ref bạn chỉ định, nên thư mục làm việc của bạn không bị đụng tới, và
luôn ký bằng script ký và chứng chỉ của bản checkout hiện tại. Nó tải file lên
generic package registry của GitLab và tạo bản phát hành với ghi chú lấy từ cả
hai changelog, tiếng Anh trước. `levi.exe` không bao giờ được phát hành kèm.

Đường dẫn cố định tới bộ cài mới nhất là
`https://gitlab.com/cino-group/yeager/-/releases/permalink/latest/downloads/Yeager-Setup.exe`
(và `Yeager-portable-x64.zip` cho bản portable).

**Chạy trên máy của bạn** (đã cài Rust, Inno Setup, Windows SDK và có khóa ký):

```powershell
python tools\release-gitlab.py -Ref master -DryRun   # chỉ build và ký; file giữ ở target\release-gitlab\out-<phiên bản>
python tools\release-gitlab.py -Ref master           # build, ký và đăng
python tools\release-gitlab.py -Ref v1.1.5 -AssetsDir D:\yeager-1.1.5   # đăng các file bạn đã có
```

| Tùy chọn | Ý nghĩa |
|---|---|
| `-Ref` | Nhánh, tag hoặc commit cần build. Phiên bản lấy từ `Cargo.toml` của nó; tag là `v<phiên bản>`. |
| `-DryRun` | Build và ký, không tải lên gì. |
| `-SkipTests` | Bỏ qua `cargo test`. Cần khi cửa sổ dòng lệnh không có quyền Admin. |
| `-AssetsDir` | Không build; kiểm tra rồi đăng lại file phát hành có sẵn (chữ ký và `SHA256SUMS.txt` phải khớp). |
| `-PfxPath` | Ký bằng file PFX này khi khóa không có trong `CurrentUser\My`. |
| `-Prerelease` | Cho phép phiên bản kiểu `1.2.0-rc1`. GitLab không có cờ pre-release, nên nó sẽ thành bản mới nhất. |

Token GitLab (project access token với scope `api`) được đọc từ biến
`GITLAB_TOKEN`, từ `%LOCALAPPDATA%\Yeager-signing\gitlab-token.clixml`, hoặc
được hỏi khi script chạy. Lưu một lần bằng:

```powershell
Read-Host -AsSecureString | Export-Clixml "$env:LOCALAPPDATA\Yeager-signing\gitlab-token.clixml"
```

Script không ghi đè bản phát hành GitLab đã có; hãy xóa nó trước hoặc tăng
phiên bản.

**GitLab CI giờ chỉ là bản mirror:** `.gitlab-ci.yml` có một job duy nhất `mirror-integrity`
(chạy trên runner gắn tag `yeager-windows`), so sánh SHA `master` của GitLab và GitHub trên
các pipeline nhánh và tag. Nó không có job `check` hay `release` thủ công, cũng không có biến
ký nào. Việc build, ký và phát hành chạy trong workflow GitHub Actions `Release` ở trên.

## Đăng trên GitHub (legacy: đăng lại từ bản mirror)

Trong luồng lấy GitLab làm chính trước khi lật, bản phát hành GitHub không được
build trên GitHub: tag `v*` tới từ `sync-github.py` và workflow phát hành cũ gọi
`tools/release-github.py`, script này tải bản phát hành GitLab về, kiểm từng file
với `SHA256SUMS.txt` và chữ ký đã ghim, rồi tạo bản phát hành GitHub với cùng tên,
ghi chú và file. `.github/workflows/release.yml` hiện tại build, ký và đăng trực
tiếp (xem danh sách các bước phát hành); `tools/release-github.py` là script thủ
công legacy. Để chạy lại script cũ bằng tay trên máy đã đăng nhập `gh`:

```powershell
python tools\release-github.py -Tag v1.1.5
```

Sau đó workflow `VirusTotal reference` quét bản phát hành GitHub và đính kèm báo cáo.