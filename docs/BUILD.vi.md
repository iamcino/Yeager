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
cargo test --workspace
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

Job mirror bên GitLab (`.gitlab-ci.yml`, quyết định của owner 2026-12-10) kiểm tra đầu nhánh `master` của hai nơi bằng nhau; nó không chạy job check, guard, phát hành hay VirusTotal nào và không giữ secret ký. Việc mirror từ GitHub sang GitLab do `tools/mirror-to-gitlab.py` thực hiện, chạy trên lane reference PC sau khi merge hoặc phát hành: nó fast-forward `master` của GitLab theo GitHub, đẩy các tag `v*` còn thiếu, và kiểm tra từng file phát hành theo SHA-256 của GitHub. Script idempotent, không bao giờ force, và báo lỗi rõ khi hai bên lệch nhau. Các script thời GitLab-first (`release-gitlab`, `sync-github`, `release-github`, `release_preflight`) đã bị xóa ngày 2026-12-13; `tools/retired_guard.py` cùng bộ test của nó làm CI thất bại nếu một script quay lại hoặc bị tham chiếu.

## Các bước phát hành

1. Đặt phiên bản trong `Cargo.toml` (`[workspace.package] version`).
2. Viết mục mới ở cả `CHANGELOG.md` và `CHANGELOG.vi.md` dưới tiêu đề
   `## [x.y.z] - YYYY-MM-DD`. Ghi chú phát hành được lấy từ đây.
3. Merge vào `master` trên GitHub và chờ workflow `CI` chạy qua: các job `check`, junk guard và author guard (author guard chỉ chạy khi đẩy lên `master`).
4. Đẩy tag `v<phiên bản>` lên GitHub, hoặc chạy thủ công workflow `Release` với tag đó. `.github/workflows/release.yml` build `yeager.exe` và bộ cài, ký cả hai, rồi đăng bản phát hành GitHub với ghi chú lấy từ cả hai changelog.
5. Trên lane reference PC chạy `python tools\mirror-to-gitlab.py -Push`. Script fast-forward `master` của GitLab, đẩy tag `v*` mới, mirror file phát hành, rồi khẳng định hai đầu nhánh bằng nhau. Chạy thử trước bằng lệnh không có `-Push`. Workflow `VirusTotal reference` quét bản phát hành GitHub và đính kèm báo cáo; báo cáo tham chiếu này chỉ có trên GitHub và không nằm trong bộ file mirror.

Mỗi bản phát hành có cùng bộ file ở cả hai nơi: `Yeager-Setup-<phiên bản>.exe`,
`Yeager-<phiên bản>-portable-x64.zip`, file `yeager.exe` riêng mà trình cập nhật
trong ứng dụng tải về, `SHA256SUMS.txt` (gồm exe, zip và bộ cài), `LICENSE` và
`THIRD-PARTY-NOTICES.md`. Chứng chỉ công khai nằm trong repo ở
`docs/signing/Yeager-codesign.cer`. Trên GitHub còn
có thêm báo cáo VirusTotal (`virustotal-v<phiên bản>.json`) được đính kèm sau.

Mỗi bản phát hành GitHub cũng mang bộ cài đã ký lần thứ hai dưới tên cố định
`yeager-setup.exe`, nên bộ cài mới nhất luôn ở
`https://github.com/iamcino/Yeager/releases/latest/download/yeager-setup.exe` và không
cần đổi link sau mỗi lần phát hành. File này trùng từng byte với
`Yeager-Setup-<phiên bản>.exe`, dòng của nó trong `SHA256SUMS.txt` chính là checksum.
Bản sao được lấy sau bước ký, và `tools/release_assets.py` kiểm tra bộ file hai lần:
`check-dist` trước khi tạo bản phát hành, `check-host` trên danh sách file đã đăng.
Bản phát hành thiếu `yeager-setup.exe`, hoặc permalink không cùng byte với bộ cài mang
tên phiên bản, sẽ làm lần chạy thất bại.

```powershell
python tools\release_assets.py check-dist --dist dist --version 1.7.0
python tools\release_assets.py check-host --tag v1.7.0 --version 1.7.0   # GH_TOKEN trong môi trường
```

Ở GitLab, link cố định tương tự là permalink của bản phát hành
`.../releases/permalink/latest/downloads/Yeager-Setup.exe` do lane mirror ghi ra; tên
`yeager-setup.exe` viết thường là file trên GitHub.

> **Script cũ đã nghỉ.** Luồng thủ công thời GitLab-first dùng
> `tools/release-gitlab.py` (build, ký, đăng trên GitLab),
> `tools/sync-github.py` (mirror GitLab sang GitHub), `tools/release-github.py`
> (đăng lại bản GitLab lên GitHub) và `tools/release_preflight.py`. Cả bốn đã bị
> xóa ngày 2026-12-13; `tools/retired_guard.py` và `tools/test_retired_guard.py`
> làm CI thất bại nếu một script được đưa lại hoặc bị tham chiếu. Đường hiện tại
> là lane mirror GitLab bên dưới.

## Lane mirror GitLab (GitHub sang GitLab)

GitHub là nơi build và phát hành duy nhất. `tools/mirror-to-gitlab.py`, chạy trên
reference PC sau khi merge hoặc phát hành, đưa GitLab về cùng trạng thái:

- `master` fast-forward theo GitHub. Nếu GitLab có commit mà GitHub thiếu, hai
  lịch sử không liên quan, hoặc một tag `v*` trỏ khác chỗ, lần chạy báo lỗi rõ và
  không đẩy gì; script không bao giờ force.
- mọi tag `v*` trên GitHub đều có trên GitLab cùng một đối tượng; tag còn thiếu
  được đẩy sang.
- mọi file phát hành của bản GitHub mới nhất (hoặc `-Tag <tag>`, hoặc
  `-AllReleases`) đều có trên bản phát hành GitLab với cùng SHA-256. File còn
  thiếu được tải lên generic package registry của GitLab và gắn vào bản phát
  hành; file lệch hash báo lỗi rõ và không bao giờ bị ghi đè. Báo cáo tham chiếu
  `virustotal-*.json` chỉ có trên GitHub nên được bỏ qua. `-NoAssets` chỉ kiểm
  tra git ref.

Mặc định là chạy thử; `-Push` mới thực thi. Script idempotent: chạy lần hai trên
cặp đã bằng nhau không thay đổi gì. Token GitLab (project access token, scope
`api`) đọc từ `GITLAB_TOKEN` hoặc
`%LOCALAPPDATA%\Yeager-signing\gitlab-token.clixml`; phía GitHub dùng tài khoản
`gh` đã đăng nhập. Không secret nào bị in ra.

```powershell
python tools\mirror-to-gitlab.py            # chạy thử: master, tag, file của bản mới nhất
python tools\mirror-to-gitlab.py -Push      # fast-forward GitLab và mirror file
python tools\mirror-to-gitlab.py -Tag v1.4.0 -Push
```

Đường dẫn cố định tới bộ cài mới nhất trên GitLab là
`https://gitlab.com/cino-group/yeager/-/releases/permalink/latest/downloads/Yeager-Setup.exe`
(và `Yeager-portable-x64.zip` cho bản portable).

Lần chạy đầu sau một bản phát hành GitHub sẽ tạo bản phát hành GitLab tương ứng
cùng bộ file; pipeline `mirror-integrity` kế tiếp của GitLab thấy hai đầu nhánh
`master` bằng nhau.

**GitLab CI giờ chỉ là bản mirror:** `.gitlab-ci.yml` có một job duy nhất `mirror-integrity`
(chạy trên runner gắn tag `yeager-windows`), so sánh SHA `master` của GitLab và GitHub trên
các pipeline nhánh và tag. Nó không có job `check` hay `release` thủ công, cũng không có biến
ký nào.
