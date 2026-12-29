# Build and release

**English** · [Tiếng Việt](BUILD.vi.md)

How to build Yeager, sign it and publish a release. For how it works inside, see
[Design](DESIGN.md).

## Build from source

You need Windows 11, the [Rust toolchain](https://rustup.rs) and a resource
compiler: `rc.exe` from the Windows SDK, or `windres` with the GNU toolchain.

```powershell
python build.py                  # builds and copies the app to dist\yeager.exe
cargo test --workspace           # needs an administrator shell
copy dist\yeager.exe dist\yeager-setup.exe   # under this name it is the installer
cargo build --release -p levi    # levi.exe, the engine without the interface
```

From Linux, `cargo check --target x86_64-pc-windows-gnu` type-checks the Windows
build (needs `mingw-w64`).

## Pictures and icons

```bash
cargo run --release -p yeager-shots -- assets/screenshots --screens home,engine,tcp,dns,adblock,general --scale 2 --material lacquer
```

This draws the README pictures from the app's own interface with sample data, in
light and dark, Vietnamese and English. It needs no window and runs on Linux. The
website reads the same files from `master`, so keep their names.

`--material` is the look a new install starts with: `wool` at Christmas, `lacquer` at Tết,
porcelain (leave it out) the rest of the year. `glass`, `paper`, `ink`,
`cinder` and `classic` work too, and `--film X,Y` presses there and saves the frames of what follows,
`--hover X,Y` rests the pointer there.

The README's four `classic-*` pictures are `home` with `--material classic`, renamed.

`tools/wing.py` paints the wing in each material, for the app and as the icon of
the exe and its shortcuts (needs numpy, scipy and Pillow). `RELEASE` in it is the
icon the next release carries. `tools/route_map.py` draws the town on Home,
`tools/crafts.py` says how each material is made, `tools/festive.py` and `tools/tet.py` what Christmas and Tết add to it.

## Dependencies

`deps.yml` opens one pull request a day with the newest compatible crates and
Rust. Cino-UI is pinned and moved by hand. `crates/icu-segmenter-data` is a
trimmed copy of a crate: `python3 tools/trim_icu_data.py` rebuilds it for the
version in `Cargo.lock` (see [Size](DESIGN.md#4-size)).

## Make a release

1. Set the version in `Cargo.toml` (`[workspace.package]`) and refresh
   `Cargo.lock`.
2. In `CHANGELOG.md` and `CHANGELOG.vi.md`, move *Unreleased* under
   `## [x.y.z] - YYYY-MM-DD` and update the compare links. The release notes come
   from these two sections.
3. Merge to `master` once `CI` has passed on the pull request.
   CI tests only what a change can affect (`tools/ci_scope.py`); start it by
   hand from the Actions page to test everything and get a `yeager.exe`.
4. Push the tag `v<version>`. `release.yml` builds, signs and publishes. Run it by
   hand with `dry_run` to build and package without publishing.
5. Mirror to GitLab: `python tools\mirror-to-gitlab.py -Push`.

Each release has these files:

| File | For |
|---|---|
| `Yeager-Setup-<version>.exe` | The installer: the same file as `yeager.exe`, which installs itself under this name |
| `yeager-setup.exe` | The same installer under a name that never changes, for links to the newest version |
| `Yeager-<version>-portable-x64.zip` | Running without installing |
| `yeager.exe` | The in-app updater |
| `SHA256SUMS.txt` | Checking the files above |
| `LICENSE`, `THIRD-PARTY-NOTICES.md` | Licenses |
| `virustotal-v<version>.json` | Scan report, added afterwards, GitHub only |

`tools/release_assets.py` checks the set before and after publishing, and the run
fails if a file is missing.

## Code signing

Releases are signed with the project's own certificate (ECDSA P-256, SHA-256,
RFC 3161 timestamps), [`Yeager-codesign.cer`](signing/Yeager-codesign.cer). The
scripts refuse a file signed by any other key. Current thumbprint:
`9131F99C0B198E81FBA0F5818D0637B4A14D4CF1`.

| Script in `tools/signing` | What it does |
|---|---|
| `new-cert.py` | Creates a certificate: the key goes into `CurrentUser\My`, a PFX copy into `.signing\` (git-ignored), its random password into `%LOCALAPPDATA%\Yeager-signing` (DPAPI), the public `.cer` into `docs\signing\` |
| `sign.py` | Signs and timestamps a file |
| `verify.py` | Checks a signature against the pinned thumbprint |
| `ci-secrets.py` | Puts the CI secrets on the clipboard one at a time, then clears it |
| `trust-dev.py` | Trusts the certificate, on a development machine only |

> [!IMPORTANT]
> Back up the PFX and its password, for example in a password manager. The DPAPI
> copy opens only for the same Windows user on the same PC. Losing the password
> means moving to a new certificate, as happened in November 2026.

**Moving to a new certificate:** run `new-cert.py -Force`, commit the new `.cer`,
update the thumbprint in `SECURITY.md`, `docs/troubleshooting*.md`, this page and
the workflows that name it, then update `CODESIGN_PFX_BASE64` and `CODESIGN_PFX_PASSWORD` in
GitHub's `release` environment. Keep the old thumbprint in `SECURITY.md`.

## GitHub and GitLab

[GitHub](https://github.com/iamcino/Yeager) is the main repository: issues, pull
requests, CI and releases. [GitLab](https://gitlab.com/cino-group/yeager) is a
mirror with the same `master`, `v*` tags and release files, for people whose
network can't reach GitHub. Its only CI job checks that both `master` branches are
the same.

`tools/mirror-to-gitlab.py` brings GitLab up to date after a merge or a release:

```powershell
python tools\mirror-to-gitlab.py                   # shows the plan
python tools\mirror-to-gitlab.py -Push             # does it
python tools\mirror-to-gitlab.py -Tag v1.7.1 -Push # one release
```

It never forces: if GitLab has a commit, a tag or a file that differs, the run
stops with an error. The token (scope `api`) comes from `GITLAB_TOKEN` or
`%LOCALAPPDATA%\Yeager-signing\gitlab-token.clixml`. Running it twice changes
nothing.

GitLab's link to the newest installer is
`https://gitlab.com/cino-group/yeager/-/releases/permalink/latest/downloads/Yeager-Setup.exe`.
