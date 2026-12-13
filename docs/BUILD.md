# Build and release

**English** · [Tiếng Việt](BUILD.vi.md)

How to build Yeager from source, sign it and publish a release. GitHub is the
primary repository and release host; GitLab is kept as a mirror of the same
commits, tags and release files, with the master tips kept equal. For how Yeager
works inside, see the [design document](DESIGN.md).

## Build from source

You need Windows 11, the [Rust toolchain](https://rustup.rs) and a resource
compiler for the embedded icon and administrator manifest: the Windows SDK
`rc.exe` for the MSVC toolchain, or `windres` from
[w64devkit](https://github.com/skeeto/w64devkit) or MSYS2 for the GNU toolchain.

```powershell
python build.py                      # builds and copies the app to dist\yeager.exe

cargo build --release            # target\release\yeager.exe
cargo build --release -p levi    # target\release\levi.exe, the command-line engine
cargo test --workspace --exclude levi
```

The `yeager` tests need an administrator shell, because the test binary
carries the same administrator manifest as the app.

Build the installer with [Inno Setup](https://jrsoftware.org/isinfo.php) 6 or later:

```powershell
iscc installer\setup.iss         # dist\Yeager-Setup-<version>.exe
```

From Linux you can type-check the Windows build with
`cargo check --target x86_64-pc-windows-gnu` (needs `mingw-w64`).

The logo is the vector `assets/logo/yeager.svg`. `tools/make_icons.py` renders
it to the 1024 px master and every icon size (needs Pillow, numpy and
`rsvg-convert`).

## Code signing

Releases are signed with the project's self-issued certificate (ECDSA P-256,
SHA-256, RFC 3161 timestamps). The public certificate is
[`docs/signing/Yeager-codesign.cer`](signing/Yeager-codesign.cer); its
thumbprint pins every signature, so the signing scripts refuse a file signed
by any other key. Current thumbprint: `9131F99C0B198E81FBA0F5818D0637B4A14D4CF1`.

The scripts are in `tools/signing`:

| Script | What it does |
|---|---|
| `new-cert.py` | Creates a new certificate: the key goes into `CurrentUser\My` (not exportable), a PFX copy into `.signing\` (git-ignored) with a random password kept in `%LOCALAPPDATA%\Yeager-signing` (DPAPI), and the public `.cer` into `docs\signing\`. |
| `sign.py` | Signs and timestamps a file, with the key from the certificate store or `-PfxPath`. |
| `verify.py` | Checks the signature against the pinned thumbprint and can write a JSON report. |
| `ci-secrets.py` | Puts the CI values (`CODESIGN_PFX_BASE64`, `CODESIGN_PFX_PASSWORD`, `CODESIGN_EXPECTED_THUMBPRINT`) on the clipboard one at a time for pasting, then clears it. |
| `trust-dev.py` | Trusts the certificate on a development machine only. |

> [!IMPORTANT]
> Keep a backup of the PFX and its password somewhere safe, such as a
> password manager. The DPAPI copy can only be read by the same Windows user
> on the same machine, and a lost password means rotating to a new
> certificate, as happened in November 2026.

**Rotating the certificate:** run `new-cert.py -Force`, commit the new
`.cer`, update the thumbprint in `SECURITY.md`, the READMEs and the changelog,
then update the `CODESIGN_PFX_BASE64` and `CODESIGN_PFX_PASSWORD` secrets in the
GitHub `release` Environment used by `.github/workflows/release.yml`. The GitLab
mirror leg holds no signing secrets. Keep the old thumbprint listed in
`SECURITY.md` so older downloads can still be checked.

## Where Yeager lives

| | |
|---|---|
| [github.com/iamcino/Yeager](https://github.com/iamcino/Yeager) | The primary repository: issues, pull requests, the CI battery in `.github/workflows/ci.yml` and the build, sign and publish release workflow in `.github/workflows/release.yml`. |
| [gitlab.com/cino-group/yeager](https://gitlab.com/cino-group/yeager) | The public mirror: the same `master` commits and `v*` tags. Its `.gitlab-ci.yml` runs the `mirror-integrity` job only, which fails when the GitLab `master` tip differs from GitHub `master`. |

The GitLab mirror leg (`.gitlab-ci.yml`, owner ruling 2026-12-10) verifies tip
equality; it runs no check, guard, release or VirusTotal job and holds no signing
secrets. The earlier `tools/sync-github.py` helper pushed GitLab `master` and
`v*` tags to GitHub in the old GitLab-primary flow; it is legacy now, and the
GitHub-to-GitLab mirror push and GitLab release-asset parity are part of the
separate CI/tooling package.

## Release checklist

1. Set the version in `Cargo.toml` (`[workspace.package] version`).
2. Write the entry in both `CHANGELOG.md` and `CHANGELOG.vi.md` under a
   `## [x.y.z] - YYYY-MM-DD` heading. The release notes are taken from these.
3. Merge to GitHub `master` and wait for the `CI` workflow to pass: `check`, the junk guard and the master-only author guard.
4. Push the `v<version>` tag to GitHub, or run the `Release` workflow manually with the tag. `.github/workflows/release.yml` builds, signs and publishes the GitHub release, with notes generated from both changelogs.
5. The `VirusTotal reference` workflow scans the GitHub release and attaches its report. GitLab carries the git mirror, and its `mirror-integrity` job checks that the GitLab `master` tip equals GitHub.

Every release ships the same set of files on both sites: `Yeager-Setup-<version>.exe`,
`Yeager-<version>-portable-x64.zip`, the bare `yeager.exe` the in-app updater
downloads, `SHA256SUMS.txt`, the `*-signature.json` reports,
`Yeager-codesign.cer`, `LICENSE` and `THIRD-PARTY-NOTICES.md`. On GitHub a
VirusTotal report (`virustotal-v<version>.json`) is added afterwards.

> **Legacy manual publish reference.** The two sections below document the
> pre-flip GitLab-first manual flow: `tools/release-gitlab.py` built, signed and
> created the GitLab release and tag, `tools/sync-github.py` mirrored `master`
> and tags to GitHub, and `tools/release-github.py` republished the downloaded
> GitLab release on GitHub. The current primary path is the GitHub Actions
> `Release` workflow in the checklist above; none of these scripts is called by
> the current workflows. Retiring or realigning them, and GitLab release-asset
> parity, is the separate CI/tooling package.

## Publishing on GitLab

Releases on [gitlab.com/cino-group/yeager](https://gitlab.com/cino-group/yeager/-/releases)
are made by `tools/release-gitlab.py`. It builds from a clean temporary
worktree of the ref you give, so your own checkout is untouched, and always
signs with the current checkout's signing scripts and certificate. It uploads
the files to the GitLab generic package registry and creates the release with
notes from both changelogs, English first. `levi.exe` is never shipped.

The stable link to the newest installer is
`https://gitlab.com/cino-group/yeager/-/releases/permalink/latest/downloads/Yeager-Setup.exe`
(and `Yeager-portable-x64.zip` for the portable build).

**From your own machine** (Rust, Inno Setup, Windows SDK and the signing key installed):

```powershell
python tools\release-gitlab.py -Ref master -DryRun   # build and sign only; files kept in target\release-gitlab\out-<version>
python tools\release-gitlab.py -Ref master           # build, sign and publish
python tools\release-gitlab.py -Ref v1.1.5 -AssetsDir D:\yeager-1.1.5   # publish files you already have
```

| Option | Meaning |
|---|---|
| `-Ref` | Branch, tag or commit to build. The version comes from its `Cargo.toml`; the tag is `v<version>`. |
| `-DryRun` | Build and sign, upload nothing. |
| `-SkipTests` | Skip `cargo test`. Needed in a shell without administrator rights. |
| `-AssetsDir` | Don't build; check and republish existing release files (signature and `SHA256SUMS.txt` must match). |
| `-PfxPath` | Sign with this PFX when the key is not in `CurrentUser\My`. |
| `-Prerelease` | Allow a version like `1.2.0-rc1`. GitLab has no pre-release flag, so it becomes the latest release. |

The GitLab token (a project access token with the `api` scope) is read from
`GITLAB_TOKEN`, from `%LOCALAPPDATA%\Yeager-signing\gitlab-token.clixml`, or
asked for when the script starts. Save it once with:

```powershell
Read-Host -AsSecureString | Export-Clixml "$env:LOCALAPPDATA\Yeager-signing\gitlab-token.clixml"
```

The script refuses to overwrite an existing GitLab release; delete it first or
raise the version.

**GitLab CI is the mirror leg only:** `.gitlab-ci.yml` has a single `mirror-integrity`
job (on the `yeager-windows` tagged runner) that compares the GitLab and GitHub
`master` SHAs on branch and tag pipelines. It has no `check` or manual `release`
job and no signing variables. Releases are built, signed and published by the
GitHub Actions `Release` workflow above.

## Publishing on GitHub (legacy mirror republish)

In the pre-flip GitLab-primary flow, GitHub releases were not built on GitHub:
the `v*` tag arrived from `sync-github.py` and the old release workflow called
`tools/release-github.py`, which downloaded the GitLab release, checked every
file against `SHA256SUMS.txt` and the pinned signature, and created the GitHub
release with the same name, notes and files. The current `.github/workflows/release.yml`
builds, signs and publishes directly (see the release checklist); `tools/release-github.py`
is the legacy manual helper. To run the old helper by hand on a machine where
`gh` is signed in:

```powershell
python tools\release-github.py -Tag v1.1.5
```

The `VirusTotal reference` workflow then scans the GitHub release and attaches
its report.