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
cargo test --workspace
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
secrets. The GitHub-to-GitLab mirror itself is `tools/mirror-to-gitlab.py`, run
from the reference PC lane after a merge or a release: it fast-forwards GitLab
`master` to the GitHub tip, pushes any missing `v*` tags, and checks every
distributed release asset against its GitHub SHA-256. It is idempotent, never
forces, and fails loud on divergence. The pre-flip GitLab-first helpers
(`release-gitlab`, `sync-github`, `release-github`, `release_preflight`) were
deleted on 2026-12-13; `tools/retired_guard.py` plus its fixture suite fail CI if
one reappears or is referenced again.

## Release checklist

1. Set the version in `Cargo.toml` (`[workspace.package] version`).
2. Write the entry in both `CHANGELOG.md` and `CHANGELOG.vi.md` under a
   `## [x.y.z] - YYYY-MM-DD` heading. The release notes are taken from these.
3. Merge to GitHub `master` and wait for the `CI` workflow to pass: `check`, the junk guard and the master-only author guard.
4. Push the `v<version>` tag to GitHub, or run the `Release` workflow manually with the tag. `.github/workflows/release.yml` builds `yeager.exe` and the installer, signs both, and publishes the GitHub release with notes generated from both changelogs.
5. From the reference PC lane run `python tools\mirror-to-gitlab.py -Push`. It
   fast-forwards GitLab `master`, pushes the new `v*` tag, and mirrors the
   release assets, then asserts both tips are equal. A dry run (no `-Push`)
   shows the plan first. The `VirusTotal reference` workflow scans the GitHub
   release and attaches its report; the reference report is GitHub-only and is
   not part of the mirrored asset set.

Every release ships the same set of files on both sites: `Yeager-Setup-<version>.exe`,
`Yeager-<version>-portable-x64.zip`, the bare `yeager.exe` the in-app updater
downloads, `SHA256SUMS.txt` (covering the exe, the zip and the installer),
`LICENSE` and `THIRD-PARTY-NOTICES.md`. The public certificate stays in the repository
at `docs/signing/Yeager-codesign.cer`. On GitHub a
VirusTotal report (`virustotal-v<version>.json`) is added afterwards.

Each GitHub release also carries the signed installer a second time under the stable
name `yeager-setup.exe`, so the newest installer is always
`https://github.com/iamcino/Yeager/releases/latest/download/yeager-setup.exe` and never
needs to be re-linked after a release. It is byte-identical to
`Yeager-Setup-<version>.exe`, whose line in `SHA256SUMS.txt` is its checksum. The copy
is taken after signing, and `tools/release_assets.py` checks the asset set twice:
`check-dist` before the release is created, `check-host` on the published asset list.
A release whose assets are missing `yeager-setup.exe`, or whose permalink is not the
same bytes as the versioned installer, fails the run.

```powershell
python tools\release_assets.py check-dist --dist dist --version 1.7.0
python tools\release_assets.py check-host --tag v1.7.0 --version 1.7.0   # GH_TOKEN in the environment
```

On GitLab the same stable link is the release permalink
`.../releases/permalink/latest/downloads/Yeager-Setup.exe`, written by the mirror lane;
the lowercase `yeager-setup.exe` name is the GitHub asset.


> **Retired legacy helpers.** The pre-flip GitLab-first manual flow used
> `tools/release-gitlab.py` (build, sign, publish on GitLab),
> `tools/sync-github.py` (GitLab-to-GitHub mirror), `tools/release-github.py`
> (republish a GitLab release on GitHub) and `tools/release_preflight.py`.
> All four were deleted on 2026-12-13; `tools/retired_guard.py` and
> `tools/test_retired_guard.py` make CI fail if one is tracked or referenced
> again. The GitLab mirror lane below is the current path.

## GitLab mirror lane (GitHub to GitLab)

GitHub is the only build and release host. `tools/mirror-to-gitlab.py`, run on
reference PC after a merge or a release, brings GitLab to the same state:

- `master` fast-forwards to the GitHub tip. A GitLab-only commit, an unrelated
  history, or a diverging `v*` tag fails the run loud and pushes nothing; the
  lane never forces.
- every GitHub `v*` tag exists on GitLab at the same object; missing tags are
  pushed.
- every distributed asset of the latest GitHub release (or `-Tag <tag>`, or
  `-AllReleases`) exists on the GitLab release with the same SHA-256. Missing
  assets are uploaded to the GitLab generic package registry and linked from
  the release; a differing asset fails loud and is never overwritten. The
  GitHub-only `virustotal-*.json` reference report is skipped. `-NoAssets`
  limits a run to git refs.

Dry run is the default; `-Push` applies. The run is idempotent: a second run
against an equal pair changes nothing. The GitLab token (project access token,
scope `api`) is read from `GITLAB_TOKEN` or
`%LOCALAPPDATA%\Yeager-signing\gitlab-token.clixml`; the GitHub side uses the
signed-in `gh` account. No secret is printed.

```powershell
python tools\mirror-to-gitlab.py            # dry run: master, tags, latest release assets
python tools\mirror-to-gitlab.py -Push      # fast-forward GitLab and mirror assets
python tools\mirror-to-gitlab.py -Tag v1.4.0 -Push
```

The stable link to the newest installer on GitLab is
`https://gitlab.com/cino-group/yeager/-/releases/permalink/latest/downloads/Yeager-Setup.exe`
(and `Yeager-portable-x64.zip` for the portable build).

The first run after a GitHub release creates the matching GitLab release and
asset set; the next `mirror-integrity` GitLab pipeline then sees both
`master` tips equal.

**GitLab CI is the mirror leg only:** `.gitlab-ci.yml` has a single
`mirror-integrity` job (on the `yeager-windows` tagged runner) that compares
the GitLab and GitHub `master` SHAs on branch and tag pipelines. It has no
`check` or manual `release` job and no signing variables.
