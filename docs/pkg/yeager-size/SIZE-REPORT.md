# Yeager size package - software renderer (SIZE-REPORT)

Order: coordinator `STEER-2335.md` (finalize, 2026-12-09 23:35 +07); earlier package
orders `STEER-2222.md` / `STEER-2303.md` / `STEER-2323.md` / `STEER-2333.md`.
Base: `origin/master` `4608fd196909d03a918291f5b048fe9ed2abf4a2`. Branch: `perf/size-profile`.
Commit identity: Cino <duongtheson@proton.me> (author and committer).
Tier: ordinary (build profile + renderer) - one check layer (green tests) plus rig evidence.

## Verdict

PASS on the measurement and on the finalization form. The final tree builds Slint with
`renderer-software` only and pins **`cino-ui = 0.3.2` from crates.io** with features
`["windows", "renderer-software"]`. The temporary `[patch.crates-io]` and the vendored
`crates/app/src/windows_chrome.rs` copy are **not** in the final tree:

- `root Cargo.toml` `[patch.crates-io]`: **absent** (verified).
- `crates/app/src/windows_chrome.rs`: **deleted** (verified absent).
- `cargo tree -e features -i slint`: `renderer-software` present, **`renderer-femtovg` absent**.

Against the `4608fd1` baseline (same packaging method, `[profile.release]` unchanged,
`panic="abort"` unchanged): release exe **-4.3264%**, Inno Setup installer **-2.4453%**,
portable zip **-3.8306%**. Workspace tests green, rig dark+light with proven round
corners, launch + engine on/off smoke pass.

## Divergences vs the spec text (recorded, not substituted)

`STEER-2335` was checked against the tree before any edit. Four facts are recorded here
because the spec text and the tree differ, or because a spec item was already satisfied:

1. **Item 1, temporary `[patch.crates-io]`: already absent.** At execution start the
   root `Cargo.toml` had no `[patch.crates-io]` section; it had been removed before this
   steer (also verified in `STEER-2323`). There was nothing to delete. Re-checked after
   the edits: `PATCH_ABSENT`.
2. **Item 1, vendored `windows_chrome.rs`: present at start, removed here.** The file
   existed at start because commit `1d5e228` (the earlier local measurement vehicle) had
   already committed and pushed it before this steer. It is deleted in this package and
   `main.rs` no longer declares the module. Final tree: `VENDOR_ABSENT`. The earlier
   commit remains in this branch's history; a coordinator squash-land produces the clean
   final diff (renderer/kit pin + lock only).
3. **Item 2, kit `0.3.2`: confirmed on crates.io.** `cino-ui` `0.3.2` was created
   `2026-12-09T16:33:24Z`, checksum
   `e69c124630d1eed6d1b6122718135a7f0f193495aa3de3ae7133babcd1bed703`. Its features
   include `renderer-software`, and its `windows` feature no longer pulls
   `slint/renderer-femtovg` (changelog: "Feature `winit` khong con keo
   `slint/renderer-femtovg`"). The landable kit-pin form is therefore used; no vendor copy
   is needed.
4. **Nothing else diverged.** No visual regression and no build failure were observed;
   the stop-report condition was not met.

## U1/U4 - before/after sizes (measured)

Baseline exe/installer/zip are the recorded `4608fd1` artifacts (coordinator baseline,
not rebuilt here). The after artifacts were produced by this package with one identical
procedure for both sides: `ISCC /DAppVersion=1.3.4 /DNumericVersion=1.3.4.0`
(LZMA2/ultra64) and a `zipfile.ZIP_DEFLATED, compresslevel=6` portable stage
(`yeager.exe` + `LICENSE` + `THIRD-PARTY-NOTICES.md` + `licenses/`), matching
`tools/release-gitlab.py`.

| artifact | baseline 4608fd1 (bytes) | after (bytes) | delta (bytes) | delta % |
|---|---:|---:|---:|---:|
| `yeager.exe` | 12,165,632 | 11,639,296 | -526,336 | **-4.3264%** |
| `Yeager-Setup-1.3.4.exe` | 7,036,105 | 6,864,048 | -172,057 | **-2.4453%** |
| `Yeager-1.3.4-portable-x64.zip` | 6,487,077 | 6,238,585 | -248,492 | **-3.8306%** |

Artifact hashes (full SHA-256 in `evidence/baseline/sizes.txt` and
`evidence/after/sizes.txt`):

- after exe `aa0a91814baa50115d0863d8e7945308c0da75ce407bbcf0cf42f12916b78432`
- after setup `51cd2bc39d583a83865b6acf5a97bc8ad7a59e24a9d00684387366db04655cf3`
- after zip `a9debb7a4bfcdde53186261fd85f2e1f9b0019e6e2243ceb239be119b13ba037`
- baseline exe `e9f307b8835eca6d184b3cd355e60785d791aaa9f4909cc394f9e30a740c88ad`

The saving is the removal of the OpenGL/femtovg renderer path. `Cargo.lock` no longer
contains `femtovg` or `gbm`; `glow`/`glutin` remain only as the Slint winit backend's
target-gated dependencies (they were present in the baseline too).

## U2 - what changed (final diff)

- `crates/app/Cargo.toml`
  - `cino-ui` `0.3.1` -> `0.3.2` (app dependency and build-dependency).
  - Windows target dependency added:
    `cino-ui = { version = "0.3.2", features = ["windows", "renderer-software"] }`.
  - `slint` keeps the software-only set from `1d5e228`:
    `default-features = false`, `["std","backend-default","renderer-software",
    "accessibility","compat-1-2","system-tray","raw-window-handle-06","unstable-winit-030"]`.
- `crates/app/src/platform.rs`: the three chrome calls now use the kit:
  `cino_ui::windows::set_menu_theme`, `cino_ui::windows::select_backend`,
  `cino_ui::windows::apply_window_chrome_with`.
- `crates/app/src/main.rs`: removed `#[cfg(windows)] mod windows_chrome;`.
- Deleted `crates/app/src/windows_chrome.rs` (572 lines, the rejected vendor form).
- `Cargo.lock`: `cino-ui` `0.3.2`; the kit's `windows`/`renderer-software` features add
  `raw-window-handle` and `windows-sys` edges under `cino-ui`; no femtovg.
- Root `Cargo.toml` `[profile.release]`: **unchanged**
  (`opt-level="z"`, `lto=true`, `codegen-units=1`, `panic="abort"`, `strip=true`).

## U3 - verification

### Build
- `cargo build --release -p yeager`: **exit 0, 235.3 s** (`evidence/after-build.log`,
  `evidence/after-build.exit.txt`).
- The only warnings are Slint layout warnings from `cino-ui` 0.3.2
  `ui/widgets.slint:90` (non-fatal, no error).

### Tests
- `cargo test --locked --workspace --exclude levi`: **exit 0, 141 passed, 1 ignored,
  0 failed, 84.1 s** (`evidence/tests.log`, `evidence/tests.exit.txt`).
- Breakdown: `common` 6, `erwin` 17, `hange` 105 (+1 ignored), `yeager` 13.
- The 13 in-tree chrome tests left with the deleted vendor file. The shipped chrome code
  is now `cino-ui` 0.3.2; its behaviour is proven end-to-end by the rig's
  `GetWindowRgn`/`PtInRegion` region proof and the rendered dark/light shots below.
- `levi` is excluded because of a pre-existing, load-sensitive timing flake documented in
  `docs/pkg/yeager-corners/CLAUDE-CORNERS-REPORT.md`; the release pipeline
  (`tools/release-gitlab.py`) excludes it the same way. No `levi` code is touched.

### Renderer + rig (composited, console session 2)
Method: `CopyFromScreen` on the active console session (session 2; no `PrintWindow`), the
real window of the built `target/release/yeager.exe`, forced
`SLINT_BACKEND=winit-software`. The binary compiles `renderer-software` only
(`evidence/features.txt`: `cargo tree -e features -i slint` lists
`cino-ui v0.3.2 feature "renderer-software"` and no `renderer-femtovg`).

| tag | theme | window | region | corner proof | shot |
|---|---|---|---|---|---|
| dark | dark | 860x600 @ 180,110 | kind=3, box 860x600 | 4/4 corners outside, 4/4 inner inside | `shots/dark-full.png` |
| light | light | 860x600 @ 180,110 | kind=3, box 860x600 | 4/4 corners outside, 4/4 inner inside | `shots/light-full.png` |

Manifest (`shots/rig-manifest.txt`, per leg):
`rgnKind=3 rgnBox=0,0,860,600 dpi=96` and
`cornersInRegion tl=False tr=False bl=False br=False | innerInRegion tl=True tr=True
bl=True br=True`; `quitViaTray=True exited=True` both themes. Corner crops are 40x40 at
4x: `shots/{dark,light}-corner-{tl,tr,bl,br}.png`. All three rig stderr logs are 0 bytes.
Both full shots were inspected: dark and light render correctly, top corners are rounded,
no visual artifact.

### Launch + engine on/off smoke
Real mouse clicks on the home power button (`478,234`, inside the 860x600 window at
180,110), same process throughout (`shots/rig-manifest.txt`):

- engine off on launch (`connect_on_launch=false`) - `shots/smoke-1-off-before.png`.
- click power ON - `shots/smoke-2-on.png`: "Yeager is on", Engine **On**,
  Encrypted DNS **Auto (local DNS)**, ISP VNPT. Process alive.
- click power OFF - `shots/smoke-3-off-after.png`: "Yeager is off", Engine **Off**.
  Process alive.
- quit via the tray menu: exited, exit 0.

### Machine state after the rig
The owner's installed Yeager (`C:\Program Files\Yeager\yeager.exe`) held the
single-instance mutex, so it was stopped through its **own tray Quit** (not killed) to run
the rig. The original `config.json` was backed up to
`config-backup-steer2335.json` (SHA-256
`E864B4C3EBB7F2863E5B316DA7D81616003665C45187AEBF65C7F490C7115C4F`), then restored and
re-hashed to the same value. The installed app was relaunched and is running again. No
process was force-killed and no user setting was left changed.

### On "no visual regression vs current"
This host has no OpenGL 2+ (per the corners package), so the **baseline build already fell
back to the Slint software renderer at runtime** - the change removes the femtovg/OpenGL
code from the binary without changing what this host draws. A real-GPU host was not
available; on such a host the renderer deterministically becomes the software rasterizer
(same UI by design) rather than femtovg.

## Evidence index (`docs/pkg/yeager-size/`)

- Sizes: `evidence/baseline/sizes.txt`, `evidence/after/sizes.txt`,
  `evidence/{baseline,after}/pack.log`, `evidence/{baseline,after}-sizes.txt`.
  The measured binaries are kept in the worktree under `evidence/{baseline,after}/` but
  are **not committed** (repo-size hygiene); byte counts and full SHA-256 are committed in
  `sizes.txt`.
- Build/tests: `evidence/after-build.log`, `evidence/after-build.exit.txt`,
  `evidence/tests.log`, `evidence/tests.exit.txt`, `evidence/features.txt`,
  `evidence/preflight.txt`.
- Rig: `shots/rig-manifest.txt`, `shots/{dark,light}-full.png`,
  `shots/{dark,light}-corner-{tl,tr,bl,br}.png`,
  `shots/smoke-{1-off-before,2-on,3-off-after}.png`, `shots/{dark,light,smoke}-stderr.txt`.

## Open items for the coordinator

- Land and release are the owner's word; this package does not merge or tag. Squash-land
  this branch so the prior vendor commit does not ride the landed ancestry.
- A real-GPU-host visual pass was not possible here; the software renderer is
  deterministic, but confirm on a GPU host before a public release if desired.
