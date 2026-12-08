# Yeager corners - fix round 2 (Claude)

Gateway task: 20261207T183042-66cd01 (spec sha256 5c8c8a7b verified). Branch `feat/dwm-corners-viktor`, base of this round `9494805`, fix commit `13e2998` (code + evidence), report committed on top. No merge.

## Verdict

PASS on Viktor-PC for corners and behaviour. The four corners are round in composited captures, in dark and light theme, at first show and after every leg. Drag, resize, maximize/restore, minimize/restore, tray hide/show and tray Quit all pass with real input.

One acceptance item is not met. After the strict rebuild at the tip, the workspace suite is 220 passed, 1 failed: a pre-existing load-sensitive timing flake in the untouched `levi` crate, see Build and tests. The earlier full run on identical sources was 221/0/1.

Mechanism: a window region (`CreateRoundRectRgn` + `SetWindowRgn`), radius 8 DIP scaled by DPI. DWM rounding is still requested, and the request is now set from HWND creation, but it is not what produces the rounding on this host.

## Root cause: DWM rounds nothing on this host

- **Style audit of the live main HWND** (`claude-audit0.log`):
  - style `0x16CF0000`: WS_CAPTION, WS_THICKFRAME, WS_SYSMENU, min/max box, an overlapped window (not WS_POPUP).
  - exstyle `0x00040110`: APPWINDOW, WINDOWEDGE, ACCEPTFILES.
  - **No WS_EX_LAYERED, no WS_EX_NOREDIRECTIONBITMAP.** The spec's layered/alpha hypothesis (step 1-2) is ruled out, so no style surgery was done.
- **Corners at the round-1 tip:** 0/4 in both themes, both at preference 0 (first show) and preference 2 (after show).
- **Control** (`claude-control.log`, crop `corners-shots/control-captioned-corner-tr.png`):
  - A stock captioned, sizable WinForms window has square corners. Its default Windows 11 policy is rounded.
  - A popup window with `DWMWCP_ROUND` set explicitly (readback 2) is also 0/4.
  - So DWM rounds no window on Viktor-PC.
- **Why:** the only display adapter is `Red Hat VirtIO GPU DOD controller` (display-only driver, no 3D) on a QEMU Q35 VM, Windows build 26300 (26H2). Without hardware composition, Windows 11 does not apply rounded corners to any window. No DWM attribute can pass the corner test here. This is why round 1 read preference 2 with square corners.
- **Second defect (spec step 4):** the preference read 0 at first show because Slint creates the HWND lazily, once the event loop runs. At the `apply_window_chrome(&ui)` call after `ui.show()` there was no HWND yet, so the call did nothing (backdrop also read 0). Chrome only took effect on the later tray-show path.
- **Third defect:** the round-1 1px `WM_NCCALCSIZE` inset copies winit's undecorated-shadow hack ("leads to a small black 1px border on the top", winit `event_loop.rs`). It left an unpainted top row (8/64 off-colour pixels in the top corners after show). It does not round anything.

## Fix (commit 13e2998)

`crates/app/src/platform.rs`, `crates/app/src/main.rs`, `crates/app/Cargo.toml` (+`Win32_Graphics_Gdi`), and one comment in `app.slint`.

- **`select_backend()`**, called before `MainWindow::new()`:
  - Uses the `BackendSelector` with `with_winit_window_attributes_hook(... with_corner_preference(Round))`, so winit sets `DWMWA_WINDOW_CORNER_PREFERENCE` at HWND creation, before the window shows.
  - `SLINT_BACKEND` is still honoured.
  - Readback is now 2 at first show (it was 0).
- **`apply_window_chrome_when_ready()`** calls chrome immediately (a no-op before the HWND exists), then again from `slint::spawn_local` once `window().winit_window().await` resolves. Readback at first show: region present (kind 3), backdrop 1, preference 2.
- **Region:**
  - `update_corner_region()` builds `CreateRoundRectRgn(0, 0, w+1, h+1, d, d)`, with `d = 2 * round(8 * dpi / 96)`, clamped to the window size.
  - A maximized window gets no region (square against the screen edge, as Windows does).
  - A minimized window's region is left as is.
  - A `RegionKey` (size, DPI, zoomed) means the region is rebuilt only on a real change. It also stops re-entry, because `SetWindowRgn` sends `WM_WINDOWPOSCHANGED`.
- **DeleteObject discipline:** after a successful `SetWindowRgn` the system owns the region and frees it when it is replaced or the window is destroyed. We call `DeleteObject` only when `SetWindowRgn` fails.
- **Subclass:** the existing subclass (same id `0x59471234`) now passes every message to `DefSubclassProc` first, so winit runs first (including its DPI resize). It then updates the region on `WM_WINDOWPOSCHANGED` and `WM_DPICHANGED`. Its `WM_NCCALCSIZE` override is gone, because winit already returns 0 for undecorated windows. `restore_frame_style` is gone, because winit already sets WS_CAPTION and WS_THICKFRAME (audit above).
- **Kept from round 1:** `DWMWCP_ROUND`, border colour `DWMWA_COLOR_NONE`, `DWMSBT_NONE`, the blur-behind clear, and the opaque `Theme.window-bg`.
- **Radius choice: 8px, not the 14px design radius.**
  - It matches the Windows 11 `DWMWCP_ROUND` radius and the current `Theme.r-window` (8px).
  - The region cut then follows the arc of the 1px shell border Slint draws. In the crops the border arc and the cut coincide (`legs-light-start-corner-tl.png`).
  - 14px would need `r-window` changed back as well, and would differ from every other Windows 11 window.

### Trade-offs (stated, not hidden)

- A region window has no DWM non-client rendering. `DWMWA_NCRENDERING_ENABLED` reads 0 with the region; it read 1 before. So there is no DWM drop shadow. Round 1 had none visible on this host either.
- A GDI region is binary, so the cut edge is aliased (a 1px stair-step, visible in the 4x crops). DWM's rounding is anti-aliased.
- On a host with a real GPU, the region also takes precedence over DWM rounding, so the window looks the same everywhere. **This was not measured: no GPU host was available.** A hybrid (region only when DWM cannot round) has no reliable public signal for "DWM will round", so I did not build it.

## Renderer

- **Both measured runs used the Slint software renderer.** With `SLINT_DEBUG_PERFORMANCE=refresh_lazy,console`, the default run prints `Slint: Build config: release; Backend: software` (`claude-renderer-default.txt`). So does `SLINT_BACKEND=winit-software` (`claude-renderer-software.txt`).
- femtovg needs OpenGL 2+, and this VM has only the GDI generic `opengl32.dll` (loaded in both modes, so its presence proves nothing). Slint falls back to software. **The OpenGL renderer is not reachable on Viktor-PC.**
- The region is applied at the HWND level, independent of the renderer, so the mechanism does not depend on it. A GL host was not measured.
- Run tags in the evidence: the `fix1-gl` tag means "default backend selection", which resolved to software. `fix1-sw` is the forced software backend. Both are 4/4.

## Corner pixel table (composited capture, after fix)

Method:
- `CopyFromScreen` of the whole virtual screen from the console session (session 1, Active). PrintWindow was not used.
- Backdrop is a solid borderless window behind Yeager: white for the dark theme, black for the light theme.
- Per corner: the pixel 1px in on both axes, the inner reference 12px in, and the background reference 6px outside, all from the same frame. "Background px 8x8" counts pixels of the outer 8x8 block nearer the background than the inner colour.
- Crops are 40x40 shown at 4x, under `corners-shots/<tag>-corner-<tl|tr|bl|br>.png`.

| run | theme / background | pref readback | tl | tr | bl | br | background px 8x8 |
|---|---|---|---|---|---|---|---|
| audit0 (round-1 tip 9494805, first show) | dark / white | 0 | inner | inner | inner | inner | 0 |
| audit0 (round-1 tip, after show) | dark / white | 2 | inner | inner | inner | inner | 8 top, 0 bottom (inset row) |
| audit0 (round-1 tip, first show) | light / black | 0 | inner | inner | inner | inner | 0 |
| fix1-gl (default backend = software), first show | dark / white | 2 | (255,255,255) bg | bg | bg | bg | 19/64 each |
| fix1-gl, after minimize + show | dark / white | 2 | bg | bg | bg | bg | 19/64 |
| fix1-gl, first show | light / black | 2 | (0,0,0) bg | bg | bg | bg | 19/64 |
| fix1-gl, after minimize + show | light / black | 2 | bg | bg | bg | bg | 19/64 |
| fix1-sw (forced software), all four captures | dark+light | 2 | bg | bg | bg | bg | 19/64 |
| legs-dark: start, drag, resize, tray restore, tray show | dark / white | 2 | bg | bg | bg | bg | 19/64 |
| legs-light: same five captures | light / black | 2 | bg | bg | bg | bg | 19/64 |

- Inner reference after the fix: (28,28,30) or (33,33,36) dark, (236,236,240) or (243,243,246) light.
- The corner pixel equals the background exactly: distance 0, against 383 to 423 from the inner colour.
- 19 of 64 is the expected cut for an 8px round-rect at 96 DPI.

## Preference readback

| moment | round-1 tip | after fix |
|---|---|---|
| first show | 0 (chrome not applied: no HWND yet) | 2, region kind 3, backdrop 1 |
| after minimize + show (second launch) | 2 | 2 |
| after tray left-click restore | n/a | 2 |
| after close-to-tray + tray show | n/a | 2 |

## Legs (claude-legs-dark.log, claude-legs-light.log): 15/15 PASS in each theme

| leg | result | measurement |
|---|---|---|
| drag | PASS | real mouse down on empty title bar, moved 120,70, window moved exactly 120,70 |
| resize | PASS | real mouse on east 5px strip +90, south strip +50: 860x600 -> 950x650 |
| region follows resize | PASS | region box 950x650 = window, kind 3; corners 4/4 at new size |
| maximize | PASS | region removed (kind 0), window 1936x1048 |
| restore | PASS | region back, 950x650 |
| minimize | PASS | caption minimize button click, IsIconic true |
| tray left-click restore | PASS | not iconic, visible; corners 4/4 |
| close hides to tray | PASS | caption close click: hidden, process alive |
| tray show | PASS | same HWND visible again; corners 4/4 |
| tray Quit | PASS | right-click icon, menu Up+Enter (last item = Quit): process exited, exit code 0, not listed |

- The Yeager tray icon sits in the Windows 11 hidden-icons flyout. `Shell_NotifyIconGetRect` returns the chevron rect while the flyout is closed. The rig clicks the chevron, re-reads the rect (now the real icon in the flyout), and clicks the icon. It sends Escape first to close a flyout left open. No user tray setting was changed.
- DPI change was not exercised live: there is one monitor at 96 DPI. The DPI scaling of the radius is covered by unit tests (96/120/144/192). The region is rebuilt on `WM_DPICHANGED`.

## Build and tests (bound to 13e2998 code tree)

- Preflight: worktree clean at `9494805` before any edit (`git status` clean, HEAD 9494805).
- **Build 1** (01:39, `claude-build.log`): `cargo build --release --offline`, exit 0, 1m 53s, **zero compiler warnings**.
  - The only warnings are 3 Cargo manifest warnings (`unused field authors/description/repository in workspace.package`). They were already in round 1's `cargo-build.log` at base, from the workspace `Cargo.toml`, which this round does not touch.
  - Exe sha256 `32d2d768...a73f88`, 12,106,752 B. Runs `fix1-*` and `legs-*` used it.
- **Rebuild at the committed tree** (01:53, `claude-rebuild.log`). A `git stash`/`stash pop` check after build 1 had touched the source mtimes (same content), so I rebuilt to bind evidence strictly.
  - Exit 0, zero compiler warnings, same 3 manifest warnings.
  - Exe `target/release/yeager.exe`: 12,106,752 B, sha256 `b864d1f951bb1c16d088913ac1b238ba3dbc43acd94813e36655bde657527d8c`. The build is not bit-reproducible (same size, different hash).
  - **Tip-bound evidence on this exe:** `claude-tip-audit.log` (4/4 at first show and after show, both themes, preference 2 at first show). `claude-tip-legs-dark.log` and `claude-tip-legs-light.log`: 15/15 PASS each, corners 4/4 at all five capture points, tray Quit exit 0. Crops are `corners-shots/tip-*`.
- **Tests:**
  - `claude-test.log` (01:49, after build 1, identical source content): `cargo test --workspace --release --offline`, exit 0, **221 passed, 0 failed, 1 ignored**. Versus 219 at round 1: 4 tests of removed code deleted (frame style x3, inset), 6 region tests added. Yeager bin: 25.
  - **After the rebuild: NOT green.**
    - The full suite failed in 3 consecutive runs, each time only on `levi::adaptive_emit::tests::delay_only_applied_when_plan_delay_gt_zero` ("gap below inter_delay" 47.59 / 46.22 / 47.79 ms).
    - Logs: `claude-test-tip-run1-flake.log`, `claude-test-tip-run2-flake.log`, `claude-test-tip.log`.
    - Final run: `--no-fail-fast`, **220 passed, 1 failed (that test), 1 ignored**. All yeager/platform tests pass.
  - **Classification: pre-existing timing flake in an untouched crate.**
    - `crates/levi` has no diff in this round.
    - Round 1 logged the same test flaking (48.7 ms).
    - Alone, the test passes 8/8 (`claude-levi-flake-isolated.log`).
    - The `levi` lib suite alone, with no app code involved, fails it 1 in 5 (`claude-levi-lib-suite.log`).
    - The test asserts at least 50 ms between sends scheduled 60 ms apart, measured with the wall clock, on a VM where the timer tick is about 15.6 ms.
  - I did not keep rerunning until it went green, and I did not edit `levi` (out of scope). Recommendation for the coordinator: widen that tolerance or raise the timer resolution in the test. Then the suite is expected green: every other test passed in every run.

## Failure classes (build reliability ledger)

The build reliability skill v2 file (sha256 170960f3) is not present on this host, so I could not read its exact class names. The classes below follow its stated rules: classify every failure before rerunning, and never rerun blind.

- **Build: no failures.** Both builds ran once each, exit 0, in this agent's own shell. The shell did not stall, so the schtasks lane was not needed.
- **Tests, T1 TEST-TIMING-FLAKE (pre-existing, untouched crate `levi`):** see above. After the first failure it was classified before any rerun. The one rerun used `--no-fail-fast` to get the whole suite. It was then characterized (isolated 8/8 pass, `levi` lib suite 1/5 fail), and one final full run was made. No blind loop.
- **Product failures found and fixed:**
  - **F1 HOST-NO-DWM-ROUNDING:** no hardware composition, so DWM rounds nothing. Proven by the control window. Fixed by the region.
  - **F2 CHROME-BEFORE-HWND:** a timing defect, lazy HWND creation. Fixed by the creation hook plus deferred chrome.
  - **F3 INSET-TOP-ROW:** a visual artifact of the round-1 1px inset. Removed.
- **Rig failures, classified then fixed, none counted as product results:**
  - **R1 RIG-SCRIPT:** a PowerShell `Add-Type` referenced a type from another dynamic assembly, and a function's pipeline output was compared as its return value. In the first legs run this made corner legs report PASS from a truthy array. The run was discarded and rerun after the fix.
  - **R2 RIG-ENV-TRAY-OVERFLOW:** the tray icon was in the overflow flyout, so the click hit the chevron.
  - **R3 RIG-STATE-STALE-FLYOUT:** a flyout left open made the quit right-click land on the chevron.
  - The rig stopped its own Yeager process only in the runs where tray Quit had not completed. Those stops were logged `CLEANUP ... not counted as quit`. No foreign process was touched: each script aborts if a Yeager it did not start is running.

## Evidence index (docs/pkg/yeager-corners/)

- **Scripts:**
  - `claude-lib.ps1`: capture and audit helpers.
  - `claude-backdrop.ps1`, `claude-audit.ps1`, `claude-control.ps1`, `claude-legs.ps1`, `claude-traydbg.ps1`.
- **Logs:**
  - `claude-audit0.log` (round-1 tip), `claude-control.log`.
  - `claude-fix1-gl.log`, `claude-fix1-sw.log`.
  - `claude-legs-dark.log`, `claude-legs-light.log` and their `-stderr.txt` (renderer line).
  - `claude-traydbg.log`, `claude-renderer-*.txt`, `claude-build.log`, `claude-test.log`.
  - Tip-bound: `claude-rebuild.log`, `claude-tip-audit.log`, `claude-tip-legs-dark.log`, `claude-tip-legs-light.log`, `claude-test-tip*.log`, `claude-levi-*.log`.
- **Crops:** `corners-shots/` (4x crops), including `diag-taskbar.png` (overflow chevron).
  - The full-screen frames (about 1.5 MB each) were kept out of the repo, at `C:\projects\yeager-corners-task\claude-fix2\full-shots\` on Viktor-PC.
  - Round 1 committed its shots at the repo root `corners-shots/` (PrintWindow, invalid as evidence). I left them as they were.

## Open items for the coordinator

- Verify on a real-GPU Windows 11 host. Expected: round corners from the region, no DWM shadow. If the shadow is wanted on GPU hosts, the follow-up is a hybrid, but it needs a reliable "DWM will round" signal.
- The OpenGL renderer path is not measurable on Viktor-PC (no GL 2+).
