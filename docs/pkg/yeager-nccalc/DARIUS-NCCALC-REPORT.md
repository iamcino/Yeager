# Darius Report: `yeager-nccalc-frame-fix`

- **Branch**: `fix/nccalcsize-frame` (base `1084873`)
- **Author / Committer**: `Cino <duongtheson@proton.me>`
- **Renderer (Rig)**: `Slint: Build config: debug; Backend: software` (`SLINT_BACKEND=winit-software`, `SLINT_DEBUG_PERFORMANCE=refresh_lazy,console`)
- **Session**: `2` (`console`, `Active`, `garen-pc`)

## 1. Mechanism (from source & Session 2 evidence)

1. **`winit 0.30.13` `WM_NCCALCSIZE` gap**:
   - `winit` keeps `WS_CAPTION | WS_BORDER | WS_SYSMENU` on frameless windows (`window_state.rs:258`) and achieves frameless geometry by returning `0` from `WM_NCCALCSIZE` (`event_loop.rs:1162-1199`).
   - However, `event_loop.rs:1164-1166` only handles `wparam != 0` when decorations are off; **`wparam == 0` falls through to `DefWindowProc`**, which carves a non-client caption strip from `WS_CAPTION`.
2. **Additional Session 2 Rig Finding (`WM_NCPAINT` / `SetWindowRgn` interaction)**:
   - Even with `WM_NCCALCSIZE` (`wparam == 0` and `wparam != 0`) returning `0` and `GetClientRect == GetWindowRect` (`860x600`, or `1280x752 == rcWork` when maximized), Windows **still paints the classic Basic/GDI title bar** (`Yeager` + `- [] X` on `#B9D1EA`) directly into `GetWindowDC` on initial show, tray show, `SWP_FRAMECHANGED`, maximize, and restore.
   - Cause: `platform.rs` applies `SetWindowRgn` (which disables DWM modern NC composition for the HWND) while `WS_CAPTION` remains set and `WM_NCPAINT` / `WM_NCACTIVATE` fall through to `DefWindowProc`. Under Slint's `refresh_lazy` software renderer, this GDI-painted caption persists over the client area until Slint repaints.
   - Per package hard rules (`no window-style changes, no WM_NCPAINT handling`), neither `WM_NCPAINT` nor `WS_CAPTION` was modified.

## 2. Diff Summary

Allowed paths only (`crates/app/src/platform.rs`, `docs/pkg/yeager-nccalc/`):

- `crates/app/src/platform.rs`:
  - Added pure helper `nccalc_client_rect(rect: RECT, zoomed: bool, work_area: Option<RECT>) -> RECT`:
    - Degenerate rects (`right <= left || bottom <= top`) returned unchanged.
    - When `zoomed` and `work_area` is `Some(work)` (valid), clamps `rect` to `work`.
    - Otherwise returns `rect` unchanged.
  - Updated `corners_subclass_proc` to intercept `WM_NCCALCSIZE` when `wparam == 0` before `DefSubclassProc`:
    - Queries `IsZoomed(hwnd)`; if zoomed, queries `MonitorFromRect(rect, MONITOR_DEFAULTTONULL)` + `GetMonitorInfoW` (`rcWork`).
    - Updates `*rect` via `nccalc_client_rect` and returns `0` without calling `DefSubclassProc`.
    - Leaves `wparam != 0` on the existing `DefSubclassProc` + `WM_WINDOWPOSCHANGED` / `WM_DPICHANGED` region path.
  - Added 4 unit tests in `platform::tests`:
    - `nccalc_normal_rect_unchanged`
    - `nccalc_zoomed_clamps_to_work_area`
    - `nccalc_zoomed_without_monitor_info_unchanged`
    - `nccalc_degenerate_rect_unchanged`

## 3. Test Output (`cargo test --offline`)

### Unit tests (`cargo test --offline -p yeager nccalc`)
```text
running 4 tests
test platform::tests::nccalc_degenerate_rect_unchanged ... ok
test platform::tests::nccalc_normal_rect_unchanged ... ok
test platform::tests::nccalc_zoomed_clamps_to_work_area ... ok
test platform::tests::nccalc_zoomed_without_monitor_info_unchanged ... ok

test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 25 filtered out; finished in 0.00s
```

### Workspace suite (`cargo test --offline`)
| Crate | Passed | Failed | Ignored | Notes |
|---|---:|---:|---:|---|
| `common` | 6 | 0 | 0 | |
| `erwin` | 17 | 0 | 0 | |
| `hange` | 105 | 0 | 1 | Pre-existing ignored: `pool::tests::live_routes` |
| `levi` (unit) | 61 | 0 | 0 | |
| `levi` (bin) | 0 | 0 | 0 | |
| `levi` (`api_contract`) | 7 | 0 | 0 | |
| `yeager` | 29 | 0 | 0 | Includes 4 new `nccalc_*` tests |
| **Total** | **225** | **0** | **1** | 0 doc-test failures |

## 4. Session 2 Rig Acceptance Legs

Run in Session 2 (`console`, `Active`) via Interactive scheduled task `DariusNccalcRig` (`CopyFromScreen` composited capture over solid `White` backdrop, dark theme, `target/debug/yeager.exe` hash `6B1B0228A80A`). Full log: `docs/pkg/yeager-nccalc/rig.log`.

| Leg | Rect / UIA Assertion | Top-Strip Pixel Check | Other Assertions | Capture File |
|---|---|---|---|---|
| `start` | `win=860x600`, `cli=860x600`, `uia=160,160,860x600` (PASS) | **FAIL** (`brightStrip=6`, classic caption painted) | `corners=4/4` | `shots/start.png` |
| `tray-hide-show-1` | `win=860x600`, `cli=860x600`, `uia=160,160,860x600` (PASS) | **FAIL** (`brightStrip=9`, classic caption painted) | `hidden=True` | `shots/tray-show-1.png` |
| `tray-hide-show-2` | `win=860x600`, `cli=860x600`, `uia=160,160,860x600` (PASS) | `brightStrip=0` (Slint repainted over strip) | `hidden=False` | `shots/tray-show-2.png` |
| `tray-hide-show-3` | `win=860x600`, `cli=860x600`, `uia=160,160,860x600` (PASS) | **FAIL** (`brightStrip=9`, classic caption painted) | `hidden=True` | `shots/tray-show-3.png` |
| `swp-framechanged` | `win=860x600`, `cli=860x600`, `uia=160,160,860x600` (PASS) | **FAIL** (`brightStrip=9`, classic caption painted) | `SWP_FRAMECHANGED` (`0x0023`) | `shots/swp-framechanged.png` |
| `maximize` | `zoomed=True`, `cli=1280x752 == rcWork=1280x752`, `uia=0,0,1280x752` (PASS) | **FAIL** (`brightStrip=9`, classic caption painted) | `rgnKind=0` | `shots/maximized.png` |
| `restore` | `win=860x600`, `cli=860x600`, `uia=160,160,860x600` (PASS) | **FAIL** (`brightStrip=9`, classic caption painted) | `rgnKind=3`, `corners=4/4` | `shots/restored.png` |
| `drag` | `uia=280,230,860x600` (`dx=120, dy=70`) (PASS) | — | Real mouse drag | `shots/after-drag.png` |
| `resize` | `win=950x600`, `cli=950x600`, `rgnKind=3`, `rgnBox=950x600` | — | `dw=90, dh=0` (south edge at `y=828` was behind taskbar at `y=752`) | `shots/after-resize.png` |
| `tray-quit` | — | — | `exited=True`, `exitCode=0` (PASS) | — |

## 5. Conclusion

- `WM_NCCALCSIZE` (`wparam == 0`) interception is implemented, unit-tested, and verified in Session 2 (`GetClientRect == GetWindowRect` on normal/restored/tray-show/`SWP_FRAMECHANGED`, and `GetClientRect == rcWork` on maximize).
- **However**, Session 2 composited captures (`start.png`, `tray-show-1.png`, `tray-show-3.png`, `swp-framechanged.png`, `maximized.png`, `restored.png`) demonstrate that `WM_NCCALCSIZE` interception alone does **not** prevent the native title bar from appearing: `DefWindowProc(WM_NCPAINT)` / `DefWindowProc(WM_NCACTIVATE)` still paints the classic caption bar when `WS_CAPTION` + `SetWindowRgn` are present. Eliminating that paint requires either handling `WM_NCPAINT`/`WM_NCACTIVATE` or removing `WS_CAPTION` — both of which are outside the current package's hard rules.


---

## 6. A2 & A3 Addendum (`yeager-nccalc-ncpaint` -> `yeager-nccalc-ncuah`)

### 6.1 A2 BLOCKER Evidence Restated
In A2 (`gw 20261208T073847-ab8259`, `target/debug/yeager.exe` hash `C1396CD58873`), `corners_subclass_proc` added `WM_NCPAINT` (`return 0`) and `WM_NCACTIVATE` (`return 1`) intercepts before `DefSubclassProc`:
- **Cleaned paths** (steady-state / frame-recalc): `tray-show-1.png`, `tray-show-3.png`, `swp-framechanged.png`, `maximized.png` showed only the dark app header (`brightStrip=0`, `client == window` / `client == rcWork`).
- **Remaining classic `#B9D1EA` caption paths** (`brightStrip=6`): `start.png`, `restored.png`, and `after-drag.png` still painted the classic `#B9D1EA` caption bar (`Yeager` text + `- [] X` buttons) on initial show and restore/activation transitions because `DefWindowProc`'s theme drawing routes those frames through the undocumented `WM_NCUAHDRAWCAPTION` (`0x00AE`) and `WM_NCUAHDRAWFRAME` (`0x00AF`) messages, bypassing `WM_NCPAINT` suppression.
- Per A2's spec boundary ("All other messages keep the current path"), A2 stopped at CP3 with a `BLOCKER` report.

### 6.2 A3 Mechanism & Secondary-Repaint Decision
- **Mechanism**: In `corners_subclass_proc` (`crates/app/src/platform.rs`), before `DefSubclassProc`, `WM_NCUAHDRAWCAPTION` (`0x00AE`) and `WM_NCUAHDRAWFRAME` (`0x00AF`) are intercepted and return `0`, alongside `WM_NCPAINT` (`return 0`), `WM_NCACTIVATE` (`return 1`), and `WM_NCCALCSIZE` (`wparam == 0`, `return 0`). Window styles (`WS_CAPTION`) remain untouched.
- **Secondary-repaint decision**: **Not needed**. The Session 2 rig rerun (`8971C7BE22DC`) with only the `WM_NCUAHDRAWCAPTION` / `WM_NCUAHDRAWFRAME` intercepts produced `captionPixels=0`, `brightStrip=0`, and `maxStripDist=0` against the dark app background `ref=(28,28,30)` on **all 9 captures**, including `start.png` and immediate post-restore `restored.png` and `after-drag.png`.

### 6.3 A3 Diff Summary (A2 + A3 Combined)
Allowed paths only (`crates/app/src/platform.rs`, `docs/pkg/yeager-nccalc/`):
- `crates/app/src/platform.rs`:
  - In `corners_subclass_proc`, before `DefSubclassProc`:
    - Intercept `WM_NCPAINT`, `WM_NCUAHDRAWCAPTION` (`0x00AE`), and `WM_NCUAHDRAWFRAME` (`0x00AF`) -> `return 0`.
    - Intercept `WM_NCACTIVATE` -> `return 1`.
    - Existing `WM_NCCALCSIZE` (`wparam == 0`) intercept and `WM_WINDOWPOSCHANGED` / `WM_DPICHANGED` region update preserved.
- `docs/pkg/yeager-nccalc/darius-rig.ps1`:
  - Fixed `Capture-Check` ref sampling from `(+300,+120)` (Connect button) to `(+260,+38)` (dark app background `(28,28,30)`) and top-strip sampling at `dy=(4,10,16)`, `dx=(260,420,580)` with direct `#B9D1EA`-class detection (`captionPixels == 0`, `brightStrip == 0`, `maxStripDist < 45`).
  - Added visible + presented-window assertion (`refLuma < 120`) with one retry on unpresented frames.
  - Polled `hidden=True` before every `tray-hide-show-*` show.
  - Settled `TrayClick` overflow flyout rect before clicking (`tray-hide-show-1..3` and `tray-quit`).
  - Updated `resize` edge inset (`-3`, fallback `-4`) and `dw > 0 && dh > 0` check, and `maximize` check (`IsZoomed`, `rgnKind != 3`, `client == rcWork`, `stripOk`).
- `docs/pkg/yeager-nccalc/rig.log`, `docs/pkg/yeager-nccalc/rig-stderr.txt`, `docs/pkg/yeager-nccalc/shots/*.png`, `docs/pkg/yeager-nccalc/DARIUS-NCCALC-REPORT.md`: updated A3 rig artifacts and report addendum.

### 6.4 A3 Test Output (`cargo test --offline --workspace`)
- `common`: 6 passed, 0 failed
- `erwin`: 17 passed, 0 failed
- `hange`: 105 passed, 0 failed, 1 pre-existing ignored (`pool::tests::live_routes`)
- `levi` (lib): 61 passed, 0 failed
- `levi` (bin): 0 passed, 0 failed
- `levi` (`api_contract`): 7 passed, 0 failed
- `yeager`: 29 passed, 0 failed
- Doc-tests: 0 failed
- **Total**: **225 passed, 0 failed, 1 pre-existing ignored** (`pool::tests::live_routes`).

### 6.5 A3 Session 2 Rig Acceptance Table
Run in Session 2 (`console`, `Active`) via Interactive scheduled task `DariusRigA3` (`CopyFromScreen` composited capture over solid `White` backdrop, dark theme, `target/debug/yeager.exe` hash `8971C7BE22DC`, renderer `Slint: Build config: debug; Backend: software`). Full log: `docs/pkg/yeager-nccalc/rig.log`.

| Leg | Result | Geometry / State Assertions | Top-Strip Check (`ref=(28,28,30)`) | Capture File |
|---|---|---|---|---|
| `start` | **PASS** | `win=860x600`, `cli=860x600`, `uia=160,160,860x600`, `corners=4/4` | `captionPixels=0`, `brightStrip=0`, `maxStripDist=0` | `shots/start.png` |
| `tray-hide-show-1` | **PASS** | `hidden=True`, `clicked=954,655,994,695`, `win=860x600`, `cli=860x600` | `captionPixels=0`, `brightStrip=0`, `maxStripDist=0` | `shots/tray-show-1.png` |
| `tray-hide-show-2` | **PASS** | `hidden=True`, `clicked=954,655,994,695`, `win=860x600`, `cli=860x600` | `captionPixels=0`, `brightStrip=0`, `maxStripDist=0` | `shots/tray-show-2.png` |
| `tray-hide-show-3` | **PASS** | `hidden=True`, `clicked=954,655,994,695`, `win=860x600`, `cli=860x600` | `captionPixels=0`, `brightStrip=0`, `maxStripDist=0` | `shots/tray-show-3.png` |
| `swp-framechanged` | **PASS** | `win=860x600`, `cli=860x600`, `SWP_FRAMECHANGED` (`0x0023`) | `captionPixels=0`, `brightStrip=0`, `maxStripDist=0` | `shots/swp-framechanged.png` |
| `maximize` | **PASS** | `zoomed=True`, `rgnKind=2`, `cli=1280x752 == rcWork=1280x752`, `uia=0,0,1280x752` | `captionPixels=0`, `brightStrip=0`, `maxStripDist=0` | `shots/maximized.png` |
| `restore` | **PASS** | `rgnKind=3`, `win=860x600`, `cli=860x600`, `corners=4/4` | `captionPixels=0`, `brightStrip=0`, `maxStripDist=0` | `shots/restored.png` |
| `drag` | **PASS** | `dx=120`, `dy=70`, `uia=280,230,860x600` | `captionPixels=0`, `brightStrip=0`, `maxStripDist=0` | `shots/after-drag.png` |
| `resize` | **PASS** | `dw=90`, `dh=50`, `rgnKind=3`, `rgnBox=950x650`, `win=950x650`, `cli=950x650` | `captionPixels=0`, `brightStrip=0`, `maxStripDist=0` | `shots/after-resize.png` |
| `tray-quit` | **PASS** | `rightClicked=982,655,1022,695`, `exited=True`, `exitCode=0` | — | — |
