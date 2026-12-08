# Yeager DWM corners - Viktor report

Package nonce: VKTCORNERS-20261207-5E9B
Branch: feat/dwm-corners-viktor (base 839b26b6). No merge, no PR/MR. Merge is Cino's decision.

## Verdict

FAIL (corner proof). Per the specified corner pixel test, the corner pixel equals the window inner color in both themes (nearer=inner), so the inset hypothesis failed as measured. Plain statement: rounded-corner desktop show-through was NOT proven. Read the capture-method diagnosis below before treating this as a product defect.

## AC results

- AC1 patch applied (U1): PASS. 3 files, 223 insertions, 14 deletions.
- AC2 tests (U2): PASS. cargo test --release --offline via ViktorCargo EXITCODE=0, 219 passed, 0 failed, 1 ignored. Named test dwm_frame_inset_keeps_one_pixel_unless_zoomed passed (23 passed in the yeager bin).
- AC3 walk (U4): PARTIAL. Every capture leg produced a file; the quit leg FAIL (below). Corner pixel verdict FAIL in both themes.
- AC4 pushes: see git section of progress.log and final tip sha.
- AC5: final answer carries nonce, verdict word, branch tip sha.

## Build (U3)

- exe: target/release/yeager.exe, 12098560 bytes
- sha256: 802C3C24A00680C35DAE7CD65901A1A2C64A9C8358A06874D4278B8F6B5A15E0 (verified on disk 2026-12-08; cargo-build.done reads 0 2026-12-08T00:54:20, build finished in 2m 14s)

## Corner pixel table (final walk3 run, 01:08-01:09)

Method: PrintWindow PW_RENDERFULLCONTENT for window and shell; wallpaper reference sampled from shell PrintWindow at screen point just outside the window corner. Distances are Euclidean RGB.

| theme | corner | corner RGB | inner RGB (6px in) | wallpaper RGB | nearer |
|---|---|---|---|---|---|
| dark | tl | (28,28,30) | (33,33,36) | (233,239,252) | inner |
| dark | tr | (28,28,30) | (28,28,30) | (233,239,252) | inner |
| light | tl | (236,236,240) | (243,243,246) | (201,212,235) | inner |
| light | tr | (236,236,240) | (236,236,240) | (201,212,235) | inner |

PASS requires nearer=wallpaper in both themes. Result: FAIL, 0 of 4 corners.

Note: an earlier run sampled the same table with wallpaper (176,182,188) dark and (255,238,186) light; conclusion unchanged. Dark window-bg matches Theme dark #1c1c1e (28,28,30); light matches #ececf0 (236,236,240), so both themes really rendered (an early light run rendered dark until the config write was fixed to UTF-8 without BOM; BOM breaks serde_json parsing in erwin config load).

DWM readback during captures: full-window PrintWindow captures read dwmCornerPref=0 dwmBackdrop=0; the tray-show capture read dwmCornerPref=2 (DWMWCP_ROUND) dwmBackdrop=1 (DWMSBT_NONE) after apply_window_chrome re-ran on show. Inconsistent first-capture readback is recorded as observed.

## Leg-by-leg walk results (walk3.log, shots in corners-shots/)

- full dark: walk3-full-dark.png 860x600 captured. PASS (file).
- corners dark: walk3-corner-tl-dark.png, walk3-corner-tr-dark.png (80px crop at 4x). Captured; pixel verdict FAIL above.
- drag: window moved 130,130 to 230,130 (100px), walk3-drag-dark.png. PASS.
- minimize + tray-show: IsIconic=True after minimize; second launch (Local Yeager_Show single-instance event, the same show path the tray left click uses) restored visible, not iconic; walk3-trayshow-dark.png. PASS with that restore mechanism recorded.
- theme switch: dark instance stopped, config dark:false (UTF-8 no BOM), relaunch.
- full light: walk3-full-light.png captured; light bg verified by pixels. PASS (file).
- corners light: walk3-corner-tl-light.png, walk3-corner-tr-light.png. Captured; pixel verdict FAIL above.
- wallpaper references: walk3-wallpaper-dark.png, walk3-wallpaper-light.png saved.
- quit: FAIL. Tray Quit via UI Automation did not reach the menu (final run: chevron Show Hidden Icons not found; earlier runs found only the taskbar button, then no clickable point). leg quit process-gone=False after the tray attempt. The rig then terminated the process for cleanup (post-cleanup process-gone=True), explicitly not counted as a tray quit. AC3 quit sub-leg is therefore FAIL, recorded, not hidden.

## Capture-method diagnosis (next diagnosis)

- Screen-composition capture (the decisive test for DWM rounding, CopyFromScreen or BitBlt from the screen DC) is blocked in this interactive session: BitBlt SRCCOPY returned err 6 (invalid handle), CAPTUREBLT err 5, CopyFromScreen threw The handle is invalid even for 50x50 (probes probe2/probe4, 2026-12-08). GetDC(0) succeeds and the primary screen reports 1707x960, so this looks like a restricted virtual display session, not a missing desktop.
- PrintWindow renders the window backing store and bypasses DWM composition, so its extreme corner pixel is the Slint window background by construction; it cannot observe the DWM clip even when DWMWCP_ROUND is applied. That fully explains nearer=inner without yet proving the product square.
- Next diagnosis, in order: (1) re-run the same corner sampling from a physical console session where BitBlt/CopyFromScreen works, window over a contrasting wallpaper; (2) read back DWMWA_WINDOW_CORNER_PREFERENCE right after apply_window_chrome on first show and explain the 0 vs 2 discrepancy; (3) if composed corners still show window color, inspect whether winit transparent plus blur-behind-off actually left the HWND on the DWM rounding path (platform.rs disable_blur_behind, restore_frame_style, dwm_frame_inset 1px).

## Test flake note

One earlier levi timing flake: delay_only_applied_when_plan_delay_gt_zero at 48.7ms, passed on rerun; already noted in progress.log. Final U2 run: 219 passed, 0 failed, 1 ignored.

## Commit-ready summary

DWM native rounded corners for Yeager: restore WS_CAPTION/WS_THICKFRAME, subclass WM_NCCALCSIZE keeping a 1px DWM frame via dwm_frame_inset (untouched when zoomed), disable winit blur-behind, DWMWCP_ROUND with DWMSBT_NONE and border color none; Slint keeps the 14px radius; custom tray unchanged; Mica off; no DWM shadow change requested. Walk evidence shows the pixel proof failing under the only capture method available in this session; composed-desktop retest required before merge.
