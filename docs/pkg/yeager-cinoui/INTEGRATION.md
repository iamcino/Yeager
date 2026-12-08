# Yeager cino-ui integration (Sona package)

## Dependency consumption
- Kit: cino-ui 0.3.0 from crates.io (NC intercepts landed in kit main and published 2026-12-08).
- Slint library path: cino_ui::library_paths() resolves the published crate's ui/index.slint.
- Rust crate: cino-ui 0.3.0 from crates.io with features windows; build.rs uses cino_ui::library_paths().
- Cargo.lock refreshed through cargo.

## Token map
Yeager token -> kit token (all 1:1; no Yeager-only extension tokens remain).
- dark -> dark
- accent -> accent
- label -> label
- label2 -> label2
- on-accent -> on-accent
- window-bg -> window-bg
- sidebar-bg -> sidebar-bg
- group -> group
- group-alt -> group-alt
- separator -> separator
- control-off -> control-off
- sidebar-sel -> sidebar-sel
- r-window -> r-window
- r-group -> r-group
- r-control -> r-control
- r-popup -> r-popup
- fs-title -> fs-title
- fs-body -> fs-body
- fs-sub -> fs-sub
- font -> font
Token count: 20.

## Icon map
- NavIcon kind 0 (General) -> Icons.sliders
- NavIcon kind 1 (Engine) -> Icons.shield
- NavIcon kind 2 (TCP) -> Icons.bolt
- NavIcon kind 3 (DNS) -> Icons.globe
- NavIcon kind 4 (Appearance) -> Icons.appearance
- PowerButton glyph -> Icons.power
Local NavIcon component and its path data deleted.

## Remaining Path-based glyphs
- app.slint CaptionButton minimize/close: window-chrome caption glyphs at 10px stroke; no kit equivalent at that size, kept local with reason.
- widgets.slint BrandMark logo: Yeager brand mark, no kit equivalent, kept local with reason.

## Chrome audit (U3)
Kit src/windows.rs (cino-ui 0.3.0) carries the NC paint intercepts:
- WM_NCPAINT
- WM_NCACTIVATE
- WM_NCUAHDRAWCAPTION (0x00AE)
- WM_NCUAHDRAWFRAME (0x00AF)
- WM_NCCALCSIZE wparam==0 handling
Yeager platform.rs region/subclass code swapped to cino_ui::windows::apply_window_chrome_with; local region code and corners_subclass_proc deleted. platform.rs shrink: local chrome/region/subclass implementation removed (~500 lines).
Kit gates: cargo test --features windows green (15 tests); gate_check --selftest green; drift_check selftest green. Kit branch pushed to origin and gitlab; not merged to kit main.

## Widgets alignment (U4)
Local widgets.slint components replaced with kit equivalents via re-export: Switch, GroupBox, RowSeparator, Row, ToggleRow, Segmented, PillButton, RadioRow, Swatch, TextField, ValueRow, LinkRow, PowerButton, ScrollBar. BrandMark remains local (Yeager-specific brand mark).

## Rig evidence (CP3 planned legs)
Software renderer, composited CopyFromScreen, contrasting backdrop. Interactive captures require Active console session; method stated. PrintWindow evidence invalid.

## Drift allowlist
Expiry 2026-12-20 respected.

## Suite evidence
Full workspace suite green under elevated run: C:\projects\sona-cinoui-task\suite-elevated.log.
