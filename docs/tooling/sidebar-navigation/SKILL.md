---
name: sidebar-navigation-verification
description: Verify Yeager sidebar targets through the production Slint tree.
version: 2
---

# Sidebar navigation verification

Defect class: menu-adjacent pointer input starts a window drag instead of
selecting a page. Mechanism: the kit Sidebar's fixed 12px horizontal padding
exposes its background drag TouchArea beside the 196x36 logical-pixel rows.
A production-tree probe at (8,94) leaves page=0 and emits one drag callback.
The existing visible row already accepts its full bounds; do not describe
this as an icon/text-only hit area or a native caption exclusion defect.

Countermeasure: retain the kit SidebarItem behavior and enlarge its actual
bounds to 204x40, with 8px between targets and space for its outward focus
ring. Test every row's four corners and center in both themes, assert the
selected page, and assert zero window-drag callbacks (UX-TARGET-01,
UX-SPACE-01). Check Tab and keyboard activation through the real MainWindow
(UX-FOCUS-01). The test uses a software backend, not a duplicate Slint tree.

Keep the background drag working outside the menu targets. A caption
exclusion change cannot fix client-area padding below the caption.
Check the current kit head before repinning; retain its semantic hover,
selected, and focus states (UX-STATE-01, UX-COLOR-01, UX-NATIVE-01).

Defect class: visible child overflow is mistaken for an enlarged target.
Mechanism: a 204px child inside a 196px wrapper can paint outside it while
input traversal rejects the point at the wrapper. Countermeasure: put the
kit row directly in a layout whose actual bounds cover its full target;
compose the kit Sidebar background with a configurable content layout.
Never infer hit bounds from painted overflow. The corner regression at
(8.5,76.5) caught the rejected-wrapper approach before push.
Composition needs explicit vertical-stretch as well as full-height geometry.
The headless renderer showed the sidebar ending at y=390 in a 600px window:
the measured shell/content/row/menu heights were 600/600/390/390. A percentage
height on the layout-managed sidebar constrained the row to preferred height.
Let the parent allocate menu height, bind the shell's content layout to shell
bounds, and bind its horizontal row to that full height; handle the spacer's drag
explicitly. Keep a positive empty-background drag
assertion beside the zero-drag menu assertions and compare a failed
preservation check with the original production tree before changing its
contract. The isolated original-tree probe at (110,400) passed.
Anchor the shell at (0,0) with the actual Window width/height to break the
child-height/parent-preferred-height cycle. Check the compile output for new
binding-loop warnings; a passing click test alone does not close that class.

Headless events do not prove native hit testing or visible focus/contrast.
Capture the exact-head app in both themes with row-edge clicks, frame hashes,
and app/driver integrity-level equality. Mark missing native legs NOT RUN.

Harness compile failure E0433: Rgb8Pixel is exported as slint::Rgb8Pixel,
not from slint::platform::software_renderer. Run cargo check --tests before
the behavior suite so a harness type error cannot be reported as a product
regression.

After moving TitleBar, a stretch-only row ended at y=428 of 600 and a
wheel probe sampled before animation completion. Bind the row to shell
height minus caption height and advance the test clock before clicking.

Caption collision (UX-TARGET-01, UX-STATE-01). A content-only TitleBar left
the brand inside native caption bounds. Keep the full-width bar above both
columns, with no sidebar caption exclusion. Probe Home below the strip and
verify the caption cannot activate it. Compare pointer hover and selected
frames for unwanted fills. Preserve keyboard focus and 204x40 row targets.

License drift (UX-TEXT-01, UX-FOCUS-01). A literal label survived a Cargo
license change. Bind the inherited package license and embedded root LICENSE,
scroll About and activate its LinkRow offline. Compare plain words in order
against the pre-format fixture before accepting any formatting change.
