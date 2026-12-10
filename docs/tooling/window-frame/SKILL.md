---
name: yeager-native-window-frame
description: Verify Yeager's native caption integration through the owning kit.
---

# Native caption regression

Defect class (11/12/2026): maximize hit testing passed while a physical click
did nothing. Mechanism: cino-ui 0.4.0 returned HTMAXBUTTON and disabled Slint
pointer callbacks, but relied on default non-client tracking for its custom
button rectangle. Countermeasure: the kit owns capture, press/release,
cancellation and SC_MAXIMIZE/SC_RESTORE dispatch. Keep one retained bind_frame
and its existing WindowFrame projection. Do not add an app subclass or a
second Slint click path.

The workspace Cargo patch pins cino-ui c9ad7eaa938e6122b4d8d84bbc2151f49d7ff902
from the public canonical kit repository, pending an owner-approved release.
Runtime and build dependencies must resolve to the same kit source. Replace
the patch with the released version after that release, before retiring the
referenced branch. Review Cargo.lock for unrelated resolver movement and run
cargo tree --locked -p yeager --depth 0 before compilation.

UX-NATIVE-01: verify an actual maximize click and a second click restoring the
real Yeager HWND. A return value of 9 from WM_NCHITTEST proves only geometry.
Run the kit's tests/caption_click.rs regression, including the old-code failure,
captured client release, release outside, lost capture and cancel mode.
UX-STATE-01: check visible hover/pressed states independently. Snap Layouts
requires HTMAXBUTTON and the shell hover path; a passing click test or screenshot
of a maximized window cannot prove a hover flyout. Record missing physical
observations as UNVERIFIED. Tests that send Win32 messages to an elevated
Yeager HWND must use the same integrity level; UIPI can return zero on denial.
