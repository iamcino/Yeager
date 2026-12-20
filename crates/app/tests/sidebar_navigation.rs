//! Exercise the production Slint tree, including the kit Sidebar drag layer.
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, PointerEventButton, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, LogicalSize};
use std::{cell::Cell, rc::Rc};

slint::include_modules!();

#[path = "../src/license.rs"]
mod license;

#[test]
fn license_preserves_original_word_sequence() {
    // Frozen LICENSE from 18738d7 (footer font name later set to Inter). Strip only
    // presentation and local link targets.
    let original = include_str!("license-original.txt")
        .replace("](#distribution-license)", "")
        .replace("](#changes-and-new-works-license)", "")
        .replace(['#', '*', '`', '<', '>', '['], "");
    let plain = include_str!("../../../LICENSE");
    assert!(plain.starts_with("Copyright (c) 2026 Cino"));
    assert!(plain.contains("https://polyformproject.org/licenses/noncommercial/1.0.0"));
    assert_eq!(
        original.split_whitespace().collect::<Vec<_>>(),
        plain.split_whitespace().collect::<Vec<_>>()
    );
}

/// Sidebar rows below Home in visual order: (page, row top y).
const ROWS: [(i32, f32); 6] = [
    (2, 152.), // Engine
    (3, 192.), // TCP
    (4, 232.), // DNS
    (7, 272.), // Ad blocking
    (1, 342.), // General
    (5, 382.), // Appearance
];

struct Backend(Rc<MinimalSoftwareWindow>, Rc<Cell<u64>>);
impl Platform for Backend {
    fn duration_since_start(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.1.get())
    }

    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.0.clone())
    }
}

#[test]
fn sidebar_edges_select_without_starting_window_drag() {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
    let clock = Rc::new(Cell::new(0));
    slint::platform::set_platform(Box::new(Backend(window.clone(), clock.clone()))).unwrap();
    let ui = MainWindow::new().unwrap();
    license::bind(&ui);
    assert_eq!(ui.get_license_label(), "PolyForm Noncommercial 1.0.0");
    assert_eq!(ui.get_license_text(), include_str!("../../../LICENSE"));
    let drags = Rc::new(Cell::new(0));
    let count = drags.clone();
    ui.on_drag_window(move || count.set(count.get() + 1));
    ui.show().unwrap();
    window.set_size(LogicalSize::new(860., 600.));
    let mut pixels = vec![slint::Rgb8Pixel::default(); 860 * 600];
    window.draw_if_needed(|renderer| {
        renderer.render(&mut pixels, 860);
    });
    let click = |x, y| {
        let position = LogicalPosition::new(x, y);
        window.dispatch_event(WindowEvent::PointerMoved { position });
        window.dispatch_event(WindowEvent::PointerPressed {
            position,
            button: PointerEventButton::Left,
        });
        window.dispatch_event(WindowEvent::PointerReleased {
            position,
            button: PointerEventButton::Left,
        });
    };
    let capture = |path: &str, pixels: &[slint::Rgb8Pixel]| {
        let mut image = b"P6\n860 600\n255\n".to_vec();
        for pixel in pixels {
            image.extend_from_slice(&[pixel.r, pixel.g, pixel.b]);
        }
        std::fs::write(path, image).unwrap();
    };
    for dark in [false, true] {
        ui.set_dark(dark);
        // --- Floating panel geometry + Home states (UX-STATE-01,
        // UX-CONTRAST-01, UX-FOCUS-01), sampled from rendered pixels. ---
        ui.set_page(0);
        let render = |pixels: &mut Vec<slint::Rgb8Pixel>| {
            // Cino-UI 0.13 pages fade in. A page exists once it is drawn,
            // its entrance starts on the next timer tick and is done 200 ms
            // later: draw, then two ticks, then the real draw.
            window.request_redraw();
            window.draw_if_needed(|renderer| {
                renderer.render(pixels, 860);
            });
            for _ in 0..2 {
                clock.set(clock.get() + 500);
                slint::platform::update_timers_and_animations();
            }
            window.request_redraw();
            window.draw_if_needed(|renderer| {
                renderer.render(pixels, 860);
            });
        };
        let px = |pixels: &[slint::Rgb8Pixel], x: usize, y: usize| {
            let p = pixels[y * 860 + x];
            (p.r, p.g, p.b)
        };
        let lum = |c: (u8, u8, u8)| {
            let f = |v: u8| {
                let v = v as f64 / 255.0;
                if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
            };
            0.2126 * f(c.0) + 0.7152 * f(c.1) + 0.0722 * f(c.2)
        };
        let ratio = |a: (u8, u8, u8), b: (u8, u8, u8)| {
            let (la, lb) = (lum(a), lum(b));
            (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
        };
        window.dispatch_event(WindowEvent::PointerMoved {
            position: LogicalPosition::new(500., 300.),
        });
        render(&mut pixels);
        // Unified title row: the panel floats 10px from every window edge
        // (top edge y=10, under the 52px caption band), and the first
        // content card starts below the page title at y=64. Window tone
        // above each edge, panel/card tone below, in both columns.
        assert_ne!(px(&pixels, 110, 8), px(&pixels, 110, 14), "panel top dark={dark}");
        assert_ne!(px(&pixels, 400, 62), px(&pixels, 400, 67), "card top dark={dark}");
        // Panel floats: window tone left of x=10, panel tone inside, and
        // the rounded corner leaves window tone at the panel corner point.
        assert_ne!(px(&pixels, 6, 300), px(&pixels, 110, 300), "panel float dark={dark}");
        assert_eq!(px(&pixels, 12, 12), px(&pixels, 6, 300), "panel corner dark={dark}");
        // Home selected (page 0, pointer away) vs normal (page 1).
        let home_selected = px(&pixels, 218, 98);
        ui.set_page(1);
        render(&mut pixels);
        let home_normal = px(&pixels, 218, 98);
        assert_ne!(home_selected, home_normal, "home selected dark={dark}");
        // Hover, then pressed, on the whole Home row.
        window.dispatch_event(WindowEvent::PointerMoved {
            position: LogicalPosition::new(110., 98.),
        });
        render(&mut pixels);
        let home_hover = px(&pixels, 218, 98);
        assert_ne!(home_hover, home_normal, "home hover dark={dark}");
        window.dispatch_event(WindowEvent::PointerPressed {
            position: LogicalPosition::new(110., 98.),
            button: PointerEventButton::Left,
        });
        render(&mut pixels);
        let home_pressed = px(&pixels, 218, 98);
        assert_ne!(home_pressed, home_normal, "home pressed dark={dark}");
        if dark {
            // Kit tokens: hover separator #ffffff14, pressed/selected
            // sidebar-sel #ffffff1a. On light both are #0000000d, so the
            // pressed step is only separable from hover on dark.
            assert_ne!(home_pressed, home_hover, "home pressed step dark");
        }
        window.dispatch_event(WindowEvent::PointerReleased {
            position: LogicalPosition::new(110., 98.),
            button: PointerEventButton::Left,
        });
        assert_eq!(ui.get_page(), 0, "home press release activates dark={dark}");
        // Contrast: Theme.label and alpha-composited Theme.label2 on each
        // sampled Home background clear 4.5:1 in both themes.
        let label = if dark { (0xf5, 0xf5, 0xf7) } else { (0x1d, 0x1d, 0x1f) };
        let label2 = if dark { (0xeb, 0xeb, 0xf5, 0xa6) } else { (0x3c, 0x3c, 0x43, 0xc7) };
        for (state, bg) in [
            ("normal", home_normal),
            ("hover", home_hover),
            ("pressed", home_pressed),
            ("selected", home_selected),
        ] {
            assert!(ratio(label, bg) >= 4.5, "label contrast {state} dark={dark} {}", ratio(label, bg));
            let a = label2.3 as f64 / 255.0;
            let comp = (
                (label2.0 as f64 * a + bg.0 as f64 * (1.0 - a)).round() as u8,
                (label2.1 as f64 * a + bg.1 as f64 * (1.0 - a)).round() as u8,
                (label2.2 as f64 * a + bg.2 as f64 * (1.0 - a)).round() as u8,
            );
            assert!(ratio(comp, bg) >= 4.5, "label2 contrast {state} dark={dark} {}", ratio(comp, bg));
        }
        // Keyboard focus ring reaches Home by Tab and clears 3:1 against
        // the panel tone just above the row top edge (y=82, ring at -4px).
        let panel_tone = px(&pixels, 110, 300);
        let mut ring_found = false;
        for _ in 0..64 {
            let text = slint::platform::Key::Tab.into();
            window.dispatch_event(WindowEvent::KeyPressed { text });
            window.dispatch_event(WindowEvent::KeyReleased {
                text: slint::platform::Key::Tab.into(),
            });
            render(&mut pixels);
            let ring = px(&pixels, 122, 79);
            if ring != home_selected && ratio(ring, panel_tone) >= 3.0 {
                ring_found = true;
                break;
            }
        }
        assert!(ring_found, "home focus ring dark={dark}");
        ui.set_page(1);
        click(40., 30.);
        assert_eq!(ui.get_page(), 1, "caption must not activate Home");
        drags.set(0);
        click(40., 98.);
        assert_eq!(ui.get_page(), 0, "Home row must activate Home");
        ui.set_page(1);
        // Draw the page, then let its entrance (Cino-UI 0.13) run out.
        window.request_redraw();
        window.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, 860);
        });
        for _ in 0..2 {
            clock.set(clock.get() + 500);
            slint::platform::update_timers_and_animations();
        }
        window.request_redraw();
        window.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, 860);
        });
        window.dispatch_event(WindowEvent::PointerScrolled {
            position: LogicalPosition::new(500., 400.),
            delta_x: 0.,
            delta_y: -2000.,
        });
        // Finish Slint's animated wheel scroll before sampling the last row.
        clock.set(clock.get() + 500);
        slint::platform::update_timers_and_animations();
        window.request_redraw();
        window.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, 860);
        });
        if let Ok(path) = std::env::var("SIDEBAR_PROBE_IMAGE") {
            capture(&format!("{path}-{dark}.ppm"), &pixels);
        }
        click(500., 520.);
        assert_eq!(ui.get_page(), 6, "About must open the offline license");
        for (page, top) in ROWS {
            // Floating panel layout: caption band 52px, panel x=10..238,
            // y=10..590; brand above the Home row (y=82). Rows are 38px
            // high on a 40px pitch, with a 32px section label before the
            // Protection and App groups. Each kit row owns its full
            // x=20..228, 38px-high target.
            for (x, dy) in [
                (20.5, 0.5),
                (227.5, 0.5),
                (20.5, 37.5),
                (227.5, 37.5),
                (124., 19.),
            ] {
                ui.set_page(0);
                click(x, top + dy);
                assert_eq!(ui.get_page(), page, "dark={dark} page={page} x={x} dy={dy}");
                assert_eq!(drags.get(), 0, "sidebar row started native drag");
            }
        }
    }
    // The surrounding sidebar strip looks like part of the menu row, but
    // the stock Sidebar's 12px layout padding sends it to window dragging.
    ui.set_page(0);
    click(20., 361.);
    assert_eq!(
        ui.get_page(),
        1,
        "row edge must select General; drag callbacks={}",
        drags.get()
    );
    // A pointer-selected kit row takes focus; Tab then follows visual order
    // and skips the section labels. Start on Engine and activate every row
    // below it using both supported keys with no mouse input.
    click(20., 171.);
    assert_eq!(ui.get_page(), 2, "row edge must select Engine");
    for (i, (page, _)) in ROWS.into_iter().enumerate() {
        ui.set_page(0);
        let text: slint::SharedString = if i % 2 == 0 {
            " ".into()
        } else {
            slint::platform::Key::Return.into()
        };
        window.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        window.dispatch_event(WindowEvent::KeyReleased { text });
        assert_eq!(ui.get_page(), page, "keyboard activation page={page}");
        let text = slint::platform::Key::Tab.into();
        window.dispatch_event(WindowEvent::KeyPressed { text });
        window.dispatch_event(WindowEvent::KeyReleased {
            text: slint::platform::Key::Tab.into(),
        });
    }
    // Empty sidebar space still drags, while menu edge clicks must not.
    assert_eq!(drags.get(), 0);
    click(110., 450.);
    if let Ok(path) = std::env::var("SIDEBAR_PROBE_IMAGE") {
        eprintln!("window size {:?}", ui.window().size());
        window.request_redraw();
        window.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, 860);
        });
        capture(&path, &pixels);
    }
    assert_eq!(
        drags.get(),
        1,
        "empty sidebar background must retain window drag"
    );
}
