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
    // Frozen LICENSE from 18738d7. Strip only presentation and local link targets.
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
            clock.set(clock.get() + 500);
            slint::platform::update_timers_and_animations();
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
        // Panel top edge y=68 aligns the first content card top edge:
        // window tone above, panel/card tone below, in both columns.
        assert_ne!(px(&pixels, 110, 66), px(&pixels, 110, 70), "panel top dark={dark}");
        assert_ne!(px(&pixels, 400, 66), px(&pixels, 400, 70), "card top dark={dark}");
        // Panel floats: window tone left of x=12, panel tone inside, and
        // the rounded corner leaves window tone at the panel corner point.
        assert_ne!(px(&pixels, 6, 300), px(&pixels, 110, 300), "panel float dark={dark}");
        assert_eq!(px(&pixels, 12, 68), px(&pixels, 6, 300), "panel corner dark={dark}");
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
        // the panel tone at the row top edge.
        let panel_tone = px(&pixels, 110, 300);
        let mut ring_found = false;
        for _ in 0..64 {
            let text = slint::platform::Key::Tab.into();
            window.dispatch_event(WindowEvent::KeyPressed { text });
            window.dispatch_event(WindowEvent::KeyReleased {
                text: slint::platform::Key::Tab.into(),
            });
            render(&mut pixels);
            let ring = px(&pixels, 122, 76);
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
        assert_eq!(ui.get_page(), 0, "brand must activate Home");
        ui.set_page(1);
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
        for page in 1..=5 {
            // Floating panel layout: caption 44px, panel top inset 24px
            // (y=68, level with the first content card), panel x=12..232,
            // 8px panel padding; brand y=76..120, 8px gap, 10px spacer,
            // 8px gap; rows begin at y=146 with 48px pitch. Each kit row
            // owns its full x=20..224, 40px-high target.
            for (x, dy) in [
                (20.5, 0.5),
                (223.5, 0.5),
                (20.5, 39.5),
                (223.5, 39.5),
                (122., 20.),
            ] {
                ui.set_page(0);
                click(x, 146. + (page - 1) as f32 * 48. + dy);
                assert_eq!(ui.get_page(), page, "dark={dark} page={page} x={x} dy={dy}");
                assert_eq!(drags.get(), 0, "sidebar row started native drag");
            }
        }
    }
    // The surrounding sidebar strip looks like part of the menu row, but
    // the stock Sidebar's 12px layout padding sends it to window dragging.
    ui.set_page(0);
    click(20., 166.);
    assert_eq!(
        ui.get_page(),
        1,
        "row edge must select General; drag callbacks={}",
        drags.get()
    );
    // A pointer-selected kit row takes focus; Tab then follows visual order.
    // Activate all five rows using both supported keys with no mouse input.
    for page in 1..=5 {
        ui.set_page(0);
        let text: slint::SharedString = if page % 2 == 1 {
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
