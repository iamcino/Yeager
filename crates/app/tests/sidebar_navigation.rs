//! Exercise the production Slint tree, including the kit Sidebar drag layer.
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, PointerEventButton, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, LogicalSize};
use std::{cell::Cell, rc::Rc};

slint::include_modules!();

struct Backend(Rc<MinimalSoftwareWindow>);
impl Platform for Backend {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.0.clone())
    }
}

#[test]
fn sidebar_edges_select_without_starting_window_drag() {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
    slint::platform::set_platform(Box::new(Backend(window.clone()))).unwrap();
    let ui = MainWindow::new().unwrap();
    let drags = Rc::new(Cell::new(0));
    let count = drags.clone();
    ui.on_drag_window(move || count.set(count.get() + 1));
    ui.show().unwrap();
    window.set_size(LogicalSize::new(860., 600.));
    let mut pixels = vec![slint::Rgb8Pixel::default(); 860 * 600];
    window.draw_if_needed(|renderer| {
        renderer.render(&mut pixels, 860);
    });
    for dark in [false, true] {
        ui.set_dark(dark);
        for page in 1..=5 {
            // Sidebar layout: brand y=14..58, 8px gap, 10px spacer,
            // 8px gap; rows begin at y=84 with 48px pitch. Each kit row
            // owns its full x=8..212, 40px-high target.
            for (x, dy) in [
                (8.5, 0.5),
                (211.5, 0.5),
                (8.5, 39.5),
                (211.5, 39.5),
                (110., 20.),
            ] {
                ui.set_page(0);
                let position = LogicalPosition::new(x, 84. + (page - 1) as f32 * 48. + dy);
                window.dispatch_event(WindowEvent::PointerMoved { position });
                window.dispatch_event(WindowEvent::PointerPressed {
                    position,
                    button: PointerEventButton::Left,
                });
                window.dispatch_event(WindowEvent::PointerReleased {
                    position,
                    button: PointerEventButton::Left,
                });
                assert_eq!(
                    ui.get_page(),
                    page,
                    "dark={dark} page={page} position={position:?}"
                );
                assert_eq!(drags.get(), 0, "sidebar row started native drag");
            }
        }
    }
    // The surrounding sidebar strip looks like part of the menu row, but
    // the stock Sidebar's 12px layout padding sends it to window dragging.
    ui.set_page(0);
    let position = LogicalPosition::new(8., 94.);
    window.dispatch_event(WindowEvent::PointerMoved { position });
    window.dispatch_event(WindowEvent::PointerPressed {
        position,
        button: PointerEventButton::Left,
    });
    window.dispatch_event(WindowEvent::PointerReleased {
        position,
        button: PointerEventButton::Left,
    });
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
    let position = LogicalPosition::new(110., 400.);
    window.dispatch_event(WindowEvent::PointerMoved { position });
    window.dispatch_event(WindowEvent::PointerPressed {
        position,
        button: PointerEventButton::Left,
    });
    window.dispatch_event(WindowEvent::PointerReleased {
        position,
        button: PointerEventButton::Left,
    });
    if let Ok(path) = std::env::var("SIDEBAR_PROBE_IMAGE") {
        eprintln!("window size {:?}", ui.window().size());
        window.request_redraw();
        window.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, 860);
        });
        let mut image = b"P6\n860 600\n255\n".to_vec();
        for pixel in &pixels {
            image.extend_from_slice(&[pixel.r, pixel.g, pixel.b]);
        }
        std::fs::write(path, image).unwrap();
    }
    assert_eq!(
        drags.get(),
        1,
        "empty sidebar background must retain window drag"
    );
}
