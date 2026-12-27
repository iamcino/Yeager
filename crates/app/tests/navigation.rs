//! Exercise the production Slint tree: the objects of Home's road, Back, the wing
//! that switches Yeager, the title row, and the contrast of every material.
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, PointerEventButton, WindowAdapter, WindowEvent};
use slint::{ComponentHandle, LogicalPosition, LogicalSize};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

slint::include_modules!();

#[path = "../src/license.rs"]
mod license;
#[path = "../src/look.rs"]
#[allow(dead_code)]
mod look;

#[path = "../src/road.rs"]
mod road;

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

const WIDTH: usize = 920;
const HEIGHT: usize = 640;

/// The objects of the road: (page it opens, the object, its label).
type Spot = (f32, f32);
const STATIONS: [(i32, Spot, Spot); 6] = [
    (2, (440., 210.), (800., 400.)), // the wall: Engine
    (4, (330., 370.), (145., 285.)), // the signpost: DNS
    (7, (530., 455.), (390., 535.)), // the gate: ad blocking
    (3, (580., 368.), (530., 510.)), // the lanes: TCP
    (8, (805., 210.), (810., 315.)), // the web page: site won't open
    (1, (305., 470.), (210., 485.)), // this PC: Settings
];

/// Thin and hollow parts, which once answered in some places only: a board of
/// the signpost, the beam and a pile of boxes at the gate, the wall, the screen.
const PARTS: [(i32, Spot); 6] = [(4, (335., 340.)), (7, (469., 322.)), (7, (530., 430.)), (2, (300., 220.)), (8, (790., 190.)), (1, (270., 450.))];

const TCP: [Spot; 7] = [(545., 345.), (600., 340.), (565., 380.), (580., 420.), (580., 465.), (516., 490.), (575., 510.)];

struct Backend(Rc<MinimalSoftwareWindow>, Rc<Cell<u64>>);
impl Platform for Backend {
    fn duration_since_start(&self) -> std::time::Duration {
        std::time::Duration::from_millis(self.1.get())
    }

    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.0.clone())
    }
}

type Rgb = (u8, u8, u8);

fn luminance(c: Rgb) -> f64 {
    let f = |v: u8| {
        let v = v as f64 / 255.0;
        if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    0.2126 * f(c.0) + 0.7152 * f(c.1) + 0.0722 * f(c.2)
}

fn ratio(a: Rgb, b: Rgb) -> f64 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

#[test]
fn the_window_works_by_mouse_and_keyboard_in_every_material() {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
    let clock = Rc::new(Cell::new(0));
    slint::platform::set_platform(Box::new(Backend(window.clone(), clock.clone()))).unwrap();
    let ui = MainWindow::new().unwrap();
    license::bind(&ui);
    assert_eq!(ui.get_license_label(), "PolyForm Noncommercial 1.0.0");
    assert_eq!(ui.get_license_text(), include_str!("../../../LICENSE"));
    cino_ui::bind_materials!(ui.global::<Material>());
    road::bind(&ui.global::<RouteArt>());

    let switched = Rc::new(RefCell::new(Vec::new()));
    let (heard, weak) = (switched.clone(), ui.as_weak());
    ui.on_toggle_engine(move |on| {
        heard.borrow_mut().push(on);
        weak.unwrap().set_engine_active(on);
    });

    let picked = Rc::new(RefCell::new(Vec::new()));

    ui.show().unwrap();
    window.set_size(LogicalSize::new(WIDTH as f32, HEIGHT as f32));
    let pixels = RefCell::new(vec![slint::Rgb8Pixel::default(); WIDTH * HEIGHT]);
    // A page exists once it is drawn, its entrance starts on the next timer
    // tick and is done 200 ms later: draw, then ticks, then the real draw.
    let render = || {
        let draw = || {
            window.request_redraw();
            window.draw_if_needed(|renderer| {
                renderer.render(&mut pixels.borrow_mut(), WIDTH);
            });
        };
        draw();
        for _ in 0..4 {
            clock.set(clock.get() + 700);
            slint::platform::update_timers_and_animations();
        }
        draw();
    };
    let click = |x, y| {
        let (position, button) = (LogicalPosition::new(x, y), PointerEventButton::Left);
        window.dispatch_event(WindowEvent::PointerMoved { position });
        window.dispatch_event(WindowEvent::PointerPressed { position, button });
        window.dispatch_event(WindowEvent::PointerReleased { position, button });
    };
    let key = |text: slint::SharedString| {
        window.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        window.dispatch_event(WindowEvent::KeyReleased { text });
    };

    // What unfolds at the foot of a page comes into view: the first server of
    // the list makes room for it.
    let first_server = || (100..120).flat_map(|y| pixels.borrow()[y * WIDTH + 520..y * WIDTH + 700].to_vec()).collect::<Vec<_>>();
    ui.set_page(4);
    render();
    let before = first_server();
    click(660., 541.);
    for _ in 0..8 {
        render();
    }
    assert!(first_server() != before, "the page stayed where it was");

    let material = ui.global::<Material>();
    for kind in 0..=look::CINDER {
        for dark in [false, true] {
            let case = format!("material {kind}, dark {dark}");
            material.set_kind(kind);
            ui.set_dark(dark);
            ui.set_page(0);
            render();

            // Every pixel around the texts: they must be readable on all of
            // them, on the ground, the town's floor and the sheet.
            let rgb = |c: slint::Color| (c.red(), c.green(), c.blue());
            let readable = |place: &str, xs: std::ops::Range<usize>, ys: std::ops::Range<usize>| {
                for (x, y) in ys.flat_map(|y| xs.clone().map(move |x| (x, y))) {
                    let p = pixels.borrow()[y * WIDTH + x];
                    for (name, text) in [("ink", material.get_ink()), ("ink2", material.get_ink2())] {
                        let r = ratio(rgb(text), (p.r, p.g, p.b));
                        assert!(r >= 4.5, "{name} on the {place} at {x},{y}: {r:.2}, {case}");
                    }
                }
            };
            readable("ground", 30..200, 215..260);
            readable("floor", 150..220, 422..462);
            readable("way to the signpost", 80..150, 304..316);
            ui.set_page(2);
            render();
            readable("sheet", 446..452, 100..600);
            ui.set_page(0);
            render();

            // The tray's wing stands out from the taskbar and is not blank.
            for on in [false, true] {
                let wing = look::tray_wing(&ui, 16, !dark, on).expect("a wing");
                let bar = if dark { (0x20, 0x20, 0x20) } else { (0xf3, 0xf3, 0xf3) };
                let solid: Vec<_> = wing.rgba.chunks(4).filter(|p| p[3] > 200).collect();
                assert!(solid.len() > 30, "{} solid pixels in the tray, {case}", solid.len());
                for p in solid {
                    assert!(ratio((p[0], p[1], p[2]), bar) >= 2.9, "tray {p:?}, {case}");
                }
            }
            assert_eq!(look::window_wing(&ui, 32, !dark).expect("a wing").rgba.len(), 32 * 32 * 4);

            // An object and its label both open its page; Back and Esc return.
            // They are the same parts in every material, so once in light
            // and once in dark is enough.
            for (page, object, label) in STATIONS.into_iter().filter(|_| kind == 0) {
                for (x, y) in [object, label] {
                    ui.set_page(0);
                    render();
                    click(x, y);
                    assert_eq!(ui.get_page(), page, "station at {x},{y}, {case}");
                    render();
                    if (x, y) == object {
                        click(470., 68.);
                    } else {
                        key(slint::platform::Key::Escape.into());
                    }
                    assert_eq!(ui.get_page(), 0, "back from page {page}, {case}");
                }
            }

            // The outlines differ between materials.
            for (page, (x, y)) in PARTS.into_iter().filter(|_| !dark) {
                ui.set_page(0);
                render();
                click(x, y);
                assert_eq!(ui.get_page(), page, "part at {x},{y}, {case}");
            }

            // TCP lies close to the gate: its lanes, its line and all around
            // its name must open TCP, never ad blocking.
            // Its lanes are free once the wing has flown.
            ui.set_engine_active(true);
            for (x, y) in TCP.into_iter().filter(|_| kind == 0) {
                ui.set_page(0);
                render();
                click(x, y);
                assert_eq!(ui.get_page(), 3, "TCP at {x},{y}, {case}");
            }
            ui.set_page(0);
            render();

            // The wing itself is a switch, where it stands off and on.
            ui.set_engine_active(false);
            render();
            switched.borrow_mut().clear();
            click(574., 310.);
            render();
            click(647., 132.);
            render();
            assert_eq!(*switched.borrow(), [true, false], "the wing, {case}");
            // The rest of the picture is not: nobody turns Yeager off by
            // touching the ground.
            click(200., 560.);
            assert_eq!(switched.borrow().len(), 2, "{case}");
        }
    }

    // A newer version shows on Home and one click installs it; there is
    // nothing to press while there is none, or while it is being fetched.
    let installs = Rc::new(Cell::new(0));
    let heard = installs.clone();
    ui.on_install_update(move || heard.set(heard.get() + 1));
    for (version, busy, expected) in [("", false, 0), ("9.9.9", false, 1), ("9.9.9", true, 1)] {
        ui.set_update_version(version.into());
        ui.set_update_busy(busy);
        render();
        click(66., 598.);
        assert_eq!((installs.get(), ui.get_page()), (expected, 0), "version {version:?}, busy {busy}");
    }
    ui.set_update_version("".into());
    ui.set_update_busy(false);

    // Each page has its own way to choose, and a click on it reaches the app.
    ui.on_set_doh_provider({
        let heard = picked.clone();
        move |i| heard.borrow_mut().push(("dns", i))
    });
    ui.on_set_congestion({
        let heard = picked.clone();
        move |i| heard.borrow_mut().push(("tcp", i))
    });
    ui.on_set_transport_profile({
        let heard = picked.clone();
        move |i| heard.borrow_mut().push(("engine", i))
    });
    ui.set_tcp_enabled(true);
    for (page, x, y) in [(4, 600., 198.), (3, 600., 239.), (2, 615., 140.)] {
        ui.set_page(page);
        render();
        click(x, y);
        render();
    }
    assert_eq!(*picked.borrow(), [("dns", 1), ("tcp", 1), ("engine", 1)]);

    // The coal of Cinder burns in the flame that was picked, in the tray too.
    let hues = |ui: &MainWindow| {
        let wing = look::tray_wing(ui, 32, false, true).expect("a wing");
        let sum = |n: usize| wing.rgba.chunks(4).filter(|p| p[3] > 200).map(|p| p[n] as u32).sum::<u32>();
        [sum(0), sum(1), sum(2)]
    };
    let orange = hues(&ui);
    assert!(orange[0] > orange[2]);
    look::burn(&ui.global::<Art>(), 3);
    let blue = hues(&ui);
    assert!(blue[2] > blue[0], "{blue:?}");
    look::burn(&ui.global::<Art>(), 0);
    assert_eq!(hues(&ui), orange);

    // On Windows the whole title row drags the window and swallows clicks, so
    // nothing in it may be needed: a click there changes nothing.
    ui.set_page(2);
    render();
    for x in (20..400).step_by(20) {
        click(x as f32, 20.);
        assert_eq!(ui.get_page(), 2, "a control lies in the title row at {x}");
    }

    // The licence and the look go back to Settings, not Home.
    for page in [5, 6] {
        ui.set_page(page);
        render();
        key(slint::platform::Key::Escape.into());
        assert_eq!(ui.get_page(), 1);
    }

    // By keyboard alone: Tab reaches every object of the road, Enter opens it.
    let mut opened = std::collections::BTreeSet::new();
    for steps in 1..12 {
        ui.set_page(1);
        render();
        ui.set_page(0);
        render();
        for _ in 0..steps {
            key(slint::platform::Key::Tab.into());
        }
        key(slint::platform::Key::Return.into());
        opened.insert(ui.get_page());
    }
    for (page, ..) in STATIONS {
        assert!(opened.contains(&page), "page {page} cannot be opened by keyboard: {opened:?}");
    }
}
