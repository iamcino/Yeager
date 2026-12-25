//! The Appearance choices go through Cino-UI's `bootstrap!`, as in the other
//! apps on the kit: it restores them into the real window, saves changes, and
//! Rust hears about the changes it acts on outside the window.
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use slint::ComponentHandle;
use std::{cell::Cell, rc::Rc};

slint::include_modules!();

struct Backend(Rc<MinimalSoftwareWindow>);
impl Platform for Backend {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.0.clone())
    }
}

#[test]
fn bootstrap_restores_and_saves_the_appearance() {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(Backend(window))).unwrap();
    let dir = std::env::temp_dir().join(format!("yeager-appearance-test-{}", std::process::id()));
    let path = dir.join(cino_ui::prefs::FILE_NAME);
    let saved = cino_ui::prefs::Appearance {
        material: Some(1),
        dark: false,
        accent: "#34c759".into(),
        clarity: 0.8,
        frosted: true,
        english: true,
        ..Default::default()
    };
    saved.save(&path).unwrap();

    let ui = MainWindow::new().unwrap();
    let backdrops = Rc::new(Cell::new(0));
    let count = backdrops.clone();
    ui.on_backdrop_changed(move || count.set(count.get() + 1));
    let min_sizes = Rc::new(Cell::new(0));
    let count = min_sizes.clone();
    ui.on_min_size_changed(move || count.set(count.get() + 1));
    let kit = cino_ui::bootstrap!(ui, path: Some(path.clone()));
    let theme = ui.global::<Theme>();
    assert_eq!(kit.appearance, saved);
    assert_eq!(ui.global::<AppearanceEvents>().get_material(), 1);
    assert!(!ui.get_dark(), "the window's dark mode follows the saved choice");
    assert_eq!(theme.get_accent(), slint::Color::from_rgb_u8(0x34, 0xc7, 0x59));
    assert_eq!(ui.global::<Material>().get_clarity(), 0.8);
    assert!(theme.get_frosted());
    assert!(ui.get_english(), "the window's language follows the saved choice");

    // Rust puts the DWM backdrop behind the window after a theme change.
    ui.show().unwrap();
    slint::platform::update_timers_and_animations();
    let before = backdrops.get();
    theme.set_dark(!theme.get_dark());
    slint::platform::update_timers_and_animations();
    assert!(backdrops.get() > before, "backdrop-changed fires after a theme change");

    // A larger Windows text size widens the window's minimum, and Rust
    // passes the new minimum to the native window.
    let min_before = ui.get_min_width_px();
    theme.set_text_scale(2.0);
    slint::platform::update_timers_and_animations();
    assert!(ui.get_min_width_px() > min_before);
    assert!(min_sizes.get() > 0, "min-size-changed fires after a text size change");

    // A change made in AppearanceGroup is saved.
    theme.set_dark(true);
    ui.global::<AppearanceEvents>().invoke_changed();
    let now = cino_ui::prefs::Appearance::load(&path);
    assert_eq!(now.material, Some(1));
    assert!(now.dark);

    // On Auto, a language change in Windows reaches the window and Rust.
    let languages = Rc::new(std::cell::RefCell::new(Vec::new()));
    let heard = languages.clone();
    ui.on_language_changed(move |english| heard.borrow_mut().push(english));
    let events = ui.global::<AppearanceEvents>();
    events.set_auto_language(true);
    events.set_has_os_language(true);
    events.set_os_english(false);
    events.invoke_follow_os();
    slint::platform::update_timers_and_animations();
    assert!(!ui.get_english());
    assert_eq!(*languages.borrow(), [false]);

    drop(kit);
    std::fs::remove_dir_all(dir).unwrap();
}
