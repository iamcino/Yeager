use crate::MainWindow;

pub fn bind(ui: &MainWindow) {
    ui.set_license_label(env!("CARGO_PKG_LICENSE").replace('-', " ").into());
    ui.set_license_text(include_str!("../../../LICENSE").into());
}
