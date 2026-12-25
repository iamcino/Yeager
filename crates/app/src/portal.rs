//! Wi-Fi with a sign-in page. Yeager requires encrypted DNS, which such a
//! network blocks until the sign-in, so the page could never open. When that
//! happens Yeager says so and, only if the user agrees, leaves DNS to the
//! network until the internet is reached, then takes it back. It asks because
//! anyone can run a Wi-Fi that pretends, just to see plain DNS questions.

use crate::{dns_choice, dns_options, enable_doh, platform, spawn, tr, updater, MainWindow, UI_CFG};
use common::Config;
use hange::portal::{check, Access};
use slint::{ComponentHandle, Weak};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Windows' own way to a sign-in page: any network catches it.
const SIGN_IN: &str = "http://www.msftconnecttest.com/redirect";
/// A Wi-Fi just joined may need a moment before anything answers.
const TRIES: u32 = 3;
const PAUSE: Duration = Duration::from_secs(4);
/// How long DNS stays with the network if nobody signs in.
const LONGEST: Duration = Duration::from_secs(10 * 60);

/// Looking at a network, or leaving DNS to it.
static BUSY: AtomicBool = AtomicBool::new(false);

/// Looks at the network just joined, off the UI thread. Asks only when
/// encrypted DNS does not get through and something else answers the web.
pub fn look(ui: &MainWindow, cfg: &Config) {
    if !cfg.doh_enabled || !hange::is_enabled() || BUSY.swap(true, Ordering::AcqRel) {
        return;
    }
    let provider = hange::system_provider(dns_choice(cfg));
    spawn(
        ui.as_weak(),
        move || {
            (0..TRIES).any(|n| {
                if n > 0 {
                    std::thread::sleep(PAUSE);
                }
                hange::measure(provider, false).is_none() && check() == Access::SignIn
            })
        },
        |ui, sign_in| {
            BUSY.store(false, Ordering::Release);
            if sign_in && ui.get_update_dialog() != 2 {
                ui.set_portal_dialog(true);
                platform::show(&ui);
            }
        },
    );
}

/// The user wants the sign-in page: leave DNS to the network, open the page, and
/// take DNS back once the internet answers.
pub fn sign_in(ui: &MainWindow) {
    if BUSY.swap(true, Ordering::AcqRel) {
        return;
    }
    ui.set_dns_status(tr("Tạm nhường cho Wi-Fi", "Left to the Wi-Fi for now").into());
    ui.set_log(tr("Đang mở trang đăng nhập Wi-Fi…", "Opening the Wi-Fi sign-in page…").into());
    let w: Weak<MainWindow> = ui.as_weak();
    spawn(
        w,
        || {
            hange::disable();
            updater::open_url(SIGN_IN);
            let start = Instant::now();
            loop {
                std::thread::sleep(PAUSE);
                let open = check() == Access::Open;
                if open || start.elapsed() > LONGEST {
                    return open;
                }
            }
        },
        |ui, open| {
            BUSY.store(false, Ordering::Release);
            let Some(cfg) = UI_CFG.with(|c| c.borrow().clone()) else { return };
            let cfg = Config::clone(&cfg.borrow());
            // Switched off by hand in the meantime, or on again already.
            if cfg.doh_enabled && !hange::is_enabled() {
                enable_doh(&ui, ui.as_weak(), dns_choice(&cfg), cfg.doh_http3, dns_options(&cfg));
            }
            if open {
                ui.set_log(tr("Đã vào mạng, Yeager bật lại DNS mã hóa.", "You are online, encrypted DNS is back on.").into());
            }
        },
    );
}
