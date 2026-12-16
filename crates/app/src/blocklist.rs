//! The app's side of ad blocking: the user's choice in `Config`, and the
//! text the settings page shows. The blocking itself is in
//! [`hange::blocklist`].
//!
//! The settings page binds these with the Slint properties and callbacks
//! listed in `docs/blocklist-ui.md`.

use common::lang::{is_en, tr};
use common::{Config, t};
use hange::blocklist::{self as bl, LISTS, Settings};

/// The engine settings for `cfg`.
pub fn settings(cfg: &Config) -> Settings {
    Settings {
        enabled: cfg.blocklist_enabled,
        list: cfg.blocklist_list.clone(),
        tif: cfg.blocklist_tif,
    }
}

/// Hands the user's choice to the engine.
pub fn apply(cfg: &Config) {
    bl::configure(settings(cfg));
}

/// Position of the saved list in [`LISTS`] (the UI's `blocklist-index`).
pub fn index(cfg: &Config) -> i32 {
    LISTS
        .iter()
        .position(|l| l.id == cfg.blocklist_list)
        .or_else(|| LISTS.iter().position(|l| l.id == bl::DEFAULT_LIST))
        .unwrap_or(0) as i32
}

/// Saves the list at `index` in `cfg`; false if out of range.
pub fn select(cfg: &mut Config, index: i32) -> bool {
    match usize::try_from(index).ok().and_then(|i| LISTS.get(i)) {
        Some(l) => {
            cfg.blocklist_list = l.id.to_string();
            true
        }
        None => false,
    }
}

/// Names of the lists in the app's language (the UI's `blocklist-options`).
pub fn options() -> Vec<String> {
    LISTS
        .iter()
        .map(|l| tr(l.label_vi, l.label_en).to_string())
        .collect()
}

fn thousands(n: u64) -> String {
    let digits = n.to_string();
    let sep = if is_en() { ',' } else { '.' };
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(sep);
        }
        out.push(c);
    }
    out
}

/// One line on where the list stands (the UI's `blocklist-status`), given
/// how many seconds ago it was downloaded.
pub fn status_text(s: &bl::Status, age_secs: Option<u64>) -> String {
    if !s.enabled {
        return tr("Đang tắt", "Off").to_string();
    }
    if s.busy && s.entries == 0 {
        return tr("Đang tải danh sách…", "Downloading the list…").to_string();
    }
    if s.entries == 0 {
        return match &s.error {
            Some(_) => tr(
                "Chưa tải được danh sách, sẽ thử lại sau",
                "Could not download the list, will try again",
            )
            .to_string(),
            None => tr("Chưa có danh sách", "No list yet").to_string(),
        };
    }
    let count = t!("{} tên miền", "{} domains", thousands(s.entries as u64));
    let when = match age_secs {
        Some(a) if a < 3600 => tr("vừa cập nhật", "updated just now").to_string(),
        Some(a) if a < 86_400 => t!("cập nhật {} giờ trước", "updated {} h ago", a / 3600),
        Some(a) => t!("cập nhật {} ngày trước", "updated {} d ago", a / 86_400),
        None => String::new(),
    };
    let mut text = if when.is_empty() {
        count
    } else {
        format!("{count} · {when}")
    };
    if s.busy {
        text += tr(" · đang kiểm tra bản mới", " · checking for a new list");
    } else if s.error.as_deref().is_some_and(bl::is_load_error) {
        text += tr(" · một danh sách hỏng, đang tải lại", " · a list was damaged, downloading it again");
    } else if s.error.is_some() {
        text += tr(" · lần tải gần nhất lỗi", " · last download failed");
    }
    text
}

/// The UI's `blocklist-blocked`.
pub fn blocked_text(s: &bl::Status) -> String {
    if !s.enabled {
        return String::new();
    }
    t!(
        "Đã chặn {} truy vấn hôm nay",
        "{} queries blocked today",
        thousands(s.blocked_today)
    )
}

/// Seconds since the lists in use were downloaded, for `status_text`.
pub fn age(s: &bl::Status) -> Option<u64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    s.updated_at.map(|t| now.saturating_sub(t))
}

/// Opens the allow list in Notepad (the UI's `blocklist-edit-allow`). The
/// engine reads it again when it is saved.
pub fn edit_allow_list() {
    let path = bl::allow_path();
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("notepad.exe").arg(&path).spawn();
    }
    #[cfg(not(windows))]
    let _ = path;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_and_select_round_trip() {
        let mut cfg = Config::default();
        assert_eq!(LISTS[index(&cfg) as usize].id, "pro");
        assert!(select(&mut cfg, 7));
        assert_eq!(cfg.blocklist_list, "ultimate");
        assert_eq!(index(&cfg), 7);
        assert!(!select(&mut cfg, 8));
        cfg.blocklist_list = "gone".into();
        assert_eq!(LISTS[index(&cfg) as usize].id, "pro");
    }

    #[test]
    fn status_tells_a_damaged_list_from_a_failed_download() {
        let mut s = bl::Status {
            enabled: true,
            entries: 1000,
            ..Default::default()
        };
        s.error = Some("timeout".into());
        let download = status_text(&s, Some(10));
        s.error = bl::load_error(&[("tif", "not a HaGeZi list".to_string())]);
        let damaged = status_text(&s, Some(10));
        assert_ne!(download, damaged);
    }

    #[test]
    fn groups_thousands() {
        assert_eq!(thousands(238_408).replace(',', "."), "238.408");
        assert_eq!(thousands(12), "12");
    }
}
