//! Export and import of the settings: one JSON file with everything the user
//! chose, for a new PC or a reinstall.

use common::doh::CustomDoh;
use common::domain::merge_domains;
use common::lang::tr;
use common::{Config, DohProvider, Error, Result, t};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const FORMAT: u32 = 1;

#[derive(Serialize, Deserialize)]
struct Backup {
    /// Marks the file as Yeager's and says how to read it.
    yeager_settings: u32,
    config: Config,
    /// Cino-UI's `appearance.ini`.
    #[serde(default)]
    appearance: Option<String>,
    /// Domains ad blocking never blocks.
    #[serde(default)]
    allowed: Vec<String>,
}

/// What an imported file sets.
#[derive(Debug)]
pub struct Imported {
    pub config: Config,
    appearance: Option<String>,
    allowed: Vec<String>,
}

fn appearance_path() -> Option<PathBuf> {
    cino_ui::prefs::default_path(crate::APP_ID)
}

/// Writes the settings to `path`.
pub fn export(path: &Path, config: &Config) -> Result<()> {
    let backup = Backup {
        yeager_settings: FORMAT,
        config: config.clone(),
        appearance: appearance_path().and_then(|p| std::fs::read_to_string(p).ok()),
        allowed: crate::blocklist::allowed(),
    };
    let json = serde_json::to_string_pretty(&backup).map_err(|e| Error::new(e.to_string()))?;
    Ok(erwin::config::write_atomic(path, json.as_bytes())?)
}

/// Reads `path` and checks it, without changing anything yet.
pub fn read(path: &Path, current: &Config) -> Result<Imported> {
    // A settings file is a few KB; anything huge is the wrong file.
    if std::fs::metadata(path)?.len() > 8 * 1024 * 1024 {
        return Err(not_ours());
    }
    parse(&std::fs::read_to_string(path).map_err(|_| not_ours())?, current)
}

fn not_ours() -> Error {
    Error::new(tr("Đây không phải file cài đặt của Yeager.", "This is not a Yeager settings file."))
}

fn parse(text: &str, current: &Config) -> Result<Imported> {
    #[derive(Deserialize)]
    struct Head {
        yeager_settings: u32,
    }
    let head: Head = serde_json::from_str(text).map_err(|_| not_ours())?;
    if head.yeager_settings > FORMAT {
        return Err(Error::new(tr("File này do bản Yeager mới hơn tạo ra. Hãy cập nhật Yeager trước.", "A newer Yeager made this file. Update Yeager first.")));
    }
    let backup: Backup = serde_json::from_str(text).map_err(|e| Error::new(t!("File bị hỏng: {e}", "The file is damaged: {e}")))?;

    let mut config = backup.config;
    // These belong to this PC, not to the user's choices.
    config.window_size = current.window_size;
    config.launch_at_login = current.launch_at_login;
    config.dns_split_upgrade_prompt_dismissed = current.dns_split_upgrade_prompt_dismissed;
    // The file may have been edited: keep only what Yeager would accept.
    config.selected_hosts = domains(&config.selected_hosts);
    config.custom_excluded_domains = domains(&config.custom_excluded_domains);
    config.skipped_apps = std::mem::take(&mut config.skipped_apps).iter().filter_map(|a| levi::apps::normalize_app(a)).collect();
    config.site_profiles = std::mem::take(&mut config.site_profiles)
        .into_iter()
        .filter_map(|(site, p)| Some((common::domain::normalize_domain(&site)?, p)))
        .collect();
    config.doh_custom = config.doh_custom.as_ref().and_then(CustomDoh::checked);
    if config.doh_provider == DohProvider::Custom && config.doh_custom.is_none() {
        config.doh_provider = DohProvider::default();
    }
    Ok(Imported {
        config,
        appearance: backup.appearance.map(|a| cino_ui::prefs::Appearance::parse(&a).to_text()),
        allowed: domains(&backup.allowed),
    })
}

fn domains(list: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    merge_domains(&mut out, list);
    out
}

/// Where the settings an import replaces are kept.
pub fn before_import_path() -> PathBuf {
    erwin::config::dir().join("before-import.json")
}

impl Imported {
    /// Saves everything to where Yeager reads it at start. The settings it
    /// replaces are exported to [`before_import_path`] first.
    pub fn save(&self, current: &Config) -> Result<()> {
        export(&before_import_path(), current)?;
        let now = crate::blocklist::allowed();
        for d in now.iter().filter(|d| !self.allowed.contains(d)) {
            crate::blocklist::disallow(d)?;
        }
        for d in self.allowed.iter().filter(|d| !now.contains(d)) {
            crate::blocklist::allow(d)?;
        }
        if let (Some(text), Some(path)) = (&self.appearance, appearance_path()) {
            erwin::config::write_atomic(&path, text.as_bytes())?;
        }
        erwin::config::save(&self.config);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(config: &Config) -> String {
        serde_json::to_string(&Backup { yeager_settings: FORMAT, config: config.clone(), appearance: None, allowed: vec!["Shop.Example.com".into(), "*".into()] }).unwrap()
    }

    #[test]
    fn a_round_trip_keeps_choices_but_not_this_pcs_own() {
        let theirs = Config { low_latency: true, launch_at_login: true, window_size: Some([1, 1]), selected_hosts: vec!["B.example".into()], ..Config::default() };
        let mine = Config { window_size: Some([900, 700]), ..Config::default() };
        let got = parse(&file(&theirs), &mine).unwrap();
        assert!(got.config.low_latency);
        assert!(!got.config.launch_at_login);
        assert_eq!(got.config.window_size, Some([900, 700]));
        assert_eq!(got.config.selected_hosts, ["b.example"]);
        assert_eq!(got.allowed, ["shop.example.com"]);
    }

    #[test]
    fn an_unusable_dns_server_is_dropped() {
        let bad = Config {
            doh_provider: DohProvider::Custom,
            doh_custom: Some(CustomDoh { url: "http://plain.example/q".into(), servers: vec!["192.0.2.1".into()] }),
            ..Config::default()
        };
        let got = parse(&file(&bad), &Config::default()).unwrap().config;
        assert_eq!((got.doh_provider, got.doh_custom), (DohProvider::Cloudflare, None));
    }

    #[test]
    fn other_files_are_refused() {
        for text in ["", "{}", "[1]", r#"{"scope":"all"}"#, r#"{"yeager_settings":99}"#, r#"{"yeager_settings":1}"#] {
            assert!(parse(text, &Config::default()).is_err(), "{text}");
        }
    }
}
