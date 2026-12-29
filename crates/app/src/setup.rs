//! Installs, updates and removes Yeager. The setup is this very exe under
//! another name: `Yeager-Setup-<version>.exe` has the bytes, and so the
//! signature, of `yeager.exe`. Nothing is packed into it or unpacked from it.
//!
//! ```text
//! Yeager-Setup-<version>.exe [--silent]
//! yeager.exe --uninstall [--silent] [--delete-settings]
//! ```
//!
//! The switches of the installers before 1.11 (`/VERYSILENT`, `/SILENT`) mean
//! `--silent`. Exit codes: 0 done, 1223 closed without doing it, 3 failed.

/// What the command line asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Job {
    pub remove: bool,
    pub silent: bool,
    pub delete_settings: bool,
}

/// The work this start is for, or `None` for Yeager itself. `name` is the file
/// name of the exe; browsers add " (1)" to it.
pub fn asked(name: &str, args: &[String]) -> Option<Job> {
    let has = |names: &[&str]| args.iter().any(|a| names.iter().any(|n| a.eq_ignore_ascii_case(n)));
    let remove = has(&["--uninstall"]);
    let setup = has(&["--setup"]) || name.to_ascii_lowercase().starts_with("yeager-setup");
    (remove || setup).then(|| Job {
        remove,
        silent: has(&["--silent", "/verysilent", "/silent"]),
        delete_settings: has(&["--delete-settings"]),
    })
}

#[cfg(windows)]
pub use app::run;

#[cfg(windows)]
mod app {
    use super::Job;
    use crate::{AppearanceEvents, Art, ContrastColors, Lang, Material, RouteArt, SetupState, SetupWindow, Theme, WindowFrame};
    use crate::{look, platform, road, shortcuts, updater};
    use common::lang::tr;
    use erwin::config;
    use slint::ComponentHandle;
    use std::cell::Cell;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::ptr::{null, null_mut};
    use std::rc::Rc;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW, SYNCHRONIZE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Registry::*;
    use windows_sys::Win32::System::Threading::{
        EVENT_MODIFY_STATE, OpenEventW, OpenMutexW, OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, SetEvent, TerminateProcess,
        WaitForSingleObject,
    };

    const DONE: i32 = 0;
    const FAILED: i32 = 3;
    const CANCELLED: i32 = 1223;
    const EXE: &str = "yeager.exe";
    /// The key of every installer since 1.0, so that a copy put there by an
    /// older one is updated in its place and has one entry under Apps.
    const KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B7E8C3A1-4F2D-4E8A-9C1B-3D5F7A8E2B4C}_is1";
    /// What the installers before 1.11 left beside Yeager to remove it with.
    const OLD_UNINSTALLER: [&str; 3] = ["unins000.exe", "unins000.dat", "unins000.msg"];
    const PAPERS: [(&str, &[u8]); 8] = [
        ("LICENSE", include_bytes!("../../../LICENSE")),
        ("THIRD-PARTY-NOTICES.md", include_bytes!("../../../THIRD-PARTY-NOTICES.md")),
        ("licenses\\Apache-2.0.txt", include_bytes!("../../../licenses/Apache-2.0.txt")),
        ("licenses\\GPL-3.0.txt", include_bytes!("../../../licenses/GPL-3.0.txt")),
        ("licenses\\LGPL-3.0.txt", include_bytes!("../../../licenses/LGPL-3.0.txt")),
        ("licenses\\MIT-Fluent-UI-System-Icons.txt", include_bytes!("../../../licenses/MIT-Fluent-UI-System-Icons.txt")),
        ("licenses\\OFL-1.1.txt", include_bytes!("../../../licenses/OFL-1.1.txt")),
        ("licenses\\Slint-Royalty-free-2.0.md", include_bytes!("../../../licenses/Slint-Royalty-free-2.0.md")),
    ];

    /// Why it did not work out.
    #[derive(Clone, Copy, Debug)]
    enum Failure {
        /// Yeager would not close.
        Busy,
        Files,
        Entry,
    }

    impl Failure {
        fn text(self, remove: bool) -> &'static str {
            match self {
                Failure::Busy => tr("Yeager đang chạy và không chịu đóng. Hãy khởi động lại máy rồi thử lại.", "Yeager is running and would not close. Restart the PC and try again."),
                Failure::Files if remove => tr("Chưa xoá được tệp của Yeager. Hãy khởi động lại máy rồi thử lại.", "Yeager's files could not be removed. Restart the PC and try again."),
                Failure::Files => tr("Chưa ghi được tệp. Hãy kiểm tra dung lượng ổ đĩa và phần mềm diệt virus.", "Files could not be written. Check disk space and antivirus software."),
                Failure::Entry => tr("Windows không cho ghi Yeager vào danh sách ứng dụng. Hãy thử lại.", "Windows did not let Yeager into its list of apps. Try again."),
            }
        }
    }

    pub fn run(job: Job) -> i32 {
        if !job.silent {
            // Without a window there is nothing to press: say so and stop.
            return window(job).unwrap_or(FAILED);
        }
        let result = if job.remove { remove(job.delete_settings, &|_| ()) } else { install(&|_| ()).map(|_| ()) };
        if result.is_ok() { DONE } else { FAILED }
    }

    // ------------------------------------------------------------- the work

    /// The folder Yeager is installed in, if it is.
    fn installed() -> Option<PathBuf> {
        // Noted with a "\\" at its end, which would double with every update.
        let folder: PathBuf = Path::new(&registry::text("InstallLocation")?).components().collect();
        folder.join(EXE).is_file().then_some(folder)
    }

    /// Puts this exe in Program Files, or over the copy already installed.
    /// `on` hears the share that is done.
    fn install(on: &dyn Fn(f32)) -> Result<PathBuf, Failure> {
        let this = std::env::current_exe().map_err(|_| Failure::Files)?;
        let bytes = std::fs::read(&this).map_err(|_| Failure::Files)?;
        let folder = match installed() {
            Some(folder) => folder,
            None => shortcuts::program_files().ok_or(Failure::Files)?.join("Yeager"),
        };
        let exe = folder.join(EXE);
        on(0.15);
        stop_yeager()?;
        // One that had to be ended leaves its network settings behind.
        let _ = erwin::restore();
        hange::clean_up_leftovers();
        on(0.4);
        let files = std::fs::create_dir_all(folder.join("licenses"));
        if files.and_then(|()| PAPERS.iter().try_for_each(|(name, text)| std::fs::write(folder.join(name), text))).is_err() {
            return Err(Failure::Files);
        }
        if !same_file(&this, &exe) {
            if let Some(old) = updater::install(&bytes, &exe).map_err(|_| Failure::Files)?.old {
                discard(&old);
            }
        }
        on(0.75);
        for name in OLD_UNINSTALLER {
            let _ = std::fs::remove_file(folder.join(name));
        }
        shortcuts::offer(&exe);
        let size = (bytes.len() + PAPERS.iter().map(|(_, text)| text.len()).sum::<usize>()) / 1024;
        registry::write(&folder, size as u32).map_err(|_| Failure::Entry)?;
        // The logon task of an older version opens the window at every sign-in.
        if config::load().launch_at_login {
            let _ = erwin::set_launch_at_login(true, &exe);
        }
        on(1.0);
        Ok(exe)
    }

    /// Takes Yeager off this PC and gives Windows its network settings back.
    fn remove(delete_settings: bool, on: &dyn Fn(f32)) -> Result<(), Failure> {
        let folder = installed().or_else(|| Some(std::env::current_exe().ok()?.parent()?.to_path_buf())).ok_or(Failure::Files)?;
        on(0.15);
        stop_yeager()?;
        crate::put_windows_back();
        on(0.5);
        let exe = folder.join(EXE);
        shortcuts::withdraw(&exe);
        for name in OLD_UNINSTALLER.into_iter().chain(PAPERS.map(|(name, _)| name)) {
            let _ = std::fs::remove_file(folder.join(name));
        }
        for file in crate::swap::leftovers(&folder) {
            let _ = std::fs::remove_file(file);
        }
        let _ = std::fs::remove_dir(folder.join("licenses"));
        // Mostly the file this runs from: it steps out of the folder and goes
        // with the next restart.
        discard(&exe);
        if exe.exists() {
            return Err(Failure::Files);
        }
        // Whatever else someone put there stays, and so does the folder then.
        let _ = std::fs::remove_dir(&folder);
        on(0.8);
        if delete_settings {
            let _ = std::fs::remove_dir_all(config::dir());
            if let Some(looks) = cino_ui::prefs::default_path(crate::APP_ID).as_deref().and_then(Path::parent) {
                let _ = std::fs::remove_dir_all(looks);
            }
        }
        registry::erase();
        on(1.0);
        Ok(())
    }

    fn same_file(a: &Path, b: &Path) -> bool {
        matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
    }

    /// Deletes a file, or moves one that still runs next to its folder and has
    /// Windows delete it at the next restart.
    fn discard(file: &Path) {
        for _ in 0..10 {
            match std::fs::remove_file(file) {
                Ok(()) => return,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        let Some(outside) = file.parent().and_then(Path::parent) else { return };
        let aside = outside.join(format!("Yeager-{}.tmp", std::process::id()));
        if std::fs::rename(file, &aside).is_ok() {
            let path = wide(aside.as_os_str());
            // SAFETY: a NUL-terminated path; no target means "delete".
            unsafe { MoveFileExW(path.as_ptr(), null(), MOVEFILE_DELAY_UNTIL_REBOOT) };
        }
    }

    /// Asks a running Yeager to close, which puts TCP and DNS back. One from
    /// before 1.11 does not hear that and is ended.
    fn stop_yeager() -> Result<(), Failure> {
        let quit = wide(OsStr::new(platform::QUIT_EVENT));
        // SAFETY: a NUL-terminated name; the handle is checked and closed once.
        let asked = unsafe {
            let event = OpenEventW(EVENT_MODIFY_STATE, 0, quit.as_ptr());
            if event.is_null() {
                false
            } else {
                let set = SetEvent(event) != 0;
                CloseHandle(event);
                set
            }
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while asked && yeager_runs() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        // Its guard, which watches over Windows' DNS, ends a moment later.
        let deadline = Instant::now() + Duration::from_secs(if asked { 2 } else { 0 });
        while !others().is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        for pid in others() {
            // SAFETY: the handle is checked and closed once.
            unsafe {
                let process = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
                if !process.is_null() {
                    TerminateProcess(process, 1);
                    WaitForSingleObject(process, 5000);
                    CloseHandle(process);
                }
            }
        }
        if others().is_empty() { Ok(()) } else { Err(Failure::Busy) }
    }

    fn yeager_runs() -> bool {
        let name = wide(OsStr::new(platform::INSTANCE_MUTEX));
        // SAFETY: a NUL-terminated name; the handle is checked and closed once.
        unsafe {
            let mutex = OpenMutexW(SYNCHRONIZE, 0, name.as_ptr());
            if mutex.is_null() {
                return false;
            }
            CloseHandle(mutex);
        }
        true
    }

    /// Every other process of a `yeager.exe`.
    fn others() -> Vec<u32> {
        let mut found = Vec::new();
        // SAFETY: the entry carries its size, the handle is checked and closed.
        unsafe {
            let all = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if all == INVALID_HANDLE_VALUE {
                return found;
            }
            let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..std::mem::zeroed() };
            let mut more = Process32FirstW(all, &mut entry);
            while more != 0 {
                let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
                if String::from_utf16_lossy(&entry.szExeFile[..len]).eq_ignore_ascii_case(EXE) && entry.th32ProcessID != std::process::id() {
                    found.push(entry.th32ProcessID);
                }
                more = Process32NextW(all, &mut entry);
            }
            CloseHandle(all);
        }
        found
    }

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain([0]).collect()
    }

    /// Yeager's entry under Apps in Windows Settings.
    mod registry {
        use super::*;

        pub fn text(name: &str) -> Option<String> {
            let (key, name) = (wide(OsStr::new(KEY)), wide(OsStr::new(name)));
            let mut buffer = vec![0u16; 1024];
            let mut size = (buffer.len() * 2) as u32;
            // SAFETY: the buffer has the size passed along.
            let read = unsafe {
                RegGetValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr(), RRF_RT_REG_SZ, null_mut(), buffer.as_mut_ptr().cast(), &mut size)
            };
            let len = buffer.iter().position(|&c| c == 0)?;
            (read == 0 && len > 0).then(|| String::from_utf16_lossy(&buffer[..len]))
        }

        fn set(name: &str, kind: u32, value: &[u8]) -> bool {
            let (key, name) = (wide(OsStr::new(KEY)), wide(OsStr::new(name)));
            // SAFETY: `value` has the length passed along. Creates the key.
            unsafe { RegSetKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr(), kind, value.as_ptr().cast(), value.len() as u32) == 0 }
        }

        pub fn write(folder: &Path, size: u32) -> Result<(), ()> {
            let exe = folder.join(EXE).display().to_string();
            let texts = [
                ("DisplayName", "Yeager".to_string()),
                ("DisplayVersion", updater::current().into()),
                ("Publisher", "Cino".into()),
                ("DisplayIcon", exe.clone()),
                ("InstallLocation", format!("{}\\", folder.display())),
                ("UninstallString", format!("\"{exe}\" --uninstall")),
                ("QuietUninstallString", format!("\"{exe}\" --uninstall --silent")),
                ("URLInfoAbout", "https://github.com/iamcino/Yeager".into()),
                ("HelpLink", "https://github.com/iamcino/Yeager/issues".into()),
                ("URLUpdateInfo", "https://github.com/iamcino/Yeager/releases".into()),
            ];
            // An older installer kept notes of its own there.
            erase();
            let texts = texts.iter().all(|(name, value)| {
                let value: Vec<u8> = wide(OsStr::new(value)).iter().flat_map(|c| c.to_le_bytes()).collect();
                set(name, REG_SZ, &value)
            });
            let numbers = [("EstimatedSize", size), ("NoModify", 1), ("NoRepair", 1)].iter().all(|(name, value)| set(name, REG_DWORD, &value.to_le_bytes()));
            if texts && numbers { Ok(()) } else { Err(()) }
        }

        pub fn erase() {
            let key = wide(OsStr::new(KEY));
            // SAFETY: a NUL-terminated key of ours.
            unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, key.as_ptr()) };
        }
    }

    // ----------------------------------------------------------- the window

    fn window(job: Job) -> Result<i32, slint::PlatformError> {
        // Direct3D 12, or the CPU where that does not start.
        cino_ui::windows::select_backend();
        let ui = SetupWindow::new()?;
        // Light or dark and the language, as Yeager has them or as Windows does.
        let kit = cino_ui::bootstrap!(ui, crate::APP_ID);
        speak(&ui);
        cino_ui::bind_materials!(ui.global::<Material>());
        road::bind(&ui.global::<RouteArt>());
        ui.global::<Theme>().set_frosted(false);
        ui.global::<Theme>().set_compact(false);

        let known = config::path().exists();
        let cfg = config::load();
        let (kind, season) = look::worn(&cfg);
        ui.set_season(season);
        if season != 0 {
            ui.global::<Material>().set_season(season);
        }
        look::wear(&ui.global::<Theme>(), &ui.global::<Material>(), kind);
        ui.set_classic_accent(i32::from(cfg.classic_accent.min(4)));
        let update = !job.remove && installed().is_some();
        ui.set_keeps(update);
        // Settings kept from an earlier install answer for their owner.
        ui.set_start_with_windows(!known || cfg.launch_at_login);
        ui.set_version(updater::current().into());
        ui.set_remove_data(job.delete_settings);
        ui.set_state(if job.remove { SetupState::Remove } else if update { SetupState::Upgrade } else { SetupState::Start });

        // What the process reports when the window closes.
        let result = Rc::new(Cell::new(CANCELLED));
        {
            let w = ui.as_weak();
            ui.on_pick(move |picked| {
                if let Some(ui) = w.upgrade() {
                    look::wear(&ui.global::<Theme>(), &ui.global::<Material>(), picked);
                }
            });
        }
        {
            let w = ui.as_weak();
            ui.on_language_changed(move || {
                if let Some(ui) = w.upgrade() {
                    speak(&ui);
                }
            });
        }
        {
            let (w, result) = (ui.as_weak(), result.clone());
            ui.on_go(move || {
                let Some(ui) = w.upgrade() else { return };
                match ui.get_state() {
                    SetupState::Done => {
                        open_yeager();
                        let _ = slint::quit_event_loop();
                    }
                    SetupState::Removed => {
                        let _ = slint::quit_event_loop();
                    }
                    SetupState::Working | SetupState::Removing => {}
                    _ => {
                        ui.set_progress(0.0);
                        ui.set_state(if job.remove { SetupState::Removing } else { SetupState::Working });
                        let wishes = Wishes {
                            // An update asks for neither: these are Yeager's own settings.
                            first: (!job.remove && !update).then(|| (ui.global::<Art>().get_at(), ui.get_start_with_windows())),
                            season,
                            delete_settings: ui.get_remove_data(),
                        };
                        let (w, result) = (w.clone(), result.clone());
                        // The result belongs to this thread: it is told through the window.
                        ui.on_told(move |code| result.set(code));
                        std::thread::spawn(move || {
                            let told = w.clone();
                            let on = move |share: f32| {
                                let _ = told.upgrade_in_event_loop(move |ui| ui.set_progress(share));
                            };
                            let outcome = if job.remove { remove(wishes.delete_settings, &on) } else { install(&on).map(|exe| wishes.grant(&exe)) };
                            let _ = w.upgrade_in_event_loop(move |ui| match outcome {
                                Ok(()) => {
                                    ui.invoke_told(DONE);
                                    ui.set_state(if job.remove { SetupState::Removed } else { SetupState::Done });
                                }
                                Err(failure) => {
                                    ui.invoke_told(FAILED);
                                    ui.set_error(failure.text(job.remove).into());
                                    ui.set_state(SetupState::Failed);
                                }
                            });
                        });
                    }
                }
            });
        }
        ui.on_close_window({
            let w = ui.as_weak();
            move || {
                // The work is short, and half of it would help no one.
                if w.upgrade().is_none_or(|ui| !matches!(ui.get_state(), SetupState::Working | SetupState::Removing)) {
                    let _ = slint::quit_event_loop();
                }
            }
        });
        ui.window().on_close_requested({
            let w = ui.as_weak();
            move || {
                if let Some(ui) = w.upgrade() {
                    ui.invoke_close_window();
                }
                slint::CloseRequestResponse::KeepWindowShown
            }
        });
        ui.on_minimize_window({
            let w = ui.as_weak();
            move || {
                if let Some(ui) = w.upgrade() {
                    cino_ui::window::minimize(ui.window());
                }
            }
        });
        ui.on_drag_window({
            let w = ui.as_weak();
            move || {
                if let Some(ui) = w.upgrade() {
                    cino_ui::window::drag(ui.window());
                }
            }
        });
        ui.on_read_notes(|| updater::open_url(&updater::notes_url(updater::current())));
        ui.on_read_license(|| updater::open_url("https://github.com/iamcino/Yeager/blob/master/LICENSE"));

        ui.show()?;
        let _frame = bind_frame(&ui);
        slint::run_event_loop_until_quit()?;
        drop(kit);
        let _ = ui.hide();
        Ok(result.get())
    }

    /// The choices made in the window.
    struct Wishes {
        /// The material and whether to start with Windows.
        first: Option<(i32, bool)>,
        season: i32,
        delete_settings: bool,
    }

    impl Wishes {
        fn grant(self, exe: &Path) {
            let Some((kind, with_windows)) = self.first else { return };
            let mut cfg = config::load();
            look::pick(&mut cfg, kind, self.season);
            cfg.launch_at_login = with_windows && erwin::set_launch_at_login(true, &exe.to_path_buf()).is_ok();
            config::save(&cfg);
        }
    }

    /// Messages made here follow the language of the window.
    fn speak(ui: &SetupWindow) {
        common::lang::set(if ui.global::<Lang>().get_english() { common::lang::Language::En } else { common::lang::Language::Vi });
    }

    fn open_yeager() {
        if let Some(folder) = installed() {
            let _ = Command::new(folder.join(EXE)).current_dir(&folder).spawn();
        }
    }

    fn bind_frame(ui: &SetupWindow) -> slint::Timer {
        let config = cino_ui::windows::FrameConfig {
            radius: ui.global::<Theme>().get_r_window() as i32,
            caption_height: 40,
            button_height: 40,
            corners: cino_ui::windows::CornerMode::Auto,
            dark: ui.global::<Theme>().get_dark(),
            resizable: false,
            maximize: false,
            ..Default::default()
        };
        cino_ui::windows::bind_frame(ui, config, |ui, config, state| {
            ui.set_frame(WindowFrame {
                native: state.native,
                active: state.active,
                maximized: state.maximized,
                resizable: config.resizable,
                minimize: config.minimize,
                maximize: config.maximize,
                radius: config.radius as f32,
                caption_height: config.caption_height as f32,
                button_width: config.button_width as f32,
                button_height: config.button_height as f32,
                hover_hit: state.hover_hit,
                pressed_hit: state.pressed_hit,
                smooth: state.smooth,
            });
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Job, asked};

    fn ask(name: &str, args: &str) -> Option<Job> {
        asked(name, &args.split_whitespace().map(String::from).collect::<Vec<_>>())
    }

    #[test]
    fn the_name_or_a_switch_makes_it_the_setup() {
        let plain = Job { remove: false, silent: false, delete_settings: false };
        assert_eq!(ask("yeager.exe", ""), None);
        assert_eq!(ask("yeager.exe", "--updated --connect"), None);
        assert_eq!(ask("Yeager-Setup-1.11.0.exe", ""), Some(plain));
        assert_eq!(ask("yeager-setup (1).exe", ""), Some(plain));
        assert_eq!(ask("yeager.exe", "--setup"), Some(plain));
        assert_eq!(ask("Yeager-Setup-1.11.0.exe", "/VERYSILENT /NORESTART"), Some(Job { silent: true, ..plain }));
        assert_eq!(ask("yeager.exe", "--uninstall"), Some(Job { remove: true, ..plain }));
        assert_eq!(ask("yeager.exe", "--uninstall --silent --delete-settings"), Some(Job { remove: true, silent: true, delete_settings: true }));
    }
}
