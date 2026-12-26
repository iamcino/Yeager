//! Puts a new exe in the place of the running one, starts it, and takes it all
//! back when that does not work out. Every step leaves a line in `update.log`
//! next to the settings; it stays on this PC.

use crate::updater::{current, Failure};
use std::io::{ErrorKind, Result, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const NEW: &str = "yeager.new";
const OLD: &str = "yeager.old";

/// How long the new exe is watched before this one leaves. It waits for this
/// one to end, so watching longer would only hold it up.
const WATCH: Duration = Duration::from_millis(1500);

/// What an antivirus answers for a file it took: ERROR_VIRUS_INFECTED and
/// ERROR_VIRUS_DELETED.
const TAKEN: [i32; 2] = [225, 226];

/// A name for a file to be put next to `path`: `yeager.old.exe`, or the first
/// free `yeager.old-1.exe` and so on while something still holds that one.
fn free_name(path: &Path, stem: &str) -> PathBuf {
    let plain = path.with_file_name(format!("{stem}.exe"));
    let _ = std::fs::remove_file(&plain);
    if !taken(&plain) {
        return plain;
    }
    (1..).map(|n| path.with_file_name(format!("{stem}-{n}.exe"))).find(|p| !taken(p)).unwrap_or(plain)
}

/// Also true for a file that is there but cannot be looked at.
fn taken(path: &Path) -> bool {
    !matches!(path.symlink_metadata(), Err(e) if e.kind() == ErrorKind::NotFound)
}

/// Whether `name` is one of the files an update leaves next to Yeager.
fn is_leftover(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".exe") else { return false };
    [NEW, OLD].iter().any(|known| {
        stem.strip_prefix(known)
            .is_some_and(|n| n.is_empty() || n.strip_prefix('-').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
    })
}

/// The files updates left in `folder`.
pub fn leftovers(folder: &Path) -> Vec<PathBuf> {
    let files = std::fs::read_dir(folder).into_iter().flatten().flatten();
    files.filter(|f| f.file_name().to_str().is_some_and(is_leftover)).map(|f| f.path()).collect()
}

/// A scanner may hold a file for a moment right after it was written.
fn rename(from: &Path, to: &Path) -> Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::rename(from, to) {
            Err(e) if tries < 10 && e.kind() != ErrorKind::NotFound => tries += 1,
            done => return done,
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn failure(e: std::io::Error) -> Failure {
    if e.raw_os_error().is_some_and(|code| TAKEN.contains(&code)) { Failure::Gone } else { Failure::Write(e) }
}

/// Writes the new exe next to `path`.
pub fn stage(exe: &[u8], path: &Path) -> std::result::Result<PathBuf, Failure> {
    let new = free_name(path, NEW);
    let written = std::fs::File::create(&new).and_then(|mut file| {
        file.write_all(exe)?;
        file.sync_all()
    });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&new);
        return Err(failure(e));
    }
    Ok(new)
}

/// An exe in its place, and the one it replaced.
#[derive(Debug, Default)]
pub struct Swapped {
    pub path: PathBuf,
    pub old: Option<PathBuf>,
}

/// Windows lets a running exe be renamed but not overwritten, so the old one
/// steps aside first, and comes back if the new one cannot take its place.
/// `exe` is what `new` holds.
pub fn swap(new: &Path, exe: &[u8], path: &Path) -> std::result::Result<Swapped, Failure> {
    let old = free_name(path, OLD);
    let old = match rename(path, &old) {
        Ok(()) => Some(old),
        Err(e) if e.kind() == ErrorKind::NotFound => None, // A first install.
        Err(e) => {
            let _ = std::fs::remove_file(new);
            return Err(failure(e));
        }
    };
    let swapped = Swapped { path: path.into(), old };
    let placed = rename(new, path).map_err(|e| if e.kind() == ErrorKind::NotFound { Failure::Gone } else { failure(e) });
    // An antivirus may take the file away the moment it is there.
    let result = placed.and_then(|()| match std::fs::read(path) {
        Ok(there) if there == exe => Ok(()),
        Ok(_) => Err(Failure::Gone),
        Err(e) if e.kind() == ErrorKind::NotFound => Err(Failure::Gone),
        Err(e) => Err(failure(e)),
    });
    if let Err(f) = result {
        let _ = std::fs::remove_file(new);
        if let Err(e) = swapped.undo() {
            log("undo", &e.to_string());
        }
        return Err(f);
    }
    Ok(swapped)
}

impl Swapped {
    /// Puts the old exe back.
    fn undo(&self) -> Result<()> {
        let Some(old) = &self.old else { return Ok(()) };
        if taken(&self.path) && std::fs::remove_file(&self.path).is_err() {
            rename(&self.path, &free_name(&self.path, NEW))?;
        }
        rename(old, &self.path)
    }

    /// Starts the new exe, and the old one again if the new one does not run;
    /// `sorry` are the arguments that tell it so. `Err` when neither runs.
    pub fn start(&self, args: &[&str], sorry: impl FnOnce(&str) -> Vec<String>) -> std::result::Result<(), String> {
        let why = match watched(&self.path, args) {
            Ok(()) => {
                log("start", "ok");
                return Ok(());
            }
            Err(why) => why,
        };
        log("start", &why);
        if self.old.is_none() {
            return Err(why);
        }
        if let Err(e) = self.undo() {
            log("undo", &e.to_string());
            return Err(why);
        }
        log("undo", "ok");
        spawn(&self.path, args.iter().map(|a| a.to_string()).chain(sorry(&why))).map(|_| ()).map_err(|e| {
            log("start", &e.to_string());
            why
        })
    }
}

fn spawn(path: &Path, args: impl IntoIterator<Item = String>) -> Result<Child> {
    let mut command = Command::new(path);
    command.args(args);
    if let Some(folder) = path.parent() {
        command.current_dir(folder);
    }
    command.spawn()
}

/// Starts `path` and sees it through its first moments.
fn watched(path: &Path, args: &[&str]) -> std::result::Result<(), String> {
    let mut tries = 0;
    let mut child = loop {
        match spawn(path, args.iter().map(|a| a.to_string())) {
            Ok(child) => break child,
            // Held by a scanner, most likely.
            Err(e) if tries < 5 && e.kind() != ErrorKind::NotFound => tries += 1,
            // It is shown in a narrow column: the number is enough there.
            Err(e) => return Err(e.raw_os_error().map_or_else(|| e.to_string(), |code| format!("os error {code}"))),
        }
        std::thread::sleep(Duration::from_millis(300));
    };
    let until = Instant::now() + WATCH;
    while Instant::now() < until {
        match child.try_wait() {
            Ok(Some(status)) if !status.success() => return Err(status.to_string()),
            Ok(Some(_)) | Err(_) => break,
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
    Ok(())
}

const LOG_LIMIT: u64 = 256 * 1024;

fn log_file() -> PathBuf {
    #[cfg(test)]
    return std::env::temp_dir().join(format!("yeager-update-test-{}.log", std::process::id()));
    #[cfg(not(test))]
    erwin::config::dir().join("update.log")
}

/// Notes one step of an update: `what` is `ok` or the reason it failed.
pub fn log(step: &str, what: &str) {
    note(&log_file(), step, what);
}

fn note(file: &Path, step: &str, what: &str) {
    let what = what.split_whitespace().collect::<Vec<_>>().join(" ");
    let line = format!("{} {} {step}: {what}\n", now(), current());
    // Past the limit the older half goes.
    if file.metadata().is_ok_and(|m| m.len() + line.len() as u64 > LOG_LIMIT)
        && let Ok(text) = std::fs::read(file)
    {
        let half = &text[text.len() / 2..];
        let from = half.iter().position(|&b| b == b'\n').map_or(half.len(), |n| n + 1);
        let _ = std::fs::write(file, &half[from..]);
    }
    if let Some(folder) = file.parent() {
        let _ = std::fs::create_dir_all(folder);
    }
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(file) {
        let _ = file.write_all(line.as_bytes());
    }
}

/// The time on this PC's clock.
#[cfg(windows)]
fn now() -> String {
    let mut t = Default::default();
    // SAFETY: fills the structure it is given.
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t) };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
}

#[cfg(not(windows))]
fn now() -> String {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder of its own, gone at the end.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let folder = std::env::temp_dir().join(format!("yeager-swap-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&folder);
            std::fs::create_dir_all(&folder).unwrap();
            Folder(folder)
        }

        fn exe(&self) -> PathBuf {
            self.0.join("yeager.exe")
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn install(exe: &[u8], path: &Path) -> std::result::Result<Swapped, Failure> {
        swap(&stage(exe, path)?, exe, path)
    }

    fn read(path: &Path) -> Vec<u8> {
        std::fs::read(path).unwrap()
    }

    /// A program that runs for a while with `args`, or ends at once with 3.
    fn program(path: &Path, stays: bool) {
        #[cfg(windows)]
        {
            let _ = stays; // Ping goes by its arguments: `-n 5` stays, `-bad` ends at once.
            std::fs::copy(r"C:\Windows\System32\PING.EXE", path).unwrap();
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::write(path, format!("#!/bin/sh\nprintf '%s ' \"$@\" > \"$0.ran\"\n{}\n", if stays { "sleep 4" } else { "exit 3" })).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn swaps_the_exe() {
        let folder = Folder::new("plain");
        let path = folder.exe();
        // A first install: nothing there to step aside.
        assert_eq!(install(b"MZfirst", &path).unwrap().old, None);
        let swapped = install(b"MZnew", &path).unwrap();
        assert_eq!(read(&path), b"MZnew");
        assert_eq!(read(&folder.0.join("yeager.old.exe")), b"MZfirst");
        assert_eq!(leftovers(&folder.0).len(), 1);
        swapped.undo().unwrap();
        assert_eq!(read(&path), b"MZfirst");
        assert!(leftovers(&folder.0).is_empty());
    }

    #[test]
    fn files_that_cannot_go_do_not_stop_it() {
        let folder = Folder::new("held");
        let path = folder.exe();
        std::fs::write(&path, b"old").unwrap();
        // Folders of these names cannot be removed as files, like a locked one.
        for name in ["yeager.old.exe", "yeager.old-1.exe", "yeager.new.exe"] {
            std::fs::create_dir(folder.0.join(name)).unwrap();
        }
        let swapped = install(b"MZnew", &path).unwrap();
        assert_eq!(swapped.old, Some(folder.0.join("yeager.old-2.exe")));
        assert_eq!(read(&path), b"MZnew");
        swapped.undo().unwrap();
        assert_eq!(read(&path), b"old");
    }

    #[test]
    fn a_new_exe_that_is_taken_away_brings_the_old_one_back() {
        let folder = Folder::new("taken");
        let path = folder.exe();
        std::fs::write(&path, b"old").unwrap();
        let new = stage(b"MZnew", &path).unwrap();
        std::fs::remove_file(&new).unwrap();
        assert!(matches!(swap(&new, b"MZnew", &path), Err(Failure::Gone)));
        assert_eq!(read(&path), b"old");
        assert!(leftovers(&folder.0).is_empty());
        // Or changed on the way.
        let new = stage(b"MZbad", &path).unwrap();
        assert!(matches!(swap(&new, b"MZnew", &path), Err(Failure::Gone)));
        assert_eq!(read(&path), b"old");
    }

    #[test]
    fn knows_its_own_leftovers() {
        for name in ["yeager.old.exe", "yeager.new.exe", "yeager.old-12.exe"] {
            assert!(is_leftover(name), "{name}");
        }
        for name in ["yeager.exe", "yeager.old-.exe", "yeager.old-x.exe", "yeager.older.exe", "yeager.old", "other.exe"] {
            assert!(!is_leftover(name), "{name}");
        }
    }

    #[test]
    fn starts_the_new_exe() {
        let folder = Folder::new("start");
        let path = folder.exe();
        std::fs::write(&path, b"old").unwrap();
        let source = folder.0.join("source");
        program(&source, true);
        let swapped = install(&read(&source), &path).unwrap();
        #[cfg(not(windows))]
        std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        swapped.start(&["-n", "5", "127.0.0.1"], |_| panic!("it runs")).unwrap();
        assert_eq!(read(&path), read(&source));
        std::thread::sleep(Duration::from_secs(4)); // Its file is free again.
    }

    /// Neither an exe that is none nor one that ends at once is the end of Yeager.
    #[test]
    fn a_new_exe_that_does_not_run_brings_the_old_one_back() {
        for (case, args) in [("broken", ["-n", "1", "127.0.0.1"]), ("ends", ["-bad", "-n", "1"])] {
            let folder = Folder::new(case);
            let path = folder.exe();
            program(&path, true);
            let old = read(&path);
            let source = folder.0.join("source");
            program(&source, false);
            let new = if case == "broken" { b"\x7fMZ no program".to_vec() } else { [read(&source), b"\n".to_vec()].concat() };
            let swapped = install(&new, &path).unwrap();
            #[cfg(not(windows))]
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
            let mut told = String::new();
            swapped
                .start(&args, |why| {
                    told = why.into();
                    vec!["--sorry".into()]
                })
                .unwrap();
            assert!(!told.is_empty());
            assert_eq!(read(&path), old, "{case}");
            std::thread::sleep(Duration::from_millis(500));
            #[cfg(not(windows))]
            assert_eq!(std::fs::read_to_string(folder.0.join("yeager.exe.ran")).unwrap().trim(), format!("{} --sorry", args.join(" ")));
        }
    }

    /// The old exe runs, and another one from an earlier update still does too.
    #[cfg(windows)]
    #[test]
    fn running_exes_step_aside() {
        let folder = Folder::new("running");
        let path = folder.exe();
        let earlier = folder.0.join("yeager.old.exe");
        program(&path, true);
        program(&earlier, true);
        let run = |exe: &Path| Command::new(exe).args(["-n", "30", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        let mut running = [run(&path), run(&earlier)];
        let swapped = install(b"MZnew", &path).unwrap();
        assert_eq!(read(&path), b"MZnew");
        assert_eq!(swapped.old, Some(folder.0.join("yeager.old-1.exe")));
        swapped.undo().unwrap();
        assert_ne!(read(&path), b"MZnew");
        for child in &mut running {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    #[test]
    fn the_log_keeps_its_size() {
        let folder = Folder::new("log");
        let file = folder.0.join("sub").join("update.log");
        note(&file, "download github.com", "HTTP 404\r\nnot there");
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.ends_with(&format!(" {} download github.com: HTTP 404 not there\n", current())), "{text}");
        for _ in 0..40 {
            note(&file, "check", &"x".repeat(10_000));
            assert!(file.metadata().unwrap().len() <= LOG_LIMIT);
        }
        assert!(std::fs::read_to_string(&file).unwrap().lines().all(|l| l.ends_with('x')));
    }
}
