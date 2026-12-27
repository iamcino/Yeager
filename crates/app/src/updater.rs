//! Updates `yeager.exe` in place from the project's releases, the way EasyKey
//! does.
//!
//! Every release is published on GitHub and on GitLab. Both are asked at once;
//! the newest version either of them has wins, and if one site cannot be
//! reached (blocked, down, or the repository unavailable) the other one is
//! enough. The latest version is the tag each site's "latest release" link
//! redirects to. The new exe is downloaded inside the portable zip, a third of
//! its size, or by itself if that fails. It comes over HTTPS (WinHTTP, so the Windows
//! proxy and certificate store apply) and is checked against the SHA-256 in the
//! release's `SHA256SUMS.txt`, both from the same site, and for Yeager's own
//! signature. Whatever is wrong with one site's file, the other site is asked,
//! three rounds in all. The running exe is renamed to `yeager.old.exe`, the new
//! one takes its name and starts once this one has put Windows back, and the
//! old file is deleted on the next start. If the new one does not start, the
//! old one comes back (`swap.rs`). Nothing is installed without asking.

use crate::swap::{self, log, Swapped};
use common::lang::tr;
use common::{t, Error, Result};
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::Duration;

/// A site the releases are published on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    GitHub,
    GitLab,
}

impl Source {
    const ALL: [Source; 2] = [Source::GitHub, Source::GitLab];

    fn host(self) -> &'static str {
        match self {
            Source::GitHub => "github.com",
            Source::GitLab => "gitlab.com",
        }
    }

    /// Redirects to the newest release's page.
    fn latest_url(self) -> &'static str {
        match self {
            Source::GitHub => "https://github.com/iamcino/Yeager/releases/latest",
            Source::GitLab => "https://gitlab.com/cino-group/yeager/-/releases/permalink/latest",
        }
    }

    fn releases_page(self) -> &'static str {
        match self {
            Source::GitHub => "https://github.com/iamcino/Yeager/releases/latest",
            Source::GitLab => "https://gitlab.com/cino-group/yeager/-/releases",
        }
    }

    fn release_page(self, version: &str) -> String {
        match self {
            Source::GitHub => format!("https://github.com/iamcino/Yeager/releases/tag/v{version}"),
            Source::GitLab => format!("https://gitlab.com/cino-group/yeager/-/releases/v{version}"),
        }
    }

    /// Where the files of `version` are; the file name goes after it.
    fn download_base(self, version: &str) -> String {
        match self {
            Source::GitHub => format!("https://github.com/iamcino/Yeager/releases/download/v{version}/"),
            Source::GitLab => format!("https://gitlab.com/cino-group/yeager/-/releases/v{version}/downloads/"),
        }
    }
}

/// The site the last check found the newest version on; tried first for the
/// download, the release notes and the download page.
static PREFERRED: AtomicU8 = AtomicU8::new(0);

fn preferred() -> Source {
    if PREFERRED.load(Ordering::Relaxed) == 1 { Source::GitLab } else { Source::GitHub }
}

fn set_preferred(source: Source) {
    PREFERRED.store(if source == Source::GitLab { 1 } else { 0 }, Ordering::Relaxed);
}

/// Both sites, the preferred one first.
fn sources() -> [Source; 2] {
    match preferred() {
        Source::GitHub => [Source::GitHub, Source::GitLab],
        Source::GitLab => [Source::GitLab, Source::GitHub],
    }
}

/// The page to send people to when an update cannot be installed here.
pub fn releases_page() -> &'static str {
    preferred().releases_page()
}

const EXE_NAME: &str = "yeager.exe";
const MAX_DOWNLOAD: usize = 64 * 1024 * 1024;

/// Passed to the new exe after an update; `--connect` is added when the engine
/// was on, so it comes back on.
pub const UPDATED_ARG: &str = "--updated";
pub const CONNECT_ARG: &str = "--connect";
/// Passed to the old exe when the new one did not start; the version and the
/// reason come after it.
const FAILED_ARG: &str = "--update-failed";

/// Waits before each round of the download.
const ROUNDS: [Duration; 3] = [Duration::ZERO, Duration::from_secs(2), Duration::from_secs(6)];

/// After a check that reached neither site: when to ask again. At sign-in the
/// network is often not there yet.
pub const RETRY_CHECK: [Duration; 3] = [Duration::from_secs(60), Duration::from_secs(5 * 60), Duration::from_secs(30 * 60)];

/// `"1.2.3"` or `"v1.2.3"` as numbers that compare in order. Anything else,
/// such as a pre-release `1.2.3-beta`, is `None`.
pub fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim();
    let s = s.strip_prefix('v').unwrap_or(s);
    let mut parts = s.split('.');
    let mut next = || parts.next().filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))?.parse().ok();
    let v = (next()?, next()?, next()?);
    parts.next().is_none().then_some(v)
}

/// The version of this exe.
pub fn current() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Whether `latest` is newer than this exe.
pub fn is_newer(latest: &str) -> bool {
    match (parse_version(latest), parse_version(current())) {
        (Some(latest), Some(current)) => latest > current,
        _ => false,
    }
}

/// The version in a release page URL: `…/releases/tag/v1.2.3` on GitHub,
/// `…/-/releases/v1.2.3` on GitLab.
fn version_from_tag_url(url: &str) -> Option<String> {
    let url = url.trim();
    let tag = url.rsplit_once("/tag/").or_else(|| url.rsplit_once("/-/releases/"))?.1;
    let tag = tag.split(['?', '#']).next()?;
    parse_version(tag).map(|(a, b, c)| format!("{a}.{b}.{c}"))
}

/// The checksum of `name` in a `sha256sum`-style list: `<64 hex>  <name>` per line.
fn checksum_for(sums: &str, name: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let (hash, file) = line.trim().split_once(char::is_whitespace)?;
        let file = file.trim().trim_start_matches('*');
        (file.eq_ignore_ascii_case(name) && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| hash.to_ascii_lowercase())
    })
}

fn sha256_hex(data: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The release notes of `version`.
pub fn notes_url(version: &str) -> String {
    preferred().release_page(version)
}

fn latest_from(source: Source) -> Result<String> {
    let location = http::redirect_target(source.latest_url())?;
    version_from_tag_url(&location)
        .ok_or_else(|| Error::new(tr("Trang phát hành trả về phiên bản không hợp lệ.", "The release page returned an invalid version.")))
}

/// The newest of the versions each site reports, and the site it came from
/// (GitHub when both have it). Errors only when neither site answered.
fn newest(results: [(Source, Result<String>); 2]) -> Result<(String, Source)> {
    let mut best: Option<(String, Source)> = None;
    let mut error = None;
    for (source, result) in results {
        match result {
            Ok(version) => {
                if best.as_ref().is_none_or(|(b, _)| parse_version(&version) > parse_version(b)) {
                    best = Some((version, source));
                }
            }
            Err(e) => error = error.or(Some(e)),
        }
    }
    best.ok_or_else(|| error.unwrap_or_else(|| Error::new("no release site")))
}

/// Asks GitHub and GitLab for the latest release, at the same time. Blocking;
/// run it off the UI thread.
pub fn latest() -> Result<String> {
    let [github, gitlab] = std::thread::scope(|s| {
        let jobs = Source::ALL.map(|source| s.spawn(move || latest_from(source)));
        jobs.map(|job| job.join().unwrap_or_else(|_| Err(Error::new("update check failed"))))
    });
    let results = [(Source::GitHub, github), (Source::GitLab, gitlab)];
    for (source, result) in &results {
        if let Err(e) = result {
            log(&format!("check {}", source.host()), &e.to_string());
        }
    }
    let (version, source) = newest(results)?;
    set_preferred(source);
    Ok(version)
}

/// Why an update did not go through, each with its own advice.
#[derive(Debug)]
pub enum Failure {
    /// Neither site could be reached, or the download broke off.
    Download(Error),
    /// The site has no such file (yet).
    Missing,
    /// Cut short or changed on the way.
    Mismatch,
    /// Whole, but not signed by Yeager; what Windows said about it.
    Signature(i32),
    Write(std::io::Error),
    /// Written, then not there any more or changed.
    Gone,
}

impl Failure {
    pub fn message(&self) -> String {
        match self {
            Failure::Download(e) => t!(
                "Không tải được bản mới ({e}). Hãy kiểm tra kết nối mạng.",
                "Could not download the update ({e}). Check the network connection."
            ),
            Failure::Missing => tr(
                "Bản này chưa có tệp để tải. Hãy thử lại sau ít phút.",
                "This version has no files to download yet. Try again in a few minutes.",
            )
            .into(),
            Failure::Mismatch => tr(
                "Tệp tải về bị hỏng nên chưa được cài. Hãy thử lại.",
                "The download was damaged, so it was not installed. Try again.",
            )
            .into(),
            Failure::Signature(_) => tr(
                "Tệp tải về không có chữ ký của Yeager nên không được cài.",
                "The download is not signed by Yeager, so it was not installed.",
            )
            .into(),
            Failure::Write(e) => match e.raw_os_error() {
                Some(32 | 33) => tr(
                    "Một phần mềm khác đang giữ tệp của Yeager. Hãy đóng phần mềm đó hoặc khởi động lại máy rồi thử lại.",
                    "Another program is holding Yeager's file. Close it or restart the PC, then try again.",
                )
                .into(),
                Some(39 | 112) => tr("Ổ đĩa đã đầy. Hãy dọn bớt rồi thử lại.", "The disk is full. Free some space, then try again.").into(),
                _ => t!(
                    "Không ghi được vào thư mục của Yeager ({e}).",
                    "Could not write to the Yeager folder ({e})."
                ),
            },
            Failure::Gone => tr(
                "Bản mới biến mất ngay sau khi ghi, nên bản cũ được giữ lại. Có thể phần mềm diệt virus đã chặn.",
                "The new version disappeared right after it was written, so the old one was kept. An antivirus may have blocked it.",
            )
            .into(),
        }
    }

    /// For the log: the kind and Windows' or the site's own code.
    fn detail(&self) -> String {
        match self {
            Failure::Download(e) => e.to_string(),
            Failure::Missing => "HTTP 404".into(),
            Failure::Mismatch => "damaged".into(),
            Failure::Signature(code) => format!("signature 0x{code:08X}"),
            Failure::Write(e) => format!("write {e}"),
            Failure::Gone => "gone after writing".into(),
        }
    }

    /// Which one to tell about when the sites fail in different ways.
    fn weight(&self) -> u8 {
        match self {
            Failure::Download(_) => 0,
            Failure::Missing => 1,
            Failure::Mismatch => 2,
            _ => 3,
        }
    }

    /// Another site cannot help.
    fn is_ours(&self) -> bool {
        matches!(self, Failure::Write(_) | Failure::Gone)
    }
}

fn not_loaded(e: Error) -> Failure {
    if e.0 == "HTTP 404" { Failure::Missing } else { Failure::Download(e) }
}

/// The portable zip of a release: release.yml names it, and the mirror's link
/// on GitLab leaves the version out.
fn zip_name(source: Source, version: &str) -> String {
    match source {
        Source::GitHub => format!("Yeager-{version}-portable-x64.zip"),
        Source::GitLab => "Yeager-portable-x64.zip".into(),
    }
}

/// Hears the bytes that came and their whole number.
type Progress<'a> = &'a dyn Fn(usize, usize);
/// `http::get`, or a stand-in for it in the tests.
type Get<'a> = &'a dyn Fn(&str, usize, Progress) -> Result<Vec<u8>>;

/// Downloads `version` from `source` and checks it against that release's
/// checksum list.
fn download(source: Source, version: &str, get: Get, on: Progress) -> std::result::Result<Vec<u8>, Failure> {
    let base = source.download_base(version);
    let sums = get(&format!("{base}SHA256SUMS.txt"), 64 * 1024, &|_, _| ()).map_err(not_loaded)?;
    let expected = checksum_for(&String::from_utf8_lossy(&sums), EXE_NAME).ok_or(Failure::Mismatch)?;
    let good = |exe: &Vec<u8>| exe.starts_with(b"MZ") && sha256_hex(exe) == expected;
    let packed = get(&format!("{base}{}", zip_name(source, version)), MAX_DOWNLOAD, on).ok();
    if let Some(exe) = packed.and_then(|zip| crate::unzip::entry(&zip, EXE_NAME, MAX_DOWNLOAD)).filter(good) {
        return Ok(exe);
    }
    let exe = get(&format!("{base}{EXE_NAME}"), MAX_DOWNLOAD, on).map_err(not_loaded)?;
    if good(&exe) { Ok(exe) } else { Err(Failure::Mismatch) }
}

/// Goes round the sites until one gives a file that `accept` takes too, the
/// one the check found the version on first.
fn fetch<T>(
    version: &str,
    rounds: &[Duration],
    get: Get,
    on: Progress,
    accept: impl Fn(Vec<u8>) -> std::result::Result<T, Failure>,
) -> std::result::Result<T, Failure> {
    let mut failure = Failure::Missing;
    for wait in rounds {
        std::thread::sleep(*wait);
        for (n, source) in sources().into_iter().enumerate() {
            match download(source, version, get, on).and_then(&accept) {
                Ok(done) => {
                    set_preferred(source);
                    log(&format!("download {version} {}", source.host()), "ok");
                    return Ok(done);
                }
                Err(f) => {
                    log(&format!("download {version} {}", source.host()), &f.detail());
                    if f.is_ours() {
                        return Err(f);
                    }
                    // What the last round says is what counts.
                    if n == 0 || f.weight() > failure.weight() {
                        failure = f;
                    }
                }
            }
        }
    }
    Err(failure)
}

/// Downloads `version`, checks it and puts it in place of the running exe.
/// Returns what to start. Blocking; run it off the UI thread.
pub fn download_and_install(version: &str, on: Progress) -> std::result::Result<Swapped, Failure> {
    let path = std::env::current_exe().map_err(Failure::Write)?;
    install_over(&path, version, on)
}

fn install_over(path: &Path, version: &str, on: Progress) -> std::result::Result<Swapped, Failure> {
    let (new, exe) = fetch(version, &ROUNDS, &|url, max, on| http::get(url, max, on), on, |exe| {
        let new = swap::stage(&exe, path)?;
        match crate::signature::check(&new) {
            Ok(()) => Ok((new, exe)),
            Err(code) => {
                let gone = !new.exists();
                let _ = std::fs::remove_file(&new);
                Err(if gone { Failure::Gone } else { Failure::Signature(code) })
            }
        }
    })?;
    let done = swap::swap(&new, &exe, path);
    log(&format!("install {version}"), &done.as_ref().map_or_else(Failure::detail, |_| "ok".into()));
    done
}

/// Puts `exe`, which the setup brings along, in place of `path`.
#[cfg(windows)]
pub fn install(exe: &[u8], path: &Path) -> std::result::Result<Swapped, Failure> {
    let done = swap::stage(exe, path).and_then(|new| swap::swap(&new, exe, path));
    log("setup", &done.as_ref().map_or_else(Failure::detail, |_| "ok".into()));
    done
}

/// What to start once this Yeager has closed.
pub struct Restart {
    /// Also after an import of settings, without anything swapped.
    pub exe: Swapped,
    /// The engine was on, so it comes back on.
    pub connect: bool,
    /// The version it was updated to; empty when it was not.
    pub version: String,
}

/// Starts the updated exe. Called last, once this one has put back TCP and
/// DNS, so the two never fight over them. If the new one does not start, the
/// old one does and says why.
pub fn restart(next: &Restart) {
    let mut args = vec![UPDATED_ARG];
    if next.connect {
        args.push(CONNECT_ARG);
    }
    let sorry = |why: &str| [FAILED_ARG, &next.version, why].map(String::from).to_vec();
    if let Err(why) = next.exe.start(&args, sorry) {
        #[cfg(windows)]
        crate::platform::show_error(&t!(
            "Yeager không mở lại được ({why}). Có thể phần mềm diệt virus đã chặn. Hãy tải bộ cài tại {}",
            "Yeager could not start again ({why}). An antivirus may have blocked it. Download the setup from {}",
            releases_page()
        ));
        #[cfg(not(windows))]
        let _ = why;
    }
}

/// The version and the reason, when this exe was brought back because the
/// new one did not start.
pub fn brought_back(args: impl Iterator<Item = String>) -> Option<(String, String)> {
    let mut args = args.skip_while(|a| a != FAILED_ARG).skip(1);
    let version = args.next().filter(|v| parse_version(v).is_some())?;
    let why = args.next().unwrap_or_default();
    Some((
        version,
        t!(
            "Bản mới không mở được ({why}), nên Yeager đã quay về bản cũ. Có thể phần mềm diệt virus đã chặn.",
            "The new version did not start ({why}), so Yeager went back to the old one. An antivirus may have blocked it."
        ),
    ))
}

/// On start: remove what an update left behind. After an update the old
/// process may still be exiting, so keep trying for a few seconds; what is
/// still held then goes with a later start. Also show the new version under
/// Apps in Windows Settings.
pub fn finish_previous_update(updated: bool) {
    let Ok(exe) = std::env::current_exe() else { return };
    let Some(folder) = exe.parent().map(Path::to_path_buf) else { return };
    if updated {
        log("running", "ok");
    }
    std::thread::spawn(move || {
        let tries = if updated { 50 } else { 1 };
        for _ in 0..tries {
            let left = swap::leftovers(&folder).into_iter().filter(|file| *file != exe && std::fs::remove_file(file).is_err()).count();
            if left == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        if updated {
            #[cfg(windows)]
            http::note_installed_version(&exe, current());
        }
    });
}

/// Opens `url` in the default browser.
pub fn open_url(url: &str) {
    #[cfg(windows)]
    http::open_url(url);
    #[cfg(not(windows))]
    let _ = url;
}

#[cfg(windows)]
mod http {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Networking::WinHttp::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn os_error() -> Error {
        let e = std::io::Error::last_os_error();
        // Windows keeps the texts of these elsewhere; the number says enough.
        match e.raw_os_error() {
            Some(code @ 12000..=12999) => Error::new(format!("WinHTTP {code}")),
            _ => Error::new(e.to_string()),
        }
    }

    /// Closes a WinHTTP handle when it goes out of scope.
    struct Handle(*mut c_void);

    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the handle came from WinHTTP and is closed once.
                unsafe { WinHttpCloseHandle(self.0) };
            }
        }
    }

    fn handle(h: *mut c_void) -> Result<Handle> {
        if h.is_null() {
            Err(os_error())
        } else {
            Ok(Handle(h))
        }
    }

    struct Response {
        status: u32,
        request: Handle,
        _connection: Handle,
        _session: Handle,
    }

    /// Sends a GET to an `https://` URL and waits for the headers.
    fn send(url: &str, follow_redirects: bool) -> Result<Response> {
        let rest = url.strip_prefix("https://").ok_or_else(|| Error::new("HTTPS only"))?;
        let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        let path = if path.is_empty() { "/" } else { path };
        let (host, path) = (wide(host), wide(path));
        let agent = wide(&format!("Yeager/{}", current()));
        let verb = wide("GET");
        // SAFETY: every pointer passed is a NUL-terminated buffer that lives
        // for the call, and every handle is checked before it is used.
        unsafe {
            let session = handle(WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null(), null(), 0))?;
            WinHttpSetTimeouts(session.0, 10_000, 10_000, 15_000, 30_000);
            let connection = handle(WinHttpConnect(session.0, host.as_ptr(), 443, 0))?;
            let request = handle(WinHttpOpenRequest(
                connection.0,
                verb.as_ptr(),
                path.as_ptr(),
                null(),
                null(),
                null(),
                WINHTTP_FLAG_SECURE,
            ))?;
            if !follow_redirects {
                let off: u32 = WINHTTP_DISABLE_REDIRECTS;
                WinHttpSetOption(request.0, WINHTTP_OPTION_DISABLE_FEATURE, &off as *const u32 as *const c_void, 4);
            }
            if WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) == 0
                || WinHttpReceiveResponse(request.0, null_mut()) == 0
            {
                return Err(os_error());
            }
            let mut status: u32 = 0;
            let mut size = 4u32;
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                &mut status as *mut u32 as *mut c_void,
                &mut size,
                null_mut(),
            );
            Ok(Response { status, request, _connection: connection, _session: session })
        }
    }

    /// Where `url` redirects to, without following it.
    pub fn redirect_target(url: &str) -> Result<String> {
        let res = send(url, false)?;
        if !(300..400).contains(&res.status) {
            return Err(Error::new(format!("HTTP {}", res.status)));
        }
        let mut buf = vec![0u16; 2048];
        let mut size = (buf.len() * 2) as u32;
        // SAFETY: `buf` holds `size` bytes.
        let ok = unsafe {
            WinHttpQueryHeaders(res.request.0, WINHTTP_QUERY_LOCATION, null(), buf.as_mut_ptr() as *mut c_void, &mut size, null_mut())
        };
        if ok == 0 {
            return Err(os_error());
        }
        Ok(String::from_utf16_lossy(&buf[..size as usize / 2]))
    }

    /// The body of `url`, following redirects (release files live on another
    /// host), as long as it fits in `max` bytes.
    pub fn get(url: &str, max: usize, on: &dyn Fn(usize, usize)) -> Result<Vec<u8>> {
        let res = send(url, true)?;
        if res.status != 200 {
            return Err(Error::new(format!("HTTP {}", res.status)));
        }
        let mut all: u32 = 0;
        let mut size = 4u32;
        // SAFETY: `all` is as large as `size` says. Left at 0 without the header.
        unsafe {
            WinHttpQueryHeaders(res.request.0, WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER, null(), &mut all as *mut u32 as *mut c_void, &mut size, null_mut());
        }
        let mut told = std::time::Instant::now();
        let mut body = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut read = 0u32;
            // SAFETY: `buf` holds `buf.len()` bytes.
            let ok = unsafe { WinHttpReadData(res.request.0, buf.as_mut_ptr() as *mut c_void, buf.len() as u32, &mut read) };
            if ok == 0 {
                return Err(os_error());
            }
            if read == 0 {
                if all != 0 && body.len() != all as usize {
                    return Err(Error::new(format!("{} / {all} bytes", body.len())));
                }
                return Ok(body);
            }
            body.extend_from_slice(&buf[..read as usize]);
            if body.len() > max {
                return Err(Error::new(tr("file quá lớn", "file too large")));
            }
            // Ten times a second is as smooth as it needs to be.
            if all != 0 && (body.len() == all as usize || told.elapsed().as_millis() >= 100) {
                told = std::time::Instant::now();
                on(body.len(), all as usize);
            }
        }
    }

    pub fn open_url(url: &str) {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let (verb, url) = (wide("open"), wide(url));
        // SAFETY: both strings are NUL-terminated and live for the call.
        unsafe { ShellExecuteW(null_mut(), verb.as_ptr(), url.as_ptr(), null(), null(), SW_SHOWNORMAL) };
    }

    /// The installer's entry under Apps still names the version it installed;
    /// point it at the new one when this exe is the installed copy.
    pub fn note_installed_version(exe: &Path, version: &str) {
        use windows_sys::Win32::System::Registry::*;
        const KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{B7E8C3A1-4F2D-4E8A-9C1B-3D5F7A8E2B4C}_is1";
        let key = wide(KEY);
        // SAFETY: buffers are NUL-terminated or sized as passed; the key is
        // closed before returning.
        unsafe {
            let mut hkey: HKEY = null_mut();
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &mut hkey) != 0 {
                return;
            }
            let mut buf = vec![0u16; 1024];
            let mut size = (buf.len() * 2) as u32;
            let name = wide("InstallLocation");
            let read = RegGetValueW(hkey, null(), name.as_ptr(), RRF_RT_REG_SZ, null_mut(), buf.as_mut_ptr() as *mut c_void, &mut size);
            let location = String::from_utf16_lossy(&buf[..(size as usize / 2).saturating_sub(1)]);
            let installed = read == 0
                && exe.parent().is_some_and(|dir| {
                    dir.to_string_lossy().trim_end_matches('\\').eq_ignore_ascii_case(location.trim_end_matches('\\'))
                });
            if installed {
                for (name, value) in [("DisplayVersion", version.to_string()), ("DisplayName", "Yeager".to_string())] {
                    let (name, value) = (wide(name), wide(&value));
                    RegSetKeyValueW(hkey, null(), name.as_ptr(), REG_SZ, value.as_ptr() as *const c_void, (value.len() * 2) as u32);
                }
            }
            RegCloseKey(hkey);
        }
    }
}

/// Off Windows there is nothing to update; this keeps `cargo test` building.
#[cfg(not(windows))]
mod http {
    use super::*;

    pub fn redirect_target(_url: &str) -> Result<String> {
        Err(Error::new("Windows only"))
    }

    pub fn get(_url: &str, _max: usize, _on: &dyn Fn(usize, usize)) -> Result<Vec<u8>> {
        Err(Error::new("Windows only"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_versions() {
        assert_eq!(parse_version("1.0.1"), Some((1, 0, 1)));
        assert_eq!(parse_version("v10.2.30"), Some((10, 2, 30)));
        assert_eq!(parse_version("1.0"), None);
        assert_eq!(parse_version("1.0.1.2"), None);
        assert_eq!(parse_version("1.0.1-beta"), None);
        assert_eq!(parse_version("1..1"), None);
        assert!(parse_version("1.10.0") > parse_version("1.9.9"));
    }

    #[test]
    fn compares_with_this_exe() {
        assert!(is_newer("999.0.0"));
        assert!(!is_newer(current()));
        assert!(!is_newer("0.0.1"));
        assert!(!is_newer("garbage"));
    }

    #[test]
    fn reads_tag_from_redirect() {
        assert_eq!(
            version_from_tag_url("https://github.com/iamcino/Yeager/releases/tag/v1.0.2").as_deref(),
            Some("1.0.2")
        );
        assert_eq!(version_from_tag_url("https://github.com/iamcino/Yeager/releases"), None);
        assert_eq!(version_from_tag_url("https://github.com/x/releases/tag/v2.0.0-rc1"), None);
        assert_eq!(
            version_from_tag_url("https://gitlab.com/cino-group/yeager/-/releases/v1.1.4").as_deref(),
            Some("1.1.4")
        );
        assert_eq!(version_from_tag_url("https://gitlab.com/cino-group/yeager/-/releases"), None);
    }

    #[test]
    fn picks_the_newest_site() {
        let ok = |v: &str| Ok(v.to_string());
        let down = || Err(Error::new("HTTP 404"));
        let pick = |a, b| newest([(Source::GitHub, a), (Source::GitLab, b)]).ok();
        assert_eq!(pick(ok("1.1.3"), ok("1.1.4")), Some(("1.1.4".into(), Source::GitLab)));
        assert_eq!(pick(ok("1.1.4"), ok("1.1.4")), Some(("1.1.4".into(), Source::GitHub)));
        assert_eq!(pick(down(), ok("1.1.4")), Some(("1.1.4".into(), Source::GitLab)));
        assert_eq!(pick(ok("1.1.4"), down()), Some(("1.1.4".into(), Source::GitHub)));
        assert_eq!(pick(down(), down()), None);
    }

    #[test]
    fn finds_checksum() {
        let a = "a".repeat(64);
        let b = "B".repeat(64);
        let sums = format!("{a}  Yeager-Setup-1.0.2.exe\r\n{b}  yeager.exe\r\n");
        assert_eq!(checksum_for(&sums, "yeager.exe"), Some("b".repeat(64)));
        assert_eq!(checksum_for(&sums, "missing.exe"), None);
        assert_eq!(checksum_for("abc  yeager.exe", "yeager.exe"), None);
    }

    #[test]
    fn hashes() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    const VERSION: &str = "9.9.9";

    /// Two sites whose answers the tests choose: `None` is a site that is down.
    struct Sites {
        github: Option<Vec<u8>>,
        gitlab: Option<Vec<u8>>,
        asked: std::cell::RefCell<Vec<Source>>,
    }

    impl Sites {
        fn get(&self, url: &str) -> Result<Vec<u8>> {
            let source = if url.contains("gitlab") { Source::GitLab } else { Source::GitHub };
            let exe = if source == Source::GitLab { &self.gitlab } else { &self.github };
            if url.ends_with("SHA256SUMS.txt") {
                self.asked.borrow_mut().push(source);
                return match exe {
                    Some(_) => Ok(format!("{}  yeager.exe", sha256_hex(b"MZgood")).into_bytes()),
                    None => Err(Error::new("HTTP 404")),
                };
            }
            if url.ends_with(".zip") { Err(Error::new("WinHTTP 12030")) } else { Ok(exe.clone().unwrap()) }
        }

        fn fetch(&self, accept: impl Fn(Vec<u8>) -> std::result::Result<Vec<u8>, Failure>) -> std::result::Result<Vec<u8>, Failure> {
            fetch(VERSION, &[Duration::ZERO; 3], &|url, _, _| self.get(url), &|_, _| (), accept)
        }
    }

    fn sites(github: Option<&[u8]>, gitlab: Option<&[u8]>) -> Sites {
        Sites { github: github.map(<[u8]>::to_vec), gitlab: gitlab.map(<[u8]>::to_vec), asked: Default::default() }
    }

    /// Down, cut short, changed or signed by someone else: the other site is asked.
    #[test]
    fn any_failure_goes_on_to_the_other_site() {
        for bad in [None, Some(&b"MZgo"[..]), Some(b"MZevil"), Some(b"<html>")] {
            for (github, gitlab) in [(bad, Some(&b"MZgood"[..])), (Some(b"MZgood"), bad)] {
                assert_eq!(sites(github, gitlab).fetch(Ok).unwrap(), b"MZgood");
            }
        }
        let refused = std::cell::Cell::new(false);
        let got = sites(Some(b"MZgood"), Some(b"MZgood")).fetch(|exe| if refused.replace(true) { Ok(exe) } else { Err(Failure::Signature(0)) });
        assert_eq!(got.unwrap(), b"MZgood");
    }

    #[test]
    fn asks_three_times_and_tells_what_matters_most() {
        let both = sites(None, None);
        assert!(matches!(both.fetch(Ok), Err(Failure::Missing)));
        assert_eq!(both.asked.borrow().len(), 6);
        assert!(matches!(sites(None, Some(b"MZevil")).fetch(Ok), Err(Failure::Mismatch)));
        assert!(matches!(sites(Some(b"MZevil"), None).fetch(Ok), Err(Failure::Mismatch)));
        // A full disk is not the site's fault.
        let full = sites(Some(b"MZgood"), Some(b"MZgood"));
        assert!(matches!(full.fetch(|_| Err(Failure::Write(std::io::Error::from_raw_os_error(112)))), Err(Failure::Write(_))));
        assert_eq!(full.asked.borrow().len(), 1);
    }

    #[test]
    fn knows_that_it_was_brought_back() {
        let args = |a: &[&str]| brought_back(a.iter().map(|a| a.to_string()).collect::<Vec<_>>().into_iter());
        let (version, why) = args(&["yeager.exe", UPDATED_ARG, FAILED_ARG, "1.12.0", "os error 225"]).unwrap();
        assert_eq!(version, "1.12.0");
        assert!(why.contains("os error 225"));
        assert_eq!(args(&["yeager.exe", UPDATED_ARG]), None);
        assert_eq!(args(&["yeager.exe", FAILED_ARG]), None);
        assert_eq!(args(&["yeager.exe", FAILED_ARG, "", "x"]), None);
    }

    /// The whole way with a real release, up to its start. Asks the network, so
    /// it runs only where the updater changed: `cargo test -- --ignored`.
    #[cfg(windows)]
    #[test]
    #[ignore = "downloads a release"]
    fn installs_a_real_release() {
        let folder = std::env::temp_dir().join(format!("yeager-real-update-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join(EXE_NAME);
        std::fs::write(&path, b"old").unwrap();
        for source in Source::ALL {
            set_preferred(source);
            let swapped = install_over(&path, "1.11.0", &|_, _| ()).unwrap();
            assert_eq!(preferred(), source, "the other site had to step in");
            assert_eq!(swapped.path, path);
            let zip = format!("{}{}", source.download_base("1.11.0"), zip_name(source, "1.11.0"));
            assert!(http::get(&zip, MAX_DOWNLOAD, &|_, _| ()).is_ok(), "{zip}");
            assert_eq!(crate::signature::check(&path), Ok(()));
        }
        // One changed byte, and a program of someone else's.
        let mut exe = std::fs::read(&path).unwrap();
        let middle = exe.len() / 2;
        exe[middle] ^= 1;
        std::fs::write(&path, exe).unwrap();
        assert!(crate::signature::check(&path).is_err());
        assert!(crate::signature::check(&std::env::current_exe().unwrap()).is_err());
        assert!(parse_version(&latest().unwrap()) >= parse_version("1.11.0"));
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
