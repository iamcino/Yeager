//! Yeager's shortcuts wear the wing of the look: on the desktop, in the Start
//! menu and pinned to the taskbar. The exe holds one icon per material (see
//! build.rs), and a shortcut names the one to show.

use std::ffi::{OsStr, OsString, c_void};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, Ordering};
use windows_sys::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_Desktop, FOLDERID_ProgramFiles, FOLDERID_Programs, FOLDERID_PublicDesktop, FOLDERID_UserPinned,
    SHCNE_UPDATEITEM, SHCNF_PATHW, SHChangeNotify, SHGetKnownFolderPath, ShellLink,
};
use windows_sys::core::{GUID, HRESULT};

/// The material whose icon is the exe's own, set by build.rs.
const RELEASE: &str = env!("YEAGER_RELEASE_WING");
const PATH_ROOM: usize = 1024;
const STGM_READWRITE: u32 = 2;

/// The number of a material's icon in the exe, as build.rs gave it out.
fn icon_id(kind: i32) -> i32 {
    if RELEASE.parse() == Ok(kind) { 1 } else { 10 + kind }
}

/// Gives every shortcut to this exe the wing of `kind`, in the background.
pub fn follow(kind: i32) {
    static WANTED: AtomicI32 = AtomicI32::new(0);
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    WANTED.store(kind, Ordering::SeqCst);
    std::thread::spawn(|| {
        let _turn = ONE_AT_A_TIME.lock();
        let Ok(exe) = std::env::current_exe() else { return };
        // SAFETY: paired with CoUninitialize on this thread.
        if unsafe { CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) } < 0 {
            return;
        }
        for link in places() {
            // The latest look, if it changed again in the meantime.
            dress(&link, &exe, icon_id(WANTED.load(Ordering::SeqCst)));
        }
        // SAFETY: see above; every COM object is released by now.
        unsafe { CoUninitialize() };
    });
}

/// Where the installer and Windows put shortcuts to Yeager.
fn places() -> Vec<PathBuf> {
    [
        (FOLDERID_CommonPrograms, "Yeager\\Yeager.lnk"),
        (FOLDERID_CommonPrograms, "Yeager.lnk"),
        (FOLDERID_Programs, "Yeager\\Yeager.lnk"),
        (FOLDERID_Programs, "Yeager.lnk"),
        (FOLDERID_PublicDesktop, "Yeager.lnk"),
        (FOLDERID_Desktop, "Yeager.lnk"),
        (FOLDERID_UserPinned, "TaskBar\\Yeager.lnk"),
    ]
    .into_iter()
    .filter_map(|(folder, name)| Some(known_folder(&folder)?.join(name)))
    .filter(|link| link.is_file())
    .collect()
}

/// The folder for programs, which only administrators can change.
pub fn program_files() -> Option<PathBuf> {
    known_folder(&FOLDERID_ProgramFiles)
}

/// Runs `work` with COM, for a thread that has none yet.
fn with_com(work: impl FnOnce()) {
    // SAFETY: paired with CoUninitialize on this thread; `work` releases every
    // COM object it makes.
    unsafe {
        if CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) >= 0 {
            work();
            CoUninitialize();
        }
    }
}

/// Puts Yeager in the Start menu, unless it is there. The setup calls this.
pub fn offer(exe: &Path) {
    let Some(menu) = known_folder(&FOLDERID_CommonPrograms) else { return };
    // Older installers put a folder there, with a way to uninstall in it. A
    // pinned tile hangs on the shortcut to Yeager, so that one stays.
    let _ = std::fs::remove_file(menu.join("Yeager\\Uninstall Yeager.lnk"));
    if !menu.join("Yeager\\Yeager.lnk").is_file() {
        with_com(|| {
            shortcut(&menu.join("Yeager.lnk"), exe, None);
        });
    }
}

/// Takes away every shortcut to `exe`.
pub fn withdraw(exe: &Path) {
    with_com(|| {
        for link in places() {
            if target(&link).is_some_and(|to| same(&to, exe)) {
                let _ = std::fs::remove_file(link);
            }
        }
    });
    for folder in [FOLDERID_CommonPrograms, FOLDERID_Programs].iter().filter_map(known_folder) {
        let _ = std::fs::remove_file(folder.join("Yeager\\Uninstall Yeager.lnk"));
        // Only when nothing else is in it.
        let _ = std::fs::remove_dir(folder.join("Yeager"));
    }
}

/// Writes a shortcut to `target`, with an icon if one is given.
fn shortcut(at: &Path, target: &Path, icon: Option<(&Path, i32)>) -> bool {
    let Some(shell) = Com::create(&ShellLink, &IID_SHELL_LINK) else { return false };
    let Some(file) = shell.query(&IID_PERSIST_FILE) else { return false };
    // SAFETY: as in `dress`.
    unsafe {
        let set_path: unsafe extern "system" fn(*mut c_void, *const u16) -> HRESULT = shell.method(20);
        let set_icon: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> HRESULT = shell.method(17);
        let save: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> HRESULT = file.method(6);
        set_path(shell.0, wide(target.as_os_str()).as_ptr()) >= 0
            && icon.is_none_or(|(from, index)| set_icon(shell.0, wide(from.as_os_str()).as_ptr(), index) >= 0)
            && save(file.0, wide(at.as_os_str()).as_ptr(), 1) >= 0
    }
}

/// What a shortcut opens.
fn target(link: &Path) -> Option<OsString> {
    let shell = Com::create(&ShellLink, &IID_SHELL_LINK)?;
    let file = shell.query(&IID_PERSIST_FILE)?;
    let mut buffer = [0u16; PATH_ROOM];
    // SAFETY: as in `dress`.
    unsafe {
        let load: unsafe extern "system" fn(*mut c_void, *const u16, u32) -> HRESULT = file.method(5);
        let get_path: unsafe extern "system" fn(*mut c_void, *mut u16, i32, *mut c_void, u32) -> HRESULT = shell.method(3);
        (load(file.0, wide(link.as_os_str()).as_ptr(), 0) >= 0 && get_path(shell.0, buffer.as_mut_ptr(), PATH_ROOM as i32, null_mut(), 0) >= 0)
            .then(|| text(&buffer))
    }
}

fn known_folder(id: &GUID) -> Option<PathBuf> {
    let mut path = null_mut();
    // SAFETY: Windows allocates a zero-terminated string, freed in either case.
    unsafe {
        let ok = SHGetKnownFolderPath(id, 0, null_mut(), &mut path) >= 0 && !path.is_null();
        let found = ok.then(|| {
            let len = (0..).take_while(|&i| *path.add(i) != 0).count();
            PathBuf::from(OsString::from_wide(std::slice::from_raw_parts(path, len)))
        });
        CoTaskMemFree(path as *const c_void);
        found
    }
}

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

fn text(buffer: &[u16]) -> OsString {
    OsString::from_wide(&buffer[..buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len())])
}

/// Points the shortcut at icon `id` of `exe`. Leaves it alone when it opens
/// something else, or when the person gave it an icon of their own. Returns
/// whether it was changed.
fn dress(link: &Path, exe: &Path, id: i32) -> bool {
    let Some(shell) = Com::create(&ShellLink, &IID_SHELL_LINK) else { return false };
    let Some(file) = shell.query(&IID_PERSIST_FILE) else { return false };
    let path = wide(link.as_os_str());
    // SAFETY: the methods are called by their place and signature in
    // shobjidl_core.h and objidl.h, with buffers of the length passed along.
    unsafe {
        let load: unsafe extern "system" fn(*mut c_void, *const u16, u32) -> HRESULT = file.method(5);
        if load(file.0, path.as_ptr(), STGM_READWRITE) < 0 {
            return false;
        }
        let mut buffer = [0u16; PATH_ROOM];
        let get_path: unsafe extern "system" fn(*mut c_void, *mut u16, i32, *mut c_void, u32) -> HRESULT = shell.method(3);
        if get_path(shell.0, buffer.as_mut_ptr(), PATH_ROOM as i32, null_mut(), 0) < 0 || !same(&text(&buffer), exe) {
            return false;
        }
        let mut now = 0;
        buffer.fill(0);
        let get_icon: unsafe extern "system" fn(*mut c_void, *mut u16, i32, *mut i32) -> HRESULT = shell.method(16);
        if get_icon(shell.0, buffer.as_mut_ptr(), PATH_ROOM as i32, &mut now) < 0 {
            return false;
        }
        let from = text(&buffer);
        if !from.is_empty() && !same(&from, exe) || !from.is_empty() && now == -id {
            return false;
        }
        let source = wide(exe.as_os_str());
        let set_icon: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> HRESULT = shell.method(17);
        let save: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> HRESULT = file.method(6);
        // A negative index names the icon by its number.
        if set_icon(shell.0, source.as_ptr(), -id) < 0 || save(file.0, path.as_ptr(), 1) < 0 {
            return false;
        }
        SHChangeNotify(SHCNE_UPDATEITEM as i32, SHCNF_PATHW, path.as_ptr().cast(), null());
    }
    true
}

fn same(a: &OsStr, b: &Path) -> bool {
    a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
}

/// IShellLinkW and IPersistFile. windows-sys has no COM interfaces, and these
/// few calls are not worth another crate.
const IID_SHELL_LINK: GUID = GUID::from_u128(0x000214f9_0000_0000_c000_000000000046);
const IID_PERSIST_FILE: GUID = GUID::from_u128(0x0000010b_0000_0000_c000_000000000046);

/// An interface pointer this holds one reference to.
struct Com(*mut c_void);

impl Com {
    fn create(class: &GUID, interface: &GUID) -> Option<Self> {
        let mut out = null_mut();
        // SAFETY: plain call; `out` is only used on success.
        let hr = unsafe { CoCreateInstance(class, null_mut(), CLSCTX_INPROC_SERVER, interface, &mut out) };
        (hr >= 0 && !out.is_null()).then_some(Self(out))
    }

    fn query(&self, interface: &GUID) -> Option<Self> {
        let mut out = null_mut();
        // SAFETY: QueryInterface is the first method of every interface.
        let hr = unsafe {
            let query: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT = self.method(0);
            query(self.0, interface, &mut out)
        };
        (hr >= 0 && !out.is_null()).then_some(Self(out))
    }

    /// The method at `index` of the vtable.
    ///
    /// # Safety
    /// `F` must be the signature of that method.
    unsafe fn method<F: Copy>(&self, index: usize) -> F {
        const { assert!(size_of::<F>() == size_of::<*const c_void>()) };
        // SAFETY: a COM pointer points at a pointer to its table of methods.
        unsafe { std::mem::transmute_copy(&*(*self.0.cast::<*const *const c_void>()).add(index)) }
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        // SAFETY: Release is the third method; this is our one reference.
        unsafe {
            let release: unsafe extern "system" fn(*mut c_void) -> u32 = self.method(2);
            release(self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shortcut_follows_the_look_and_others_are_left_alone() {
        assert!(unsafe { CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) } >= 0);
        let dir = std::env::temp_dir().join(format!("yeager-shortcuts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = std::env::current_exe().unwrap();
        let other = known_folder(&FOLDERID_Programs).unwrap();

        let ours = dir.join("Yeager.lnk");
        assert!(shortcut(&ours, &exe, None));
        assert!(dress(&ours, &exe, 11), "a plain shortcut gets the wing");
        assert!(!dress(&ours, &exe, 11), "and is not written again");
        assert!(dress(&ours, &exe, 1), "until the look changes");

        let own_icon = dir.join("own.lnk");
        assert!(shortcut(&own_icon, &exe, Some((Path::new("C:\\Windows\\explorer.exe"), 0))));
        assert!(!dress(&own_icon, &exe, 11), "an icon the person chose stays");

        let foreign = dir.join("foreign.lnk");
        assert!(shortcut(&foreign, &other, None));
        assert!(!dress(&foreign, &exe, 11), "a shortcut to something else stays");

        std::fs::remove_dir_all(&dir).unwrap();
        unsafe { CoUninitialize() };
    }

    #[test]
    fn every_look_has_an_icon_of_its_own() {
        let ids: std::collections::HashSet<i32> = (0..=crate::look::CINDER).map(icon_id).collect();
        assert_eq!(ids.len(), crate::look::CINDER as usize + 1);
        assert!(ids.contains(&1), "the release's icon is one of them");
    }
}
