use std::path::Path;
#[cfg(windows)]
use windows_sys::Win32::Foundation::HMODULE;
#[cfg(windows)]
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

pub const INVALID_HANDLE_VALUE: usize = usize::MAX;

/// Win32 error codes Levi reacts to.
pub const ERROR_INVALID_HANDLE: u32 = 6;
pub const ERROR_NO_DATA: u32 = 232;
pub const ERROR_OPERATION_ABORTED: u32 = 995;

/// Last Win32 error of the calling thread (always 0 on non-Windows builds,
/// which only exist so the pure logic can be unit-tested on any host).
#[inline]
pub fn last_error() -> u32 {
    #[cfg(windows)]
    unsafe {
        windows_sys::Win32::Foundation::GetLastError()
    }
    #[cfg(not(windows))]
    {
        0
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct SafeHandle(pub usize);

impl SafeHandle {
    pub fn null() -> Self {
        Self(0)
    }

    pub fn is_invalid(self) -> bool {
        self.0 == 0 || self.0 == INVALID_HANDLE_VALUE
    }

    pub fn as_raw(self) -> *mut std::ffi::c_void {
        self.0 as *mut std::ffi::c_void
    }

    pub fn from_raw(raw: *mut std::ffi::c_void) -> Self {
        Self(raw as usize)
    }
}

pub const WINDIVERT_LAYER_NETWORK: u32 = 0;
pub const WINDIVERT_FLAG_SNIFF: u64 = 1;
pub const WINDIVERT_FLAG_DROP: u64 = 2;

pub const WINDIVERT_PARAM_QUEUE_LENGTH: u32 = 0;
pub const WINDIVERT_PARAM_QUEUE_TIME: u32 = 1;
pub const WINDIVERT_PARAM_QUEUE_SIZE: u32 = 2;

/// `WINDIVERT_SHUTDOWN` values (WinDivert 2.x).
pub const WINDIVERT_SHUTDOWN_RECV: u32 = 0x1;
pub const WINDIVERT_SHUTDOWN_SEND: u32 = 0x2;
pub const WINDIVERT_SHUTDOWN_BOTH: u32 = 0x3;

/// WinDivert 2.2 Address Structure (80 bytes total).
/// Must match `WINDIVERT_ADDRESS` in WinDivert 2.2 `windivert.h`.
#[repr(C)]
#[derive(Debug, Copy, Clone)]
pub struct WinDivertAddress {
    pub timestamp: i64,      // 0..8 (8 bytes)
    pub bitfields: u32,      // 8..12 (4 bytes): Layer (8), Event (8), Flags (16)
    pub reserved2: u32,      // 12..16 (4 bytes)
    pub if_idx: u32,         // 16..20 (4 bytes, Network.IfIdx)
    pub sub_if_idx: u32,     // 20..24 (4 bytes, Network.SubIfIdx)
    pub reserved3: [u8; 56], // 24..80 (56 bytes, completes 64-byte union)
}

const _: () = assert!(std::mem::size_of::<WinDivertAddress>() == 80);

impl WinDivertAddress {
    #[inline]
    pub fn is_outbound(&self) -> bool {
        (self.bitfields & (1 << 17)) != 0
    }

    #[inline]
    pub fn set_outbound(&mut self, val: bool) {
        if val {
            self.bitfields |= 1 << 17;
        } else {
            self.bitfields &= !(1 << 17);
        }
    }

    #[inline]
    pub fn is_ipv6(&self) -> bool {
        (self.bitfields & (1 << 20)) != 0
    }

    #[inline]
    pub fn set_ipv6(&mut self, val: bool) {
        if val {
            self.bitfields |= 1 << 20;
        } else {
            self.bitfields &= !(1 << 20);
        }
    }

    #[inline]
    pub fn is_loopback(&self) -> bool {
        (self.bitfields & (1 << 18)) != 0
    }

    #[inline]
    pub fn is_impostor(&self) -> bool {
        (self.bitfields & (1 << 19)) != 0
    }

    #[inline]
    pub fn set_impostor(&mut self, val: bool) {
        if val {
            self.bitfields |= 1 << 19;
        } else {
            self.bitfields &= !(1 << 19);
        }
    }
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

type FnWinDivertOpen = unsafe extern "system" fn(
    filter: *const i8,
    layer: u32,
    priority: i16,
    flags: u64,
) -> *mut std::ffi::c_void;

type FnWinDivertRecv = unsafe extern "system" fn(
    handle: *mut std::ffi::c_void,
    packet: *mut u8,
    packet_len: u32,
    recv_len: *mut u32,
    addr: *mut WinDivertAddress,
) -> i32;

type FnWinDivertSend = unsafe extern "system" fn(
    handle: *mut std::ffi::c_void,
    packet: *const u8,
    packet_len: u32,
    send_len: *mut u32,
    addr: *const WinDivertAddress,
) -> i32;

type FnWinDivertClose = unsafe extern "system" fn(handle: *mut std::ffi::c_void) -> i32;

type FnWinDivertShutdown =
    unsafe extern "system" fn(handle: *mut std::ffi::c_void, how: u32) -> i32;

type FnWinDivertSetParam = unsafe extern "system" fn(
    handle: *mut std::ffi::c_void,
    param: u32,
    value: u64,
) -> i32;

type FnWinDivertHelperCalcChecksums = unsafe extern "system" fn(
    packet: *mut u8,
    packet_len: u32,
    addr: *mut WinDivertAddress,
    flags: u64,
) -> u32;

type FnWinDivertHelperCompileFilter = unsafe extern "system" fn(
    filter: *const i8,
    layer: u32,
    object: *mut i8,
    obj_len: u32,
    error_str: *mut *const i8,
    error_pos: *mut u32,
) -> i32;

#[cfg(not(windows))]
#[allow(clippy::upper_case_acronyms)]
type HMODULE = *mut std::ffi::c_void;

pub struct WinDivertApi {
    _module: HMODULE,
    pub open: FnWinDivertOpen,
    pub recv: FnWinDivertRecv,
    pub send: FnWinDivertSend,
    pub close: FnWinDivertClose,
    pub set_param: FnWinDivertSetParam,
    pub calc_checksums: FnWinDivertHelperCalcChecksums,
    /// `WinDivertShutdown` (WinDivert >= 2.0). Optional so an older DLL still
    /// loads; Levi then falls back to close-first teardown.
    pub shutdown: Option<FnWinDivertShutdown>,
    /// `WinDivertHelperCompileFilter`, used to validate a filter string
    /// before opening a handle so a syntax error gives a readable message.
    pub compile_filter: Option<FnWinDivertHelperCompileFilter>,
    /// Read-only, share-read handles on the verified driver files. Holding
    /// them prevents anyone from swapping WinDivert.dll / WinDivert64.sys
    /// between verification and use (the driver service is created lazily
    /// on the first `WinDivertOpen`).
    _locks: Vec<std::fs::File>,
}

unsafe impl Send for WinDivertApi {}
unsafe impl Sync for WinDivertApi {}

impl WinDivertApi {
    pub fn load(dll_path: &Path) -> Result<Self, String> {
        Self::load_with_locks(dll_path, Vec::new())
    }

    /// Like [`WinDivertApi::load`] but keeps `locks` (open handles on the
    /// verified driver files) alive for as long as the API is loaded.
    #[cfg(windows)]
    pub fn load_with_locks(dll_path: &Path, locks: Vec<std::fs::File>) -> Result<Self, String> {
        use std::os::windows::ffi::OsStrExt;

        let wide: Vec<u16> = dll_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        let hmod = unsafe { LoadLibraryW(wide.as_ptr()) };
        if hmod.is_null() {
            return Err(format!(
                "Failed to load WinDivert.dll at {:?} (error {})",
                dll_path,
                last_error()
            ));
        }

        unsafe {
            let open_sym = GetProcAddress(hmod, c"WinDivertOpen".as_ptr().cast());
            let recv_sym = GetProcAddress(hmod, c"WinDivertRecv".as_ptr().cast());
            let send_sym = GetProcAddress(hmod, c"WinDivertSend".as_ptr().cast());
            let close_sym = GetProcAddress(hmod, c"WinDivertClose".as_ptr().cast());
            let set_param_sym = GetProcAddress(hmod, c"WinDivertSetParam".as_ptr().cast());
            let calc_sym = GetProcAddress(hmod, c"WinDivertHelperCalcChecksums".as_ptr().cast());
            let shutdown_sym = GetProcAddress(hmod, c"WinDivertShutdown".as_ptr().cast());
            let compile_sym =
                GetProcAddress(hmod, c"WinDivertHelperCompileFilter".as_ptr().cast());

            let (Some(open), Some(recv), Some(send), Some(close), Some(set_param), Some(calc)) =
                (open_sym, recv_sym, send_sym, close_sym, set_param_sym, calc_sym)
            else {
                return Err("Failed to resolve WinDivert function symbols".into());
            };

            Ok(Self {
                _module: hmod,
                open: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    FnWinDivertOpen,
                >(open),
                recv: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    FnWinDivertRecv,
                >(recv),
                send: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    FnWinDivertSend,
                >(send),
                close: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    FnWinDivertClose,
                >(close),
                set_param: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    FnWinDivertSetParam,
                >(set_param),
                calc_checksums: std::mem::transmute::<
                    unsafe extern "system" fn() -> isize,
                    FnWinDivertHelperCalcChecksums,
                >(calc),
                shutdown: shutdown_sym.map(|f| {
                    std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        FnWinDivertShutdown,
                    >(f)
                }),
                compile_filter: compile_sym.map(|f| {
                    std::mem::transmute::<
                        unsafe extern "system" fn() -> isize,
                        FnWinDivertHelperCompileFilter,
                    >(f)
                }),
                _locks: locks,
            })
        }
    }

    /// Non-Windows builds exist only for unit tests of the pure logic.
    #[cfg(not(windows))]
    pub fn load_with_locks(dll_path: &Path, _locks: Vec<std::fs::File>) -> Result<Self, String> {
        Err(format!(
            "WinDivert is only available on Windows (requested {:?})",
            dll_path
        ))
    }

    /// Validates `filter` with `WinDivertHelperCompileFilter`. Returns
    /// `Ok(())` when the helper is unavailable (older DLL).
    pub fn check_filter(&self, filter: &std::ffi::CStr, layer: u32) -> Result<(), String> {
        let Some(compile) = self.compile_filter else {
            return Ok(());
        };
        let mut err_str: *const i8 = std::ptr::null();
        let mut err_pos: u32 = 0;
        let ok = unsafe {
            compile(
                filter.as_ptr(),
                layer,
                std::ptr::null_mut(),
                0,
                &mut err_str,
                &mut err_pos,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let msg = if err_str.is_null() {
            "unknown error".to_string()
        } else {
            unsafe { std::ffi::CStr::from_ptr(err_str) }
                .to_string_lossy()
                .into_owned()
        };
        Err(format!("Invalid WinDivert filter at {}: {}", err_pos, msg))
    }
}
