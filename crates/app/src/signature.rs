//! Whether an exe carries Yeager's own Authenticode signature.
//!
//! The certificate signs itself, so Windows calls it untrusted on PCs that do
//! not know it. What counts here is that the file is unchanged since it was
//! signed and that the signer is the very certificate in this exe.

use std::path::Path;

/// A new certificate has to be added here a release before the first one it
/// signs, or the versions in between refuse the update.
const CERTIFICATES: [&[u8]; 1] = [include_bytes!("../../../docs/signing/Yeager-codesign.cer")];

/// `Err` holds what Windows answered, 0 when the signer is someone else.
#[cfg(windows)]
pub fn check(file: &Path) -> Result<(), i32> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CERT_E_CHAINING, CERT_E_EXPIRED, CERT_E_UNTRUSTEDROOT, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::WinTrust::*;

    let path: Vec<u16> = file.as_os_str().encode_wide().chain([0]).collect();
    let mut target = WINTRUST_FILE_INFO { cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: path.as_ptr(), ..Default::default() };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut target },
        dwStateAction: WTD_STATEACTION_VERIFY,
        // Nothing is asked of the network.
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: the structures are sized as they say and outlive both calls;
    // every pointer Windows hands back is checked and read before the state
    // that owns it is closed.
    unsafe {
        let window = INVALID_HANDLE_VALUE as _;
        let status = WinVerifyTrust(window, &mut action, &mut data as *mut _ as *mut _);
        // Only the certificate may be in doubt, never the file.
        let unchanged = [0, CERT_E_UNTRUSTEDROOT, CERT_E_CHAINING, CERT_E_EXPIRED].contains(&status);
        let mut ours = false;
        let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        if unchanged && !provider.is_null() {
            let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
            if !signer.is_null() && (*signer).csCertChain > 0 && !(*signer).pasCertChain.is_null() {
                let certificate = (*(*signer).pasCertChain).pCert;
                if !certificate.is_null() {
                    let encoded = std::slice::from_raw_parts((*certificate).pbCertEncoded, (*certificate).cbCertEncoded as usize);
                    ours = CERTIFICATES.contains(&encoded);
                }
            }
        }
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(window, &mut action, &mut data as *mut _ as *mut _);
        if ours { Ok(()) } else { Err(if unchanged { 0 } else { status }) }
    }
}

/// Off Windows nothing is ever installed.
#[cfg(not(windows))]
pub fn check(_file: &Path) -> Result<(), i32> {
    let _ = CERTIFICATES;
    Err(0)
}
