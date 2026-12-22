//! Keeps Windows' own lookups on the local stub.
//!
//! Windows 11 asks the servers of an adapter that have DoH on before the ones
//! that do not, whatever their order. An adapter that lists the stub first
//! and an encrypted fallback after it (see [`crate::system`]) therefore never
//! asks the stub: no cache, no Split DNS, no ad blocking. A rule for every
//! name in Windows' Name Resolution Policy Table (NRPT) comes before the
//! adapters' servers and names the stub alone. Narrower rules, such as the
//! ones NetBird and Tailscale add for their own names, still win over it.
//!
//! With the rule in place a stub that is gone means no DNS at all, so it must
//! not outlive Yeager. The key is volatile, which a restart or a power cut
//! clears, and a second, windowless Yeager ([`guard`]) waits for the first
//! one to end, even by a crash, and removes the rule. Windows then uses the
//! encrypted servers on the adapters again.

use crate::detect::Adapter;
use std::net::IpAddr;
use std::sync::Mutex;

/// Command line of the process that runs [`guard`], followed by a process id.
pub const GUARD_ARG: &str = "--dns-guard";

/// Why Windows may ask other servers than the stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bypass {
    /// This connection (a VPN) has DNS servers of its own, which may know
    /// names nobody else does.
    Adapter(String),
    /// Another program or the organization has a rule for every name.
    Policy,
    /// Windows refused the rule.
    Failed,
}

static BYPASS: Mutex<Option<Bypass>> = Mutex::new(None);

/// Why Windows may not be asking the stub now, `None` if it is.
pub fn bypass() -> Option<Bypass> {
    BYPASS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn set_bypass(b: Option<Bypass>) {
    *BYPASS.lock().unwrap_or_else(|e| e.into_inner()) = b;
}

/// A connection that is up beside the ones Yeager set, with DNS servers of
/// its own. NetBird and Tailscale are left out: they add rules for their
/// names, and Split DNS knows them.
fn own_dns(adapters: &[Adapter]) -> Option<&Adapter> {
    adapters.iter().find(|a| {
        let desc = a.description.to_lowercase();
        let mesh = a.friendly_name == "Tailscale"
            || crate::detect::is_wt_name(&a.friendly_name)
            || desc.contains("netbird")
            || desc.contains("tailscale");
        let ours = a.has_gateway && !crate::detect::tier1_skip(a);
        a.up && !mesh && !ours && a.dns_servers.iter().any(|ip| is_real(*ip))
    })
}

/// Not loopback, and not one of the `fec0::` placeholders Windows lists when
/// nothing gave the adapter a server.
fn is_real(ip: IpAddr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfec0)
}

/// A rule of someone else's that keeps ours from working: one for every
/// name, or any in the policy store, which makes Windows skip the local one.
fn foreign(policy_rules: usize, local_names: &[String]) -> bool {
    policy_rules > 0 || local_names.iter().any(|n| n == ".")
}

fn hindrance(adapters: &[Adapter], policy_rules: usize, local_names: &[String]) -> Option<Bypass> {
    if foreign(policy_rules, local_names) {
        return Some(Bypass::Policy);
    }
    own_dns(adapters).map(|a| Bypass::Adapter(a.friendly_name.clone()))
}

/// Sets the rule for the stub at `local`, or takes it away while something
/// needs Windows to ask elsewhere too. Cheap to repeat.
pub(crate) fn keep(local: &[&str]) {
    if local.is_empty() {
        return remove();
    }
    let hindered = hindrance(&crate::detect::enumerate_adapters(), reg::policy_rules(), &reg::other_names());
    if hindered.is_some() {
        remove();
        return set_bypass(hindered);
    }
    let servers = local.join(";");
    let ok = reg::is_set(&servers) || (start_guard() && reg::set(&servers));
    if !ok {
        reg::remove();
    }
    set_bypass((!ok).then_some(Bypass::Failed));
}

/// Takes the rule away.
pub(crate) fn remove() {
    reg::remove();
    set_bypass(None);
}

/// Starts the process that removes the rule after this one, once.
#[cfg(windows)]
fn start_guard() -> bool {
    static RUNNING: Mutex<Option<std::process::Child>> = Mutex::new(None);
    let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
    if running.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None))) {
        return true;
    }
    let Ok(exe) = std::env::current_exe() else { return false };
    let started = common::process::hidden(&exe.to_string_lossy())
        .args([GUARD_ARG, &std::process::id().to_string()])
        .current_dir(std::env::temp_dir())
        .spawn();
    *running = started.inspect_err(|e| eprintln!("dns guard: {e}")).ok();
    running.is_some()
}

#[cfg(not(windows))]
fn start_guard() -> bool {
    true
}

/// Waits for process `pid` to end, then removes the rule it left behind.
/// One set by a newer Yeager, such as after an update, stays.
#[cfg(windows)]
pub fn guard(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{INFINITE, OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject};
    // SAFETY: the handle is checked and closed once.
    unsafe {
        let process = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if !process.is_null() {
            WaitForSingleObject(process, INFINITE);
            CloseHandle(process);
        }
    }
    if reg::owner() == Some(pid) {
        reg::remove();
    }
}

#[cfg(not(windows))]
pub fn guard(_pid: u32) {}

#[cfg(windows)]
mod reg {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::Registry::*;

    const LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
    const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
    const OURS: &str = "{7E1D6C52-0B1B-4C0E-9A55-3E1B0C6A9F10}";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    struct Key(HKEY);

    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: opened by this module and closed once.
            unsafe { RegCloseKey(self.0) };
        }
    }

    fn create(path: &str, options: u32) -> Option<Key> {
        let mut key: HKEY = null_mut();
        // SAFETY: the strings end in NUL and outlive the call.
        let status = unsafe {
            RegCreateKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, null(), options, KEY_WRITE, null(), &mut key, null_mut())
        };
        (status == 0).then_some(Key(key))
    }

    fn subkeys(path: &str) -> Vec<String> {
        let mut key: HKEY = null_mut();
        // SAFETY: as above; `key` is only used when the call succeeded.
        if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide(path).as_ptr(), 0, KEY_READ, &mut key) } != 0 {
            return Vec::new();
        }
        let key = Key(key);
        let mut names = Vec::new();
        loop {
            let mut buf = [0u16; 256];
            let mut len = buf.len() as u32;
            // SAFETY: `buf` holds `len` characters.
            let status = unsafe {
                RegEnumKeyExW(key.0, names.len() as u32, buf.as_mut_ptr(), &mut len, null(), null_mut(), null_mut(), null_mut())
            };
            if status != 0 {
                return names;
            }
            names.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
    }

    /// A value's bytes, of whatever type.
    fn value(path: &str, name: &str) -> Option<Vec<u8>> {
        let mut buf = vec![0u8; 8192];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` holds `len` bytes.
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                wide(path).as_ptr(),
                wide(name).as_ptr(),
                RRF_RT_ANY,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        buf.truncate(len as usize);
        (status == 0).then_some(buf)
    }

    fn strings(path: &str, name: &str) -> Vec<String> {
        let bytes = value(path, name).unwrap_or_default();
        let units: Vec<u16> = bytes.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
        units.split(|&u| u == 0).filter(|s| !s.is_empty()).map(String::from_utf16_lossy).collect()
    }

    fn ours() -> String {
        format!("{LOCAL}\\{OURS}")
    }

    /// How many rules the organization's policy has.
    pub fn policy_rules() -> usize {
        subkeys(POLICY).len()
    }

    /// The names other programs' rules are for.
    pub fn other_names() -> Vec<String> {
        subkeys(LOCAL)
            .iter()
            .filter(|k| !k.eq_ignore_ascii_case(OURS))
            .flat_map(|k| strings(&format!("{LOCAL}\\{k}"), "Name"))
            .collect()
    }

    /// The process that set the rule.
    pub fn owner() -> Option<u32> {
        let bytes = value(&ours(), "YeagerProcess")?;
        Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
    }

    pub fn is_set(servers: &str) -> bool {
        owner() == Some(std::process::id()) && strings(&ours(), "GenericDNSServers") == [servers]
    }

    pub fn set(servers: &str) -> bool {
        // The parent first, and not volatile: it would refuse the lasting
        // rules of other programs otherwise.
        if create(LOCAL, REG_OPTION_NON_VOLATILE).is_none() {
            return false;
        }
        remove();
        let Some(key) = create(&ours(), REG_OPTION_VOLATILE) else { return false };
        let bytes = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let put = |name: &str, kind: u32, data: Vec<u8>| {
            // SAFETY: `data` holds the length given.
            unsafe { RegSetValueExW(key.0, wide(name).as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) == 0 }
        };
        // The owner first: from here on the guard can clean up.
        let ok = put("YeagerProcess", REG_DWORD, std::process::id().to_le_bytes().to_vec())
            && put("Version", REG_DWORD, 2u32.to_le_bytes().to_vec())
            && put("Name", REG_MULTI_SZ, bytes(".\0\0"))
            && put("GenericDNSServers", REG_SZ, bytes(&format!("{servers}\0")))
            // Only GenericDNSServers is in use.
            && put("ConfigOptions", REG_DWORD, 8u32.to_le_bytes().to_vec());
        crate::system::flush_cache();
        ok
    }

    pub fn remove() {
        // SAFETY: the string ends in NUL and outlives the call.
        if unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, wide(&ours()).as_ptr()) } == 0 {
            crate::system::flush_cache();
        }
    }
}

#[cfg(not(windows))]
mod reg {
    pub fn policy_rules() -> usize {
        0
    }
    pub fn other_names() -> Vec<String> {
        Vec::new()
    }
    pub fn is_set(_servers: &str) -> bool {
        true
    }
    pub fn set(_servers: &str) -> bool {
        true
    }
    pub fn remove() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn adapter(name: &str, description: &str, has_gateway: bool, dns: &[&str]) -> Adapter {
        Adapter {
            guid: name.into(),
            friendly_name: name.into(),
            description: description.into(),
            up: true,
            has_gateway,
            dns_servers: dns.iter().map(|s| s.parse().unwrap()).collect(),
            gateways: Vec::new(),
            component_id: None,
            dns_suffix: String::new(),
        }
    }

    #[test]
    fn a_plain_pc_gets_the_rule() {
        let adapters = [
            adapter("Ethernet", "Realtek PCIe GbE", true, &["127.0.0.1", "1.1.1.1"]),
            adapter("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", false, &["fec0:0:0:ffff::1"]),
            adapter("wt0", "NetBird Tunnel", false, &["100.64.0.1"]),
            adapter("Tailscale", "Tailscale Tunnel", false, &["100.100.100.100"]),
        ];
        assert_eq!(hindrance(&adapters, 0, &[".ts.net".into()]), None);
    }

    #[test]
    fn a_vpn_with_its_own_servers_keeps_them() {
        for has_gateway in [false, true] {
            let mut vpn = adapter("Work", "OpenVPN Data Channel Offload", has_gateway, &["10.8.0.1"]);
            assert_eq!(hindrance(std::slice::from_ref(&vpn), 0, &[]), Some(Bypass::Adapter("Work".into())));
            vpn.up = false;
            assert_eq!(hindrance(&[vpn], 0, &[]), None);
        }
    }

    #[test]
    fn rules_of_others_come_first() {
        assert_eq!(hindrance(&[], 1, &[]), Some(Bypass::Policy));
        assert_eq!(hindrance(&[], 0, &[".".into()]), Some(Bypass::Policy));
        assert_eq!(hindrance(&[], 0, &[".corp.example".into()]), None);
    }
}
