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
//! NetBird and Tailscale can have a rule for every name too, when their
//! network sets a DNS server for all of it. Two such rules do not work side by
//! side, so Yeager then adds one for each top-level domain (`.com`, `.net`)
//! instead: narrower than theirs, wider than the ones for their own names.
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
    /// The organization, or a program other than NetBird and Tailscale, has a
    /// rule for every name.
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
        let ours = a.has_gateway && !crate::detect::tier1_skip(a);
        a.up && !is_mesh_adapter(a) && !ours && a.dns_servers.iter().any(|ip| is_real(*ip))
    })
}

fn is_mesh_adapter(a: &Adapter) -> bool {
    let desc = a.description.to_lowercase();
    a.friendly_name == "Tailscale"
        || crate::detect::is_wt_name(&a.friendly_name)
        || desc.contains("netbird")
        || desc.contains("tailscale")
}

/// Not loopback, and not one of the `fec0::` placeholders Windows lists when
/// nothing gave the adapter a server.
pub(crate) fn is_real(ip: IpAddr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfec0)
}

/// Another program's rule: its key in the registry, the names it is for and
/// the servers it gives them.
#[derive(Debug, Clone, Default)]
struct Rule {
    key: String,
    names: Vec<String>,
    servers: String,
}

impl Rule {
    fn for_every_name(&self) -> bool {
        self.names.iter().any(|n| n == ".")
    }

    /// NetBird or Tailscale set it. NetBird names its rules; the servers tell
    /// for Tailscale, whose rules have random names. The address alone is not
    /// enough for NetBird, whose network can use any private range.
    fn is_mesh(&self, adapters: &[Adapter]) -> bool {
        let mut servers = self.servers.split([';', ',', ' ']).filter(|s| !s.is_empty()).peekable();
        let of_mesh = |ip: IpAddr| {
            let in_range = match ip {
                IpAddr::V4(ip) => ip.octets()[0] == 100 && ip.octets()[1] & 0xc0 == 64,
                IpAddr::V6(ip) => ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
            };
            in_range || adapters.iter().any(|a| a.up && is_mesh_adapter(a) && a.dns_servers.contains(&ip))
        };
        servers.peek().is_some()
            && (crate::detect::is_netbird_rule(&self.key) || servers.all(|s| s.parse().is_ok_and(of_mesh)))
    }
}

/// Which names Yeager's rules are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    Everything,
    /// Every top-level domain by name, next to a mesh's rule for everything.
    TopLevel,
}

/// The names of each rule. Windows allows a rule many names, but not all of
/// the top-level domains; 50 is what Tailscale puts in one.
fn rules(scope: Scope) -> Vec<Vec<String>> {
    match scope {
        Scope::Everything => vec![vec![".".into()]],
        Scope::TopLevel => {
            let all: Vec<String> = include_str!("../data/tlds.txt")
                .lines()
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(|l| format!(".{l}"))
                .collect();
            all.chunks(50).map(<[String]>::to_vec).collect()
        }
    }
}

/// What Yeager can set here, or why nothing. Any rule in the policy store
/// makes Windows skip the local ones.
fn plan(adapters: &[Adapter], policy_rules: usize, others: &[Rule]) -> Result<Scope, Bypass> {
    let mut everything = others.iter().filter(|r| r.for_every_name()).peekable();
    let scope = if everything.peek().is_some() { Scope::TopLevel } else { Scope::Everything };
    if policy_rules > 0 || !everything.all(|r| r.is_mesh(adapters)) {
        return Err(Bypass::Policy);
    }
    match own_dns(adapters) {
        Some(a) => Err(Bypass::Adapter(a.friendly_name.clone())),
        None => Ok(scope),
    }
}

/// Sets the rules for the stub at `local`, or takes them away while something
/// needs Windows to ask elsewhere too. Cheap to repeat.
pub(crate) fn keep(local: &[&str]) {
    if local.is_empty() {
        return remove();
    }
    let scope = match plan(&crate::detect::enumerate_adapters(), reg::policy_rules(), &reg::others()) {
        Ok(scope) => scope,
        Err(bypass) => {
            remove();
            return set_bypass(Some(bypass));
        }
    };
    let servers = local.join(";");
    let rules = rules(scope);
    let ok = reg::is_set(&rules, &servers) || (start_guard() && reg::set(&rules, &servers));
    if !ok {
        reg::remove();
    }
    set_bypass((!ok).then_some(Bypass::Failed));
}

/// Takes the rules away.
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
    use super::Rule;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::Registry::*;

    const LOCAL: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
    const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
    /// Start of the key names of Yeager's rules; four hex digits follow.
    const OURS: &str = "{7E1D6C52-0B1B-4C0E-9A55-3E1B0C6A";
    const FIRST: usize = 0x9F10;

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

    /// Path of Yeager's rule number `i`.
    fn ours(i: usize) -> String {
        format!("{LOCAL}\\{OURS}{:04X}}}", FIRST + i)
    }

    fn is_ours(key: &str) -> bool {
        key.get(..OURS.len()).is_some_and(|k| k.eq_ignore_ascii_case(OURS))
    }

    /// How many rules the organization's policy has.
    pub fn policy_rules() -> usize {
        subkeys(POLICY).len()
    }

    /// The rules of other programs.
    pub fn others() -> Vec<Rule> {
        subkeys(LOCAL)
            .iter()
            .filter(|k| !is_ours(k))
            .map(|k| {
                let path = format!("{LOCAL}\\{k}");
                Rule { key: k.clone(), names: strings(&path, "Name"), servers: strings(&path, "GenericDNSServers").join(";") }
            })
            .collect()
    }

    /// The process that set the rules.
    pub fn owner() -> Option<u32> {
        let bytes = value(&ours(0), "YeagerProcess")?;
        Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
    }

    pub fn is_set(rules: &[Vec<String>], servers: &str) -> bool {
        owner() == Some(std::process::id())
            && subkeys(LOCAL).iter().filter(|k| is_ours(k)).count() == rules.len()
            && rules
                .iter()
                .enumerate()
                .all(|(i, names)| strings(&ours(i), "Name") == *names && strings(&ours(i), "GenericDNSServers") == [servers])
    }

    pub fn set(rules: &[Vec<String>], servers: &str) -> bool {
        // The parent first, and not volatile: it would refuse the lasting
        // rules of other programs otherwise.
        if create(LOCAL, REG_OPTION_NON_VOLATILE).is_none() {
            return false;
        }
        remove();
        let ok = rules.iter().enumerate().all(|(i, names)| set_one(&ours(i), names, servers));
        crate::system::flush_cache();
        ok
    }

    fn set_one(path: &str, names: &[String], servers: &str) -> bool {
        let Some(key) = create(path, REG_OPTION_VOLATILE) else { return false };
        let bytes = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        let put = |name: &str, kind: u32, data: Vec<u8>| {
            // SAFETY: `data` holds the length given.
            unsafe { RegSetValueExW(key.0, wide(name).as_ptr(), 0, kind, data.as_ptr(), data.len() as u32) == 0 }
        };
        // The owner first: from here on the guard can clean up.
        put("YeagerProcess", REG_DWORD, std::process::id().to_le_bytes().to_vec())
            && put("Version", REG_DWORD, 2u32.to_le_bytes().to_vec())
            && put("Name", REG_MULTI_SZ, bytes(&format!("{}\0\0", names.join("\0"))))
            && put("GenericDNSServers", REG_SZ, bytes(&format!("{servers}\0")))
            // Only GenericDNSServers is in use.
            && put("ConfigOptions", REG_DWORD, 8u32.to_le_bytes().to_vec())
    }

    pub fn remove() {
        let keys: Vec<String> = subkeys(LOCAL).into_iter().filter(|k| is_ours(k)).collect();
        for key in &keys {
            // SAFETY: the string ends in NUL and outlives the call.
            unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, wide(&format!("{LOCAL}\\{key}")).as_ptr()) };
        }
        if !keys.is_empty() {
            crate::system::flush_cache();
        }
    }
}

#[cfg(not(windows))]
mod reg {
    pub fn policy_rules() -> usize {
        0
    }
    pub fn others() -> Vec<super::Rule> {
        Vec::new()
    }
    pub fn is_set(_rules: &[Vec<String>], _servers: &str) -> bool {
        true
    }
    pub fn set(_rules: &[Vec<String>], _servers: &str) -> bool {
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

    fn rule(name: &str, servers: &str) -> Rule {
        Rule { key: "{0A1B2C3D-0000-4000-8000-000000000001}".into(), names: vec![name.into()], servers: servers.into() }
    }

    #[test]
    fn a_plain_pc_gets_one_rule() {
        let adapters = [
            adapter("Ethernet", "Realtek PCIe GbE", true, &["127.0.0.1", "1.1.1.1"]),
            adapter("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", false, &["fec0:0:0:ffff::1"]),
            adapter("wt0", "NetBird Tunnel", false, &["100.64.0.1"]),
            adapter("Tailscale", "Tailscale Tunnel", false, &["100.100.100.100"]),
        ];
        assert_eq!(plan(&adapters, 0, &[rule(".ts.net", "100.100.100.100")]), Ok(Scope::Everything));
        assert_eq!(rules(Scope::Everything), [["."]]);
    }

    #[test]
    fn a_vpn_with_its_own_servers_keeps_them() {
        for has_gateway in [false, true] {
            let mut vpn = adapter("Work", "OpenVPN Data Channel Offload", has_gateway, &["10.8.0.1"]);
            assert_eq!(plan(std::slice::from_ref(&vpn), 0, &[]), Err(Bypass::Adapter("Work".into())));
            vpn.up = false;
            assert_eq!(plan(&[vpn], 0, &[]), Ok(Scope::Everything));
        }
    }

    #[test]
    fn works_next_to_a_mesh_that_answers_every_name() {
        for servers in ["100.100.100.100;fd7a:115c:a1e0::53", "100.92.1.7"] {
            assert_eq!(plan(&[], 0, &[rule(".", servers), rule(".ts.net", servers)]), Ok(Scope::TopLevel));
        }
        let all = rules(Scope::TopLevel);
        assert!(all.iter().all(|r| (1..=50).contains(&r.len())));
        for name in [".com", ".vn", ".net", ".xn--p1ai"] {
            assert!(all.iter().flatten().any(|n| n == name), "{name}");
        }
        // Left to the mesh: names for its own machines, and reverse lookups.
        assert!(!all.iter().flatten().any(|n| n == "." || n == ".arpa" || n == ".lan" || n == ".internal"));
    }

    #[test]
    fn a_netbird_network_can_use_any_private_range() {
        let tailscale = rule(".", "100.100.100.100;fd7a:115c:a1e0::53");
        let mut netbird = Rule {
            key: "NetBird-Match-0".into(),
            names: [".corp.example", ".30.20.10.in-addr.arpa", "."].map(String::from).to_vec(),
            servers: "10.20.30.254".into(),
        };
        assert_eq!(plan(&[], 0, &[tailscale.clone(), netbird.clone()]), Ok(Scope::TopLevel));
        // Under another name, the server its connection lists tells.
        netbird.key = "{0A1B2C3D-0000-4000-8000-000000000002}".into();
        let mut wt0 = adapter("wt0", "WireGuard Tunnel", false, &["10.20.30.254"]);
        assert_eq!(plan(std::slice::from_ref(&wt0), 0, &[tailscale.clone(), netbird.clone()]), Ok(Scope::TopLevel));
        wt0.up = false;
        assert_eq!(plan(&[wt0], 0, &[tailscale, netbird]), Err(Bypass::Policy));
    }

    #[test]
    fn other_rules_for_every_name_come_first() {
        assert_eq!(plan(&[], 1, &[]), Err(Bypass::Policy));
        for servers in ["10.0.0.53", "100.100.100.100;10.0.0.53", "100.128.0.1", ""] {
            assert_eq!(plan(&[], 0, &[rule(".", servers)]), Err(Bypass::Policy), "{servers}");
        }
        assert_eq!(plan(&[], 0, &[rule(".corp.example", "10.0.0.53")]), Ok(Scope::Everything));
    }
}
