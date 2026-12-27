//! Apps that skip the engine. A packet does not say which program sent it, so
//! Windows' table of TCP connections is asked by the packet's ports, and only
//! while there is an app to skip.

use crate::packet::ParsedPacket;

/// The programs with an open HTTPS connection, such as "Discord.exe", by name.
/// Leaves out Windows' own services and this program.
pub fn online() -> Vec<String> {
    let own = std::process::id();
    let mut names: Vec<String> = table::connections()
        .into_iter()
        .filter(|c| c.remote_port == 443 && c.pid != own && c.pid > 4)
        .map(|c| c.pid)
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .filter_map(table::program)
        .filter(|name| !name.eq_ignore_ascii_case("svchost.exe"))
        .collect();
    names.sort_by_key(|name| name.to_lowercase());
    names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
    names
}

/// Whether one of `skipped` (lower case, such as "discord.exe") sent `parsed`.
pub(crate) fn sent_by(skipped: &[String], parsed: &ParsedPacket) -> bool {
    if skipped.is_empty() {
        return false;
    }
    table::owner(parsed).and_then(table::program).is_some_and(|name| listed(skipped, &name))
}

fn listed(skipped: &[String], name: &str) -> bool {
    let name = name.to_lowercase();
    skipped.contains(&name)
}

/// What the user typed or picked as the name of a program: the last part of a
/// path, with `.exe`. `None` when that is no file name.
pub fn normalize_app(text: &str) -> Option<String> {
    let name = text.trim().trim_matches('"').rsplit(['\\', '/']).next()?.trim().to_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    let fits = !stem.is_empty() && stem.len() <= 200 && !stem.chars().any(|c| c.is_control() || r#"<>:"|?*"#.contains(c)) && stem.trim_matches('.') != "";
    fits.then(|| format!("{stem}.exe"))
}

struct Connection {
    remote_port: u16,
    pid: u32,
}

#[cfg(windows)]
mod table {
    use super::{Connection, ParsedPacket};
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

    /// The rows of Windows' table for one family. Both tables are a count
    /// followed by their rows, all of 4-byte fields.
    fn rows<Row: Copy>(family: u16) -> Vec<Row> {
        const { assert!(std::mem::align_of::<Row>() == 4) };
        let mut buf: Vec<u32> = vec![0; 8 * 1024];
        // It may grow between two calls.
        for _ in 0..4 {
            let mut size = (buf.len() * 4) as u32;
            let status = unsafe {
                GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, family as u32, TCP_TABLE_OWNER_PID_CONNECTIONS, 0)
            };
            match status {
                NO_ERROR => {
                    let room = (buf.len() - 1) * 4 / std::mem::size_of::<Row>();
                    let count = (buf[0] as usize).min(room);
                    return unsafe { std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<Row>(), count) }.to_vec();
                }
                ERROR_INSUFFICIENT_BUFFER => buf.resize(size as usize / 4 + 1024, 0),
                _ => break,
            }
        }
        Vec::new()
    }

    /// Windows keeps a port in network order in the low half of a number.
    fn port(raw: u32) -> u16 {
        u16::from_be(raw as u16)
    }

    pub fn connections() -> Vec<Connection> {
        let v4 = rows::<MIB_TCPROW_OWNER_PID>(AF_INET);
        let v6 = rows::<MIB_TCP6ROW_OWNER_PID>(AF_INET6);
        v4.iter()
            .map(|r| Connection { remote_port: port(r.dwRemotePort), pid: r.dwOwningPid })
            .chain(v6.iter().map(|r| Connection { remote_port: port(r.dwRemotePort), pid: r.dwOwningPid }))
            .collect()
    }

    /// The process with the connection `p` belongs to.
    pub fn owner(p: &ParsedPacket) -> Option<u32> {
        if p.ip_version == 4 {
            let to = u32::from_ne_bytes([p.dst_ip[12], p.dst_ip[13], p.dst_ip[14], p.dst_ip[15]]);
            let found = rows::<MIB_TCPROW_OWNER_PID>(AF_INET)
                .into_iter()
                .find(|r| port(r.dwLocalPort) == p.src_port && port(r.dwRemotePort) == p.dst_port && r.dwRemoteAddr == to);
            if let Some(r) = found {
                return Some(r.dwOwningPid);
            }
        }
        // A socket for both families has its IPv4 peers in this table too, in
        // the mapped form `dst_ip` is in.
        rows::<MIB_TCP6ROW_OWNER_PID>(AF_INET6)
            .into_iter()
            .find(|r| port(r.dwLocalPort) == p.src_port && port(r.dwRemotePort) == p.dst_port && r.ucRemoteAddr == p.dst_ip)
            .map(|r| r.dwOwningPid)
    }

    /// The file name of a running program.
    pub fn program(pid: u32) -> Option<String> {
        let mut path = [0u16; 1024];
        let mut len = path.len() as u32;
        let ok = unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return None;
            }
            let ok = QueryFullProcessImageNameW(process, 0, path.as_mut_ptr(), &mut len);
            CloseHandle(process);
            ok
        };
        let path = (ok != 0).then(|| String::from_utf16_lossy(&path[..len as usize]))?;
        path.rsplit('\\').next().filter(|name| !name.is_empty()).map(str::to_string)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::packet::ParsedPacket;

        #[test]
        fn finds_the_program_behind_a_connection() {
            for at in ["127.0.0.1:0", "[::1]:0"] {
                let listener = std::net::TcpListener::bind(at).unwrap();
                let to = listener.local_addr().unwrap();
                let sock = std::net::TcpStream::connect(to).unwrap();
                let packet = packet(sock.local_addr().unwrap(), to);
                let parsed = ParsedPacket::parse(&packet).unwrap();
                assert_eq!(owner(&parsed), Some(std::process::id()));
            }
            let own = std::env::current_exe().unwrap();
            assert_eq!(program(std::process::id()).as_deref(), own.file_name().and_then(|n| n.to_str()));
        }

        fn packet(from: std::net::SocketAddr, to: std::net::SocketAddr) -> Vec<u8> {
            let mut p = match (from.ip(), to.ip()) {
                (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => {
                    let mut p = vec![0x45, 0, 0, 41, 0, 0, 0, 0, 64, 6, 0, 0];
                    p.extend(a.octets());
                    p.extend(b.octets());
                    p
                }
                (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
                    let mut p = vec![0x60, 0, 0, 0, 0, 21, 6, 64];
                    p.extend(a.octets());
                    p.extend(b.octets());
                    p
                }
                _ => unreachable!(),
            };
            p.extend(from.port().to_be_bytes());
            p.extend(to.port().to_be_bytes());
            p.extend([0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0, b'x']);
            p
        }
    }
}

/// Elsewhere there is no engine to skip.
#[cfg(not(windows))]
mod table {
    use super::{Connection, ParsedPacket};

    pub fn connections() -> Vec<Connection> {
        Vec::new()
    }

    pub fn owner(_: &ParsedPacket) -> Option<u32> {
        None
    }

    pub fn program(_: u32) -> Option<String> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_a_name_or_a_path() {
        for text in ["Discord", " discord.EXE ", r"C:\Program Files\Discord\Discord.exe", "\"C:/x/discord.exe\""] {
            assert_eq!(normalize_app(text).as_deref(), Some("discord.exe"));
        }
        assert_eq!(normalize_app("Riot Client.exe").as_deref(), Some("riot client.exe"));
        assert_eq!(normalize_app("a.b").as_deref(), Some("a.b.exe"));
        for text in ["", "  ", ".exe", "a*b", r"C:\", "..", "what?"] {
            assert_eq!(normalize_app(text), None, "{text}");
        }
    }

    #[test]
    fn the_case_of_a_name_does_not_matter() {
        assert!(listed(&["discord.exe".into()], "Discord.exe"));
        assert!(!listed(&["discord.exe".into()], "Discord Canary.exe"));
    }
}
