//! "This site won't open": walks the steps a browser takes to reach a site
//! (name, connection, TLS, first answer) and tells where it stops. It goes
//! through Windows' resolver and, for TLS, through the engine if that is on,
//! so it meets the same obstacles a browser would.

use crate::probe::tls_config;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);
/// Addresses tried before giving up.
const MAX_ADDRS: usize = 3;

/// Where the way to a site ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The name has no address, or the DNS did not answer.
    NoAddress,
    /// The DNS answers with a null address: a filter is blocking the name.
    Nulled,
    /// An address, but nothing accepts a connection there.
    NoConnection,
    /// Connected, then cut or silent before the site could answer.
    Cut,
    /// The certificate is not valid for the site.
    BadCertificate,
    /// The site answered with this HTTP status; 0 if it answered without one.
    Answered(u16),
}

/// Tries to open `https://{host}/`. Blocks for up to about 25 seconds.
pub fn check(host: &str) -> Outcome {
    let Ok(found) = (host, 443).to_socket_addrs() else {
        return Outcome::NoAddress;
    };
    let addrs = match usable(found.collect()) {
        Ok(addrs) => addrs,
        Err(outcome) => return outcome,
    };
    let Some(sock) = addrs.iter().find_map(|a| TcpStream::connect_timeout(a, TIMEOUT).ok()) else {
        return Outcome::NoConnection;
    };
    talk(host, sock)
}

/// The addresses worth trying, IPv4 first, or what their absence means.
fn usable(found: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, Outcome> {
    if found.is_empty() {
        return Err(Outcome::NoAddress);
    }
    let mut addrs: Vec<SocketAddr> = found.into_iter().filter(|a| !a.ip().is_unspecified()).collect();
    if addrs.is_empty() {
        return Err(Outcome::Nulled);
    }
    addrs.sort_by_key(|a| a.is_ipv6());
    addrs.truncate(MAX_ADDRS);
    Ok(addrs)
}

fn talk(host: &str, mut sock: TcpStream) -> Outcome {
    let (Ok(config), Ok(name)) = (tls_config(), rustls::pki_types::ServerName::try_from(host.to_string())) else {
        return Outcome::NoAddress;
    };
    let _ = sock.set_read_timeout(Some(TIMEOUT));
    let _ = sock.set_write_timeout(Some(TIMEOUT));
    let Ok(mut conn) = rustls::ClientConnection::new(Arc::new(config), name) else {
        return Outcome::Cut;
    };
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    if let Err(e) = tls.write_all(request.as_bytes()).and_then(|_| tls.flush()) {
        return failure(&e);
    }
    let mut head = [0u8; 64];
    match tls.read(&mut head) {
        Ok(n) => Outcome::Answered(status(&head[..n])),
        Err(e) => failure(&e),
    }
}

fn failure(e: &std::io::Error) -> Outcome {
    if e.kind() == ErrorKind::InvalidData {
        match e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
            Some(rustls::Error::InvalidCertificate(_)) => return Outcome::BadCertificate,
            // The server refused in proper TLS: it was reached.
            Some(rustls::Error::AlertReceived(_)) => return Outcome::Answered(0),
            _ => {}
        }
    }
    Outcome::Cut
}

fn status(head: &[u8]) -> u16 {
    String::from_utf8_lossy(head)
        .strip_prefix("HTTP/")
        .and_then(|t| t.split_whitespace().nth(1)?.parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        SocketAddr::new(s.parse().unwrap(), 443)
    }

    #[test]
    fn null_addresses_mean_a_filter() {
        assert_eq!(usable(vec![]), Err(Outcome::NoAddress));
        assert_eq!(usable(vec![addr("0.0.0.0"), addr("::")]), Err(Outcome::Nulled));
        assert_eq!(usable(vec![addr("2001:db8::1"), addr("192.0.2.1")]).unwrap()[0], addr("192.0.2.1"));
    }

    #[test]
    fn reads_the_status_line() {
        assert_eq!(status(b"HTTP/1.1 403 Forbidden\r\n"), 403);
        assert_eq!(status(b"garbage"), 0);
    }

    #[test]
    fn a_connection_closed_early_is_a_cut() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || drop(listener.accept()));
        let sock = TcpStream::connect(at).unwrap();
        assert_eq!(talk("site.example", sock), Outcome::Cut);
        server.join().unwrap();
    }
}
