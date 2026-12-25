//! Wi-Fi that wants a sign-in first (hotels, cafes, airports). Until then it
//! answers every plain web request with its own page and drops the rest, so
//! encrypted DNS cannot work and the sign-in page has no name to be found by.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// The real server answered.
    Open,
    /// Somebody else answered in its place.
    SignIn,
    /// Nobody did.
    Offline,
}

/// A well-known web server by its address, so no name has to be looked up. It
/// sends plain requests on to its own https address, and only it does.
const SERVER: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const TIMEOUT: Duration = Duration::from_secs(4);

/// Asks once, blocking for up to about eight seconds. Nothing is sent but the
/// request for the front page.
pub fn check() -> Access {
    ask(SocketAddr::from((SERVER, 80))).map_or(Access::Offline, |head| judge(&head))
}

fn ask(server: SocketAddr) -> std::io::Result<String> {
    let mut stream = TcpStream::connect_timeout(&server, TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.write_all(format!("GET / HTTP/1.1\r\nHost: {SERVER}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n").as_bytes())?;
    let (mut head, mut buf) = (Vec::new(), [0u8; 1024]);
    let until = Instant::now() + TIMEOUT;
    while head.len() < 16 * 1024 && Instant::now() < until && !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => head.extend_from_slice(&buf[..n]),
            // What came so far is enough to judge by.
            Err(_) if !head.is_empty() => break,
            Err(e) => return Err(e),
        }
    }
    Ok(String::from_utf8_lossy(&head).into_owned())
}

/// Who wrote this answer.
fn judge(head: &str) -> Access {
    let mut lines = head.lines();
    let Some(status) = lines.next().filter(|l| l.starts_with("HTTP/1.")).and_then(|l| l.split_whitespace().nth(1)?.parse::<u16>().ok()) else {
        return Access::Offline;
    };
    let to = lines
        .take_while(|l| !l.is_empty())
        .find_map(|l| l.split_once(':').filter(|(name, _)| name.eq_ignore_ascii_case("location")))
        .map(|(_, to)| to.trim());
    let own = format!("https://{SERVER}");
    match (status, to) {
        (300..=399, Some(to)) if to.strip_prefix(&own).is_some_and(|rest| rest.is_empty() || rest.starts_with('/')) => Access::Open,
        // A server in trouble is not a sign-in page.
        (500..=510, _) => Access::Offline,
        _ => Access::SignIn,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_the_real_server_from_a_sign_in_page() {
        let real = "HTTP/1.1 301 Moved Permanently\r\nServer: cloudflare\r\nLocation: https://1.1.1.1/\r\n\r\n";
        assert_eq!(judge(real), Access::Open);
        assert_eq!(judge("HTTP/1.1 302 Found\r\nlocation: http://login.hotel.example/?to=https://1.1.1.1/\r\n\r\n"), Access::SignIn);
        assert_eq!(judge("HTTP/1.1 302 Found\r\nLocation: https://1.1.1.1.hotel.example/\r\n\r\n"), Access::SignIn);
        assert_eq!(judge("HTTP/1.0 200 OK\r\n\r\n<html>"), Access::SignIn);
        assert_eq!(judge("HTTP/1.1 511 Network Authentication Required\r\n\r\n"), Access::SignIn);
        assert_eq!(judge("HTTP/1.1 502 Bad Gateway\r\n\r\n"), Access::Offline);
        assert_eq!(judge(""), Access::Offline);
        assert_eq!(judge("SSH-2.0-x\r\n"), Access::Offline);
    }

    #[test]
    fn reads_what_a_gateway_answers() {
        let gateway = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = gateway.local_addr().unwrap();
        let served = std::thread::spawn(move || {
            let (mut s, _) = gateway.accept().unwrap();
            let mut asked = [0u8; 512];
            let n = s.read(&mut asked).unwrap();
            s.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1/login\r\n\r\n").unwrap();
            String::from_utf8_lossy(&asked[..n]).into_owned()
        });
        assert_eq!(judge(&ask(at).unwrap()), Access::SignIn);
        assert!(served.join().unwrap().starts_with("GET / HTTP/1.1\r\nHost: 1.1.1.1\r\n"));
        assert!(ask(at).is_err());
    }
}
