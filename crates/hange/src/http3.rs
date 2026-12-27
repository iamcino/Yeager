//! Whether a site can be reached over HTTP/3. Browsers move to it once a site
//! offers it; it runs over UDP, past the engine, and some networks and
//! firewalls drop it. "Site won't open?" asks here what a browser would meet.

use crate::upstream::tls_config;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, ConnectionError, Endpoint};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

/// Browsers give HTTP/3 far less before they go back to TCP.
const TIMEOUT: Duration = Duration::from_secs(4);
/// Addresses tried, all at once.
const MAX_ADDRS: usize = 3;

/// Opens an HTTP/3 connection to `host` and closes it again; nothing is asked
/// of the site. `None`: it could not be tried. Blocks for [`TIMEOUT`] at most,
/// after the lookup.
pub fn reaches(host: &str) -> Option<bool> {
    let mut addrs: Vec<SocketAddr> = (host, 443).to_socket_addrs().ok()?.filter(|a| !a.ip().is_unspecified()).collect();
    addrs.sort_by_key(|a| a.is_ipv6());
    addrs.truncate(MAX_ADDRS);
    if addrs.is_empty() {
        return None;
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().ok()?;
    runtime.block_on(any_answers(host, &addrs, client_config(tls_config().as_ref().clone())?))
}

fn client_config(mut tls: rustls::ClientConfig) -> Option<ClientConfig> {
    tls.alpn_protocols = vec![b"h3".to_vec()];
    Some(ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).ok()?)))
}

async fn any_answers(host: &str, addrs: &[SocketAddr], config: ClientConfig) -> Option<bool> {
    let tries = addrs.iter().map(|&addr| {
        let config = config.clone();
        Box::pin(async move {
            // No route over this family counts as not tried.
            let local: SocketAddr = if addr.is_ipv6() { (Ipv6Addr::UNSPECIFIED, 0).into() } else { (Ipv4Addr::UNSPECIFIED, 0).into() };
            let endpoint = Endpoint::client(local).ok()?;
            let connecting = endpoint.connect_with(config, addr, host).ok()?;
            Some(match tokio::time::timeout(TIMEOUT, connecting).await {
                Ok(Ok(conn)) => {
                    conn.close(0x100u32.into(), b""); // H3_NO_ERROR
                    let _ = tokio::time::timeout(Duration::from_millis(200), endpoint.wait_idle()).await;
                    true
                }
                Ok(Err(e)) => got_through(&e),
                Err(_) => false,
            })
        })
    });
    let mut left: Vec<_> = tries.collect();
    let mut tried = None;
    while !left.is_empty() {
        let (answer, _, rest) = futures_util::future::select_all(left).await;
        match answer {
            Some(true) => return Some(true),
            Some(false) => tried = Some(false),
            None => {}
        }
        left = rest;
    }
    tried
}

/// The server refused, so the way to it is open.
fn got_through(e: &ConnectionError) -> bool {
    matches!(
        e,
        ConnectionError::TransportError(_) | ConnectionError::ConnectionClosed(_) | ConnectionError::ApplicationClosed(_) | ConnectionError::VersionMismatch
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block<T>(f: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
    }

    #[test]
    fn silence_is_no_answer() {
        // Bound, so nothing refuses, and never read.
        let hole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let config = client_config(tls_config().as_ref().clone()).unwrap();
        assert_eq!(block(any_answers("site.example", &[hole.local_addr().unwrap()], config)), Some(false));
    }

    #[test]
    fn a_server_that_answers_anything_was_reached() {
        // It speaks no QUIC this side knows: a version negotiation packet.
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = server.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let (_, from) = server.recv_from(&mut buf).unwrap();
            let to = buf[5] as usize;
            let dcid = &buf[6..6 + to];
            let scid_at = 6 + to;
            let scid = &buf[scid_at + 1..scid_at + 1 + buf[scid_at] as usize];
            let mut reply = vec![0x80, 0, 0, 0, 0, scid.len() as u8];
            reply.extend_from_slice(scid);
            reply.push(dcid.len() as u8);
            reply.extend_from_slice(dcid);
            reply.extend_from_slice(&0x5a5a_5a5au32.to_be_bytes());
            server.send_to(&reply, from).unwrap();
        });
        let config = client_config(tls_config().as_ref().clone()).unwrap();
        assert_eq!(block(any_answers("site.example", &[at], config)), Some(true));
        thread.join().unwrap();
    }

    /// Needs a network that lets UDP through; CI runs it.
    #[test]
    #[ignore]
    fn reaches_a_real_site() {
        assert_eq!(reaches("www.cloudflare.com"), Some(true));
    }
}
