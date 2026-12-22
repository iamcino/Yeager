//! The user's own DoH server ([`DohProvider::Custom`](crate::DohProvider)):
//! what is saved about it, and what the rest of Yeager reads while it runs.

use crate::domain::normalize_domain;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::RwLock;

/// A DoH server the user typed in, with the addresses its name had when it
/// was last looked up. They are kept so Yeager can dial it without asking
/// another resolver first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomDoh {
    /// As [`parse_url`] returns it.
    pub url: String,
    /// At least one IPv4 address, then any IPv6 ones.
    pub servers: Vec<String>,
}

/// Reads a DoH address as people paste it: `https://` may be missing, and
/// the `{?dns}` of a URI template is dropped. `None` if it is not one Yeager
/// can use: another scheme or port, or no path (`/dns-query` is assumed only
/// when nothing at all follows the name).
pub fn parse_url(input: &str) -> Option<String> {
    let s = input.trim();
    let s = s.strip_suffix("{?dns}").unwrap_or(s);
    let rest = match s.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => rest,
        Some(_) => return None,
        None => s,
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = host.strip_suffix(":443").unwrap_or(host);
    let name = normalize_domain(host).filter(|n| n.eq_ignore_ascii_case(host))?;
    // An address instead of a name has no certificate name to check.
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let path = if path.is_empty() { "dns-query" } else { path };
    let plain = path.len() <= 200 && path.chars().all(|c| c.is_ascii_alphanumeric() || "/-._~%".contains(c));
    plain.then(|| format!("https://{name}/{path}"))
}

impl CustomDoh {
    /// `None` unless `url` is usable and there is an IPv4 address to dial.
    pub fn new(url: &str, addrs: &[IpAddr]) -> Option<Self> {
        let usable = |ip: &&IpAddr| !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast();
        let family = |v6: bool| addrs.iter().filter(usable).filter(move |ip| ip.is_ipv6() == v6).take(2);
        family(false).next()?;
        Some(Self {
            url: parse_url(url)?,
            servers: family(false).chain(family(true)).map(IpAddr::to_string).collect(),
        })
    }

    /// The same, from what a file says: checked again, as it may be edited.
    pub fn checked(&self) -> Option<Self> {
        let addrs: Vec<IpAddr> = self.servers.iter().filter_map(|s| s.parse().ok()).collect();
        Self::new(&self.url, &addrs)
    }

    /// The name on the server's certificate.
    pub fn host(&self) -> &str {
        let rest = self.url.strip_prefix("https://").unwrap_or(&self.url);
        rest.split('/').next().unwrap_or(rest)
    }
}

/// A registered server. Leaked on purpose: [`crate::DohProvider`] hands out
/// `&'static` data, and a user changes this a few times in a lifetime.
pub(crate) struct Entry {
    pub host: &'static str,
    pub url: &'static str,
    pub servers: &'static [&'static str],
}

/// Every server used in this run, the current one last. The earlier ones are
/// remembered so their addresses are still recognised as Yeager's.
static SERVERS: RwLock<Vec<&'static Entry>> = RwLock::new(Vec::new());

/// Makes `custom` what [`crate::DohProvider::Custom`] stands for.
pub fn set_custom(custom: &CustomDoh) {
    let mut list = SERVERS.write().unwrap_or_else(|e| e.into_inner());
    if let Some(i) = list.iter().position(|e| e.url == custom.url && e.servers.iter().eq(custom.servers.iter())) {
        let entry = list.remove(i);
        list.push(entry);
        return;
    }
    let leak = |s: &str| -> &'static str { Box::leak(s.to_string().into_boxed_str()) };
    let servers: Vec<&'static str> = custom.servers.iter().map(|s| leak(s)).collect();
    list.push(Box::leak(Box::new(Entry { host: leak(custom.host()), url: leak(&custom.url), servers: servers.leak() })));
}

pub(crate) fn current() -> Option<&'static Entry> {
    SERVERS.read().unwrap_or_else(|e| e.into_inner()).last().copied()
}

/// (addresses, template) of every provider whose addresses Yeager may have
/// written into Windows: the built-in ones and the user's.
pub fn known_servers() -> Vec<(&'static [&'static str], &'static str)> {
    let custom = SERVERS.read().unwrap_or_else(|e| e.into_inner());
    crate::DohProvider::ALL.iter().map(|p| (p.servers(), p.template())).chain(custom.iter().map(|e| (e.servers, e.url))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DohProvider;

    #[test]
    fn reads_addresses_as_people_paste_them() {
        for (input, url) in [
            ("https://dns.nextdns.io/abc123", "https://dns.nextdns.io/abc123"),
            (" HTTPS://DNS.NextDNS.io/abc123 ", "https://dns.nextdns.io/abc123"),
            ("dns.nextdns.io/abc123/My-PC", "https://dns.nextdns.io/abc123/My-PC"),
            ("https://dns.example.com:443/dns-query{?dns}", "https://dns.example.com/dns-query"),
            ("dns.example.com", "https://dns.example.com/dns-query"),
        ] {
            assert_eq!(parse_url(input).as_deref(), Some(url), "{input}");
        }
        for bad in ["", "http://dns.example.com/q", "tls://dns.example.com", "https://dns.example.com:8443/q", "https://192.0.2.1/dns-query", "https://user@dns.example.com/q", "https://dns.example.com/a b", "https://dns.example.com/q?x=1"] {
            assert_eq!(parse_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn needs_a_reachable_ipv4_address() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(CustomDoh::new("dns.example.com", &[ip("2001:db8::1"), ip("0.0.0.0"), ip("127.0.0.1")]), None);
        let c = CustomDoh::new("dns.example.com", &[ip("2001:db8::1"), ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3")]).unwrap();
        assert_eq!(c.servers, ["192.0.2.1", "192.0.2.2", "2001:db8::1"]);
        assert_eq!(c.host(), "dns.example.com");
        assert_eq!(CustomDoh { url: "ftp://x".into(), ..c }.checked(), None);
    }

    #[test]
    fn earlier_servers_stay_known() {
        let c = |url: &str, ip: &str| CustomDoh { url: url.into(), servers: vec![ip.into()] };
        set_custom(&c("https://one.example.com/a", "192.0.2.1"));
        set_custom(&c("https://two.example.com/b", "192.0.2.2"));
        assert_eq!(DohProvider::Custom.server_name(), "two.example.com");
        assert_eq!(DohProvider::Custom.path(), "/b");
        assert_eq!(DohProvider::Custom.servers(), ["192.0.2.2"]);
        assert!(known_servers().iter().any(|(s, t)| s.contains(&"192.0.2.1") && *t == "https://one.example.com/a"));
        set_custom(&c("https://one.example.com/a", "192.0.2.1"));
        assert_eq!(DohProvider::Custom.label(), "one.example.com");
    }
}
