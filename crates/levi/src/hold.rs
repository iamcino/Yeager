//! Holds the first packet of a ClientHello until the rest arrives.
//!
//! With post-quantum key shares a browser's ClientHello no longer fits in one
//! packet, and browsers shuffle its extensions, so the site's name is often in
//! the second one. Levi then keeps the first packet back for the few
//! microseconds until the second is captured, joins the two and treats them as
//! one ClientHello. If nothing follows within [`HOLD`], the first packet goes
//! out unchanged.

use crate::packet::{PacketMetadata, ParsedPacket};
use crate::raw::WinDivertAddress;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Longest wait for the rest. Both packets leave the TCP stack back to back,
/// so this only runs out when the rest was not captured.
pub const HOLD: Duration = Duration::from_millis(5);
const MAX_HELD: usize = 256;

/// The remote address and the local port.
type Flow = ([u8; 16], u16);

/// The first packet of a ClientHello, waiting for the rest.
pub struct Held {
    pub pkt: Vec<u8>,
    pub addr: WinDivertAddress,
    /// Counted as "went straight through" if the wait runs out.
    pub count_untouched: bool,
    meta: PacketMetadata,
    id: u64,
}

/// Says which packet to let go, and when.
pub struct Ticket {
    flow: Flow,
    id: u64,
    pub due: Instant,
}

#[derive(Default)]
struct Table {
    held: HashMap<Flow, Held>,
    next_id: u64,
}

#[derive(Default)]
pub struct Holding(Mutex<Table>);

impl Holding {
    fn lock(&self) -> MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keeps `pkt` back. `None` when too many are waiting: send it as it is.
    pub fn hold(&self, pkt: &[u8], parsed: &ParsedPacket, addr: WinDivertAddress, count_untouched: bool) -> Option<Ticket> {
        let flow = (parsed.dst_ip, parsed.src_port);
        let mut table = self.lock();
        // A retransmission takes the place of the packet it repeats.
        if table.held.len() >= MAX_HELD && !table.held.contains_key(&flow) {
            return None;
        }
        table.next_id += 1;
        let id = table.next_id;
        table.held.insert(flow, Held { pkt: pkt.to_vec(), addr, count_untouched, meta: parsed.metadata(), id });
        Some(Ticket { flow, id, due: Instant::now() + HOLD })
    }

    /// The packet waiting on the connection `next` belongs to.
    pub fn take(&self, next: &ParsedPacket) -> Option<Held> {
        self.lock().held.remove(&(next.dst_ip, next.src_port))
    }

    /// The packet of `ticket`, unless it has already gone.
    pub fn expire(&self, ticket: &Ticket) -> Option<Held> {
        let mut table = self.lock();
        if table.held.get(&ticket.flow)?.id != ticket.id {
            return None;
        }
        table.held.remove(&ticket.flow)
    }
}

impl Held {
    /// The held packet and `next` as one packet, or `None` if `next` does not
    /// follow it directly. It can be larger than the network allows, so it is
    /// only ever sent cut into segments.
    pub fn join(&self, next: &ParsedPacket) -> Option<Vec<u8>> {
        let first = self.meta.to_parsed(&self.pkt);
        if next.tcp_seq != first.tcp_seq.wrapping_add(first.payload.len() as u32) {
            return None;
        }
        let mut pkt = Vec::with_capacity(first.ip_total_len + next.payload.len());
        pkt.extend_from_slice(&self.pkt[..first.ip_total_len]);
        pkt.extend_from_slice(next.payload);
        let total = pkt.len();
        if first.ip_version == 4 {
            pkt[2..4].copy_from_slice(&u16::try_from(total).ok()?.to_be_bytes());
        } else {
            pkt[4..6].copy_from_slice(&u16::try_from(total - 40).ok()?.to_be_bytes());
        }
        pkt[first.ip_header_len + 13] |= next.tcp_flags;
        Some(pkt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls;

    /// An IPv4 (or IPv6) TCP packet from port 50000 to 443.
    fn packet(v6: bool, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let ip = if v6 { 40 } else { 20 };
        let mut p = vec![0u8; ip + 20];
        let total = (ip + 20 + payload.len()) as u16;
        if v6 {
            p[0] = 0x60;
            p[4..6].copy_from_slice(&(total - 40).to_be_bytes());
            p[6] = 6;
            p[24..26].copy_from_slice(&[0x20, 0x01]);
        } else {
            p[0] = 0x45;
            p[2..4].copy_from_slice(&total.to_be_bytes());
            p[9] = 6;
            p[16..20].copy_from_slice(&[192, 0, 2, 1]);
        }
        p[ip..ip + 2].copy_from_slice(&50000u16.to_be_bytes());
        p[ip + 2..ip + 4].copy_from_slice(&443u16.to_be_bytes());
        p[ip + 4..ip + 8].copy_from_slice(&seq.to_be_bytes());
        p[ip + 12] = 0x50;
        p[ip + 13] = flags;
        p.extend_from_slice(payload);
        p
    }

    /// A ClientHello with a large extension before the name, as browsers send.
    fn hello(name: &str) -> Vec<u8> {
        let mut ext = vec![0x00, 0x33, 0x05, 0x00];
        ext.extend(vec![0xAB; 0x0500]);
        let n = name.len() as u16;
        ext.extend([0, 0]);
        ext.extend((n + 5).to_be_bytes());
        ext.extend((n + 3).to_be_bytes());
        ext.push(0);
        ext.extend(n.to_be_bytes());
        ext.extend(name.as_bytes());
        ext.extend([0x4A, 0x4A, 0, 1, 0]);
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend((ext.len() as u16).to_be_bytes());
        body.extend(ext);
        let mut out = vec![0x16, 3, 1];
        out.extend((body.len() as u16 + 4).to_be_bytes());
        out.extend([1, 0]);
        out.extend((body.len() as u16).to_be_bytes());
        out.extend(body);
        out
    }

    #[test]
    fn two_packets_become_one_hello_with_its_name() {
        let hello = hello("www.example.com");
        for v6 in [false, true] {
            // Every place the packet boundary can fall in and around the name.
            for cut in 1260..hello.len() {
                let first = packet(v6, u32::MAX - 100, 0x10, &hello[..cut]);
                let next = packet(v6, (u32::MAX - 100).wrapping_add(cut as u32), 0x18, &hello[cut..]);
                let (pf, pn) = (ParsedPacket::parse(&first).unwrap(), ParsedPacket::parse(&next).unwrap());
                let holding = Holding::default();
                holding.hold(&first, &pf, WinDivertAddress::default(), true).unwrap();
                let joined = holding.take(&pn).unwrap().join(&pn).unwrap();
                let parsed = ParsedPacket::parse(&joined).unwrap();
                assert_eq!(parsed.payload, hello);
                assert_eq!(parsed.tcp_seq, pf.tcp_seq);
                assert_eq!(parsed.tcp_flags, 0x18);
                assert_eq!(tls::parse_client_hello(parsed.payload).unwrap().sni, Some("www.example.com"));
            }
        }
    }

    #[test]
    fn a_gap_is_not_joined() {
        let first = packet(false, 1000, 0x10, &[0x16; 100]);
        let next = packet(false, 1200, 0x18, &[1; 50]);
        let holding = Holding::default();
        holding.hold(&first, &ParsedPacket::parse(&first).unwrap(), WinDivertAddress::default(), true).unwrap();
        let pn = ParsedPacket::parse(&next).unwrap();
        assert!(holding.take(&pn).unwrap().join(&pn).is_none());
    }

    #[test]
    fn each_packet_is_let_go_once() {
        let first = packet(false, 1000, 0x10, &[0x16; 100]);
        let parsed = ParsedPacket::parse(&first).unwrap();
        let holding = Holding::default();
        let old = holding.hold(&first, &parsed, WinDivertAddress::default(), true).unwrap();
        // The retransmission replaces it, so the first ticket is void.
        let new = holding.hold(&first, &parsed, WinDivertAddress::default(), true).unwrap();
        assert!(holding.expire(&old).is_none());
        assert_eq!(holding.expire(&new).unwrap().pkt, first);
        assert!(holding.expire(&new).is_none());
        assert!(holding.take(&parsed).is_none());
    }
}
