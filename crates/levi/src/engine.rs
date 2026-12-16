//! Native TLS fragmentation & handshake stabilization engine.
//! Segments ClientHello packets at calibrated boundaries to ensure transport resilience against middlebox interference.

use crate::packet::ParsedPacket;
use crate::raw::{SafeHandle, WinDivertAddress, WinDivertApi};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResilienceMode {
    /// Split ClientHello payload into two segments at split position.
    Split,
    /// Send Segment 2 before Segment 1 (Out-of-order).
    Disorder,
    /// Multi-split into 3 out-of-order segments with a micro-delay.
    MultiSplit,
}

/// Largest TCP payload Levi puts in one crafted segment. Keeps every
/// crafted packet below common tunnel MTUs (WireGuard 1420, PPPoE 1492)
/// even when the captured packet was an oversized send-offload packet.
pub const MAX_SEGMENT_PAYLOAD: usize = 1200;

/// Hard upper bound on segments in one plan (a 64 KiB payload in
/// 1200-byte chunks needs 55).
pub const MAX_PLAN_SEGMENTS: usize = 64;

/// One crafted TCP segment: `payload[offset..offset + len]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PlannedSegment {
    pub offset: usize,
    pub len: usize,
    /// Wait 3.3-3.5 ms before sending this segment (out-of-order plans).
    pub wait_before: bool,
}

/// Fixed-capacity, allocation-free list of segments in send order.
#[derive(Debug, Clone)]
pub struct SegmentPlan {
    segs: [PlannedSegment; MAX_PLAN_SEGMENTS],
    len: usize,
}

impl SegmentPlan {
    fn new() -> Self {
        Self {
            segs: [PlannedSegment::default(); MAX_PLAN_SEGMENTS],
            len: 0,
        }
    }

    /// Appends `[start, end)` cut into chunks of at most [`MAX_SEGMENT_PAYLOAD`]
    /// bytes, kept in ascending order. Returns false when the plan is full.
    fn push_range(&mut self, start: usize, end: usize, wait_before: bool) -> bool {
        let mut off = start;
        let mut first = true;
        while off < end {
            if self.len == MAX_PLAN_SEGMENTS {
                return false;
            }
            let len = (end - off).min(MAX_SEGMENT_PAYLOAD);
            self.segs[self.len] = PlannedSegment {
                offset: off,
                len,
                wait_before: wait_before && first,
            };
            self.len += 1;
            off += len;
            first = false;
        }
        true
    }

    pub fn segments(&self) -> &[PlannedSegment] {
        &self.segs[..self.len]
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Plans the 3-way ClientHello split used by every profile.
///
/// Logical parts: `[0, 2)` (inside the TLS record header), `[2, cut)` and
/// `[cut, len)` where `cut` is the SNI cut point (or the midpoint when the SNI
/// is unknown). In-order plans send them front to back with no delay;
/// out-of-order plans send the tail first, then the middle, then the head,
/// waiting 3.3-3.5 ms between parts. Parts longer than
/// [`MAX_SEGMENT_PAYLOAD`] are chunked (chunks stay in ascending order).
///
/// Returns `None` when the payload should be sent unchanged.
pub fn plan_multisplit(
    payload_len: usize,
    sni_split: Option<usize>,
    disorder: bool,
) -> Option<SegmentPlan> {
    if payload_len < 10 {
        return None;
    }
    let split1 = 2;
    let split2 = match sni_split {
        Some(cut) if cut > split1 && cut < payload_len => cut,
        _ => payload_len / 2,
    };

    let mut parts: [(usize, usize); 3] = [(0, split1), (split1, split2), (split2, payload_len)];
    let mut n = 3;
    if split2 <= split1 || split2 >= payload_len {
        parts[1] = (split1, payload_len);
        n = 2;
    }
    let parts = &parts[..n];

    let mut plan = SegmentPlan::new();
    if disorder {
        for (i, &(a, b)) in parts.iter().rev().enumerate() {
            if !plan.push_range(a, b, i > 0) {
                return None;
            }
        }
    } else {
        for &(a, b) in parts {
            if !plan.push_range(a, b, false) {
                return None;
            }
        }
    }
    Some(plan)
}

pub struct ResilienceEngine;

impl ResilienceEngine {
    /// Splits an outbound TLS ClientHello packet into 3 out-of-order segments
    /// with micro-wait timing to protect connection integrity against middlebox stream disruptions.
    pub fn fragment_and_send_multisplit(
        api: &WinDivertApi,
        handle: SafeHandle,
        packet_buf: &[u8],
        parsed: &ParsedPacket,
        sni_split: Option<usize>,
        addr: &mut WinDivertAddress,
    ) -> Result<(), String> {
        Self::send_planned(api, handle, packet_buf, parsed, sni_split, addr, true)
    }

    /// Splits an outbound TLS ClientHello packet into 3 IN-ORDER segments
    /// (Segment 1 [Header] -> Segment 2 [SNI front] -> Segment 3 [SNI tail + extensions])
    /// with zero wait delay for maximum throughput and seamless VPN/tunnel encapsulation.
    pub fn fragment_and_send_multisplit_inorder(
        api: &WinDivertApi,
        handle: SafeHandle,
        packet_buf: &[u8],
        parsed: &ParsedPacket,
        sni_split: Option<usize>,
        addr: &mut WinDivertAddress,
    ) -> Result<(), String> {
        Self::send_planned(api, handle, packet_buf, parsed, sni_split, addr, false)
    }

    fn send_planned(
        api: &WinDivertApi,
        handle: SafeHandle,
        packet_buf: &[u8],
        parsed: &ParsedPacket,
        sni_split: Option<usize>,
        addr: &mut WinDivertAddress,
        disorder: bool,
    ) -> Result<(), String> {
        let payload = parsed.payload;
        let Some(plan) = plan_multisplit(payload.len(), sni_split, disorder) else {
            return Self::send_raw(api, handle, packet_buf, addr);
        };

        // Configure WinDivert 2.2 Address flags correctly for outbound & IP version.
        // Crafted segments are impostors so the capture filter (`!impostor`)
        // never re-diverts them.
        addr.set_outbound(true);
        addr.set_ipv6(parsed.ip_version == 6);
        addr.set_impostor(true);

        for seg in plan.segments() {
            if seg.wait_before {
                Self::hybrid_wait_jitter(3300, 200);
            }
            Self::send_tcp_segment(
                api,
                handle,
                packet_buf,
                parsed,
                seg.offset as u32,
                &payload[seg.offset..seg.offset + seg.len],
                addr,
            )?;
        }
        Ok(())
    }

    /// Hybrid micro-second wait combining thread sleep (for CPU power saving) and spin-loop (for sub-millisecond precision).
    #[inline]
    fn hybrid_wait_jitter(base_micros: u64, max_jitter_micros: u64) {
        let jitter = if max_jitter_micros > 0 {
            random_u64() % (max_jitter_micros + 1)
        } else {
            0
        };
        let total_micros = base_micros + jitter;

        let start = std::time::Instant::now();
        let target = std::time::Duration::from_micros(total_micros);

        // For waits >= 2000us (2ms), sleep for (total - 800us) to relieve CPU pressure,
        // then spend the remaining ~800us in spin-loop for exact sub-microsecond arrival.
        if total_micros >= 2000 {
            let sleep_millis = (total_micros - 800) / 1000;
            if sleep_millis > 0 {
                std::thread::sleep(std::time::Duration::from_millis(sleep_millis));
            }
        }

        while start.elapsed() < target {
            std::hint::spin_loop();
        }
    }

    /// High-precision micro-second wait using CPU cycle spin-loop.
    /// Avoids Windows OS thread scheduler quantum rounding (15.6ms),
    /// keeping delay precisely bounded to protect stream stability without head-of-line blocking.
    #[allow(dead_code)]
    #[inline]
    fn micro_wait(micros: u64) {
        let start = std::time::Instant::now();
        let target = std::time::Duration::from_micros(micros);
        while start.elapsed() < target {
            std::hint::spin_loop();
        }
    }

    /// Constructs a TCP segment directly into the provided output buffer with zero heap allocation.
    /// Returns the total packet length written.
    pub fn construct_tcp_segment(
        packet_buf: &[u8],
        parsed: &ParsedPacket,
        seq_offset: u32,
        part_payload: &[u8],
        out_buf: &mut [u8],
    ) -> usize {
        let ip_hdr_len = parsed.ip_header_len;
        let orig_headers_len = ip_hdr_len + parsed.tcp_header_len;
        let total_len = orig_headers_len + part_payload.len();
        assert!(out_buf.len() >= total_len, "Destination buffer too small for segment");

        // Copy original IP & TCP headers
        out_buf[..orig_headers_len].copy_from_slice(&packet_buf[..orig_headers_len]);
        // Copy segment payload
        out_buf[orig_headers_len..total_len].copy_from_slice(part_payload);

        // Update Sequence Number: seq = base_seq + seq_offset
        if seq_offset > 0 {
            let seq = parsed.tcp_seq.wrapping_add(seq_offset);
            let seq_bytes = seq.to_be_bytes();
            let tcp_seq_offset = ip_hdr_len + 4;
            out_buf[tcp_seq_offset..tcp_seq_offset + 4].copy_from_slice(&seq_bytes);
        }

        // Update IP Length & recalculate checksums
        Self::update_ip_length(&mut out_buf[..total_len], parsed.ip_version, total_len);
        Self::clear_checksums(&mut out_buf[..total_len], parsed.ip_version, ip_hdr_len);

        total_len
    }

    /// Constructs and transmits a single TCP segment using a stack buffer (zero heap allocation for <= 2048 bytes).
    pub fn send_tcp_segment(
        api: &WinDivertApi,
        handle: SafeHandle,
        packet_buf: &[u8],
        parsed: &ParsedPacket,
        seq_offset: u32,
        part_payload: &[u8],
        addr: &mut WinDivertAddress,
    ) -> Result<(), String> {
        let ip_hdr_len = parsed.ip_header_len;
        let orig_headers_len = ip_hdr_len + parsed.tcp_header_len;
        let total_len = orig_headers_len + part_payload.len();

        let mut stack_buf = [0u8; 2048];
        let mut heap_buf;
        let pkt: &mut [u8] = if total_len <= stack_buf.len() {
            &mut stack_buf[..total_len]
        } else {
            heap_buf = vec![0u8; total_len];
            &mut heap_buf[..]
        };

        Self::construct_tcp_segment(packet_buf, parsed, seq_offset, part_payload, pkt);

        unsafe {
            (api.calc_checksums)(pkt.as_mut_ptr(), pkt.len() as u32, addr as *mut _, 0);
        }

        Self::send_raw(api, handle, pkt, addr)
    }

    /// Helper to construct a single TCP segment with updated sequence and recalculated checksums.
    pub fn build_tcp_segment(
        packet_buf: &[u8],
        parsed: &ParsedPacket,
        seq_offset: u32,
        part_payload: &[u8],
        addr: &mut WinDivertAddress,
        api: &WinDivertApi,
    ) -> Vec<u8> {
        let ip_hdr_len = parsed.ip_header_len;
        let orig_headers_len = ip_hdr_len + parsed.tcp_header_len;
        let total_len = orig_headers_len + part_payload.len();

        let mut pkt = vec![0u8; total_len];
        Self::construct_tcp_segment(packet_buf, parsed, seq_offset, part_payload, &mut pkt);
        unsafe {
            (api.calc_checksums)(pkt.as_mut_ptr(), pkt.len() as u32, addr as *mut _, 0);
        }

        pkt
    }

    /// Splits an outbound TLS ClientHello packet into 2 segments for transport stabilization.
    pub fn fragment_and_send(
        api: &WinDivertApi,
        handle: SafeHandle,
        packet_buf: &[u8],
        parsed: &ParsedPacket,
        split_pos: usize,
        addr: &mut WinDivertAddress,
        use_disorder: bool,
    ) -> Result<(), String> {
        let payload = parsed.payload;
        if payload.len() <= split_pos || split_pos == 0 {
            return Self::send_raw(api, handle, packet_buf, addr);
        }

        // Configure WinDivert 2.2 Address flags correctly for outbound & IP version
        addr.set_outbound(true);
        addr.set_ipv6(parsed.ip_version == 6);
        addr.set_impostor(true);

        let part1 = &payload[..split_pos];
        let part2 = &payload[split_pos..];

        // Send segments in the chosen order (Disorder or Normal)
        if use_disorder {
            // Out-of-order: Send Segment 2 first, then Segment 1
            Self::send_tcp_segment(api, handle, packet_buf, parsed, split_pos as u32, part2, addr)?;
            Self::hybrid_wait_jitter(3300, 200);
            Self::send_tcp_segment(api, handle, packet_buf, parsed, 0, part1, addr)?;
        } else {
            // Normal order: Send Segment 1, then Segment 2
            Self::send_tcp_segment(api, handle, packet_buf, parsed, 0, part1, addr)?;
            Self::send_tcp_segment(api, handle, packet_buf, parsed, split_pos as u32, part2, addr)?;
        }

        Ok(())
    }

    fn update_ip_length(pkt: &mut [u8], ip_ver: u8, total_len: usize) {
        if ip_ver == 4 {
            let len_bytes = (total_len as u16).to_be_bytes();
            pkt[2] = len_bytes[0];
            pkt[3] = len_bytes[1];
        } else if ip_ver == 6 {
            // IPv6 payload length excludes the 40-byte IPv6 header
            let payload_len = total_len.saturating_sub(40) as u16;
            let len_bytes = payload_len.to_be_bytes();
            pkt[4] = len_bytes[0];
            pkt[5] = len_bytes[1];
        }
    }

    fn clear_checksums(pkt: &mut [u8], ip_ver: u8, ip_hdr_len: usize) {
        if ip_ver == 4 && pkt.len() >= 12 {
            // Clear IPv4 Header Checksum
            pkt[10] = 0;
            pkt[11] = 0;
        }
        if pkt.len() >= ip_hdr_len + 18 {
            // Clear TCP Checksum (offset 16..18 of TCP header)
            pkt[ip_hdr_len + 16] = 0;
            pkt[ip_hdr_len + 17] = 0;
        }
    }

    /// Reinjects `packet_buf` with `addr` exactly as given.
    ///
    /// A captured packet is reinjected with the address WinDivert returned, so
    /// it continues through the stack as the same packet (no TTL/Hop Limit
    /// decrement, no re-diversion by this handle). Only crafted segments carry
    /// the impostor flag, which their callers set.
    pub fn send_raw(
        api: &WinDivertApi,
        handle: SafeHandle,
        packet_buf: &[u8],
        addr: &WinDivertAddress,
    ) -> Result<(), String> {
        let send_addr = *addr;

        let mut sent_len: u32 = 0;
        let res = unsafe {
            (api.send)(
                handle.as_raw(),
                packet_buf.as_ptr(),
                packet_buf.len() as u32,
                &mut sent_len as *mut _,
                &send_addr as *const _,
            )
        };
        if res == 0 {
            Err(format!("WinDivertSend failed with code {}", crate::raw::last_error()))
        } else {
            Ok(())
        }
    }
}

/// Unpredictable 64-bit value for timing jitter (not cryptographic).
fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    h.write_u64(nanos);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every byte of the payload is sent exactly once, unchanged, and every
    /// segment fits under the size cap.
    fn assert_covers_exactly(plan: &SegmentPlan, len: usize) {
        let mut seen = vec![0u8; len];
        for seg in plan.segments() {
            assert!(seg.len > 0 && seg.len <= MAX_SEGMENT_PAYLOAD, "{:?}", seg);
            for b in &mut seen[seg.offset..seg.offset + seg.len] {
                *b += 1;
            }
        }
        assert!(seen.iter().all(|&c| c == 1), "payload not covered exactly once");
    }

    #[test]
    fn inorder_plan_is_contiguous_and_ascending() {
        for len in [10usize, 64, 517, 1200, 1201, 1786, 2400, 4000, 65000] {
            for cut in [None, Some(1), Some(2), Some(3), Some(len / 3), Some(len - 1), Some(len)] {
                let plan = plan_multisplit(len, cut, false).unwrap();
                assert_covers_exactly(&plan, len);
                let mut next = 0;
                for seg in plan.segments() {
                    assert_eq!(seg.offset, next);
                    assert!(!seg.wait_before);
                    next += seg.len;
                }
                assert_eq!(next, len);
            }
        }
    }

    #[test]
    fn disorder_plan_sends_tail_middle_head_with_two_waits() {
        let len = 517;
        let plan = plan_multisplit(len, Some(130), true).unwrap();
        assert_covers_exactly(&plan, len);
        let segs = plan.segments();
        assert_eq!(segs.len(), 3);
        assert_eq!((segs[0].offset, segs[0].len, segs[0].wait_before), (130, 387, false));
        assert_eq!((segs[1].offset, segs[1].len, segs[1].wait_before), (2, 128, true));
        assert_eq!((segs[2].offset, segs[2].len, segs[2].wait_before), (0, 2, true));
    }

    #[test]
    fn oversized_parts_are_chunked_under_the_cap() {
        let len = 1786; // typical ML-KEM ClientHello captured as one LSO packet
        let plan = plan_multisplit(len, Some(300), true).unwrap();
        assert_covers_exactly(&plan, len);
        // Tail [300, 1786) needs two chunks, kept ascending, then middle, then head.
        let segs = plan.segments();
        assert_eq!(segs.len(), 4);
        assert_eq!((segs[0].offset, segs[0].len), (300, 1200));
        assert_eq!((segs[1].offset, segs[1].len), (1500, 286));
        assert!(!segs[1].wait_before);
        assert!(segs[2].wait_before && segs[3].wait_before);
    }

    #[test]
    fn tiny_payload_is_left_alone() {
        assert!(plan_multisplit(9, Some(4), false).is_none());
        assert!(plan_multisplit(0, None, true).is_none());
    }

    #[test]
    fn construct_segment_keeps_payload_bytes_and_offsets_sequence() {
        // IPv4 + TCP header (20 + 20) + 50-byte payload
        let mut pkt = vec![0u8; 90];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&90u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[32] = 0x50;
        for (i, b) in pkt[40..].iter_mut().enumerate() {
            *b = i as u8;
        }
        let parsed = ParsedPacket::parse(&pkt).unwrap();
        let plan = plan_multisplit(parsed.payload.len(), Some(20), true).unwrap();
        let mut rebuilt = vec![0u8; parsed.payload.len()];
        for seg in plan.segments() {
            let mut out = [0u8; 2048];
            let part = &parsed.payload[seg.offset..seg.offset + seg.len];
            let n = ResilienceEngine::construct_tcp_segment(
                &pkt,
                &parsed,
                seg.offset as u32,
                part,
                &mut out,
            );
            let seg_parsed = ParsedPacket::parse(&out[..n]).unwrap();
            assert_eq!(seg_parsed.tcp_seq, 1000 + seg.offset as u32);
            assert_eq!(seg_parsed.ttl, 64);
            rebuilt[seg.offset..seg.offset + seg.len].copy_from_slice(seg_parsed.payload);
        }
        assert_eq!(rebuilt, parsed.payload);
    }

    #[test]
    fn jitter_source_varies() {
        let samples: std::collections::HashSet<u64> = (0..32).map(|_| random_u64() % 201).collect();
        assert!(samples.len() > 4, "jitter must not be constant: {:?}", samples);
    }
}
