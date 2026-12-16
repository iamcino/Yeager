//! Zero-allocation TLS ClientHello inspector & SNI extractor.

pub const TLS_RECORD_HANDSHAKE: u8 = 0x16;
pub const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

pub struct ClientHelloInfo<'a> {
    pub sni: Option<&'a str>,
    pub sni_offset: Option<usize>,
}

pub fn is_client_hello(payload: &[u8]) -> bool {
    if payload.len() < 9 {
        return false;
    }
    // Record layer: Type 0x16 (Handshake), Version 0x03, 0x01..0x03
    if payload[0] != TLS_RECORD_HANDSHAKE || payload[1] != 0x03 {
        return false;
    }
    // Handshake layer: Type 0x01 (ClientHello)
    payload[5] == TLS_HANDSHAKE_CLIENT_HELLO
}

/// Parses SNI from TLS ClientHello payload if present.
pub fn parse_client_hello(payload: &[u8]) -> Option<ClientHelloInfo<'_>> {
    if !is_client_hello(payload) {
        return None;
    }

    // Skip Record Header (5 bytes) + Handshake Header (4 bytes) + Version (2 bytes) + Random (32 bytes) = 43 bytes
    let mut cursor = 43;
    if payload.len() < cursor + 1 {
        return None;
    }

    // Session ID length
    let session_id_len = payload[cursor] as usize;
    cursor += 1 + session_id_len;
    if payload.len() < cursor + 2 {
        return None;
    }

    // Cipher Suites length
    let cipher_suites_len = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]) as usize;
    cursor += 2 + cipher_suites_len;
    if payload.len() < cursor + 1 {
        return None;
    }

    // Compression Methods length
    let comp_len = payload[cursor] as usize;
    cursor += 1 + comp_len;
    if payload.len() < cursor + 2 {
        return None;
    }

    // Extensions length
    let extensions_len = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]) as usize;
    cursor += 2;

    let extensions_end = std::cmp::min(cursor + extensions_len, payload.len());

    // Iterate extensions to find Server Name Indication (0x0000)
    while cursor + 4 <= extensions_end {
        let ext_type = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]);
        let ext_len = u16::from_be_bytes([payload[cursor + 2], payload[cursor + 3]]) as usize;
        cursor += 4;

        if ext_type == 0x0000 {
            // SNI extension
            // Server Name list length (2 bytes)
            if cursor + 2 <= extensions_end {
                let mut sni_cursor = cursor + 2;
                if sni_cursor + 3 <= extensions_end {
                    let name_type = payload[sni_cursor];
                    let name_len = u16::from_be_bytes([payload[sni_cursor + 1], payload[sni_cursor + 2]]) as usize;
                    sni_cursor += 3;
                    if name_type == 0 && sni_cursor + name_len <= extensions_end {
                        let name_bytes = &payload[sni_cursor..sni_cursor + name_len];
                        let sni_str = std::str::from_utf8(name_bytes).ok();
                        return Some(ClientHelloInfo {
                            sni: sni_str,
                            sni_offset: Some(sni_cursor),
                        });
                    }
                }
            }
        }

        cursor += ext_len;
    }

    Some(ClientHelloInfo {
        sni: None,
        sni_offset: None,
    })
}

/// Total length (record header included) of the TLS record that starts at
/// `payload[0]`. A value larger than `payload.len()` means the ClientHello
/// continues in later TCP segments (common with post-quantum key shares).
pub fn client_hello_record_len(payload: &[u8]) -> Option<usize> {
    if !is_client_hello(payload) {
        return None;
    }
    Some(5 + u16::from_be_bytes([payload[3], payload[4]]) as usize)
}

/// Returns true when the ClientHello carries a TLS Padding extension
/// (`0x0015`) in the part of the handshake contained in `payload`.
/// Browsers that pad (RFC 7685) are latency-sensitive interactive clients,
/// which Auto sends in order without added delay.
///
/// Note: Levi never rewrites the ClientHello itself. Any change to the
/// handshake bytes (for example shrinking the padding to fit a second TLS
/// record header) changes the handshake transcript that the server hashes,
/// and the connection then fails at `Finished` with a bad record MAC.
pub fn has_padding_extension(payload: &[u8]) -> bool {
    if !is_client_hello(payload) {
        return false;
    }
    let mut cursor = 43;
    if payload.len() < cursor + 1 {
        return false;
    }
    cursor += 1 + payload[cursor] as usize;
    if payload.len() < cursor + 2 {
        return false;
    }
    cursor += 2 + u16::from_be_bytes([payload[cursor], payload[cursor + 1]]) as usize;
    if payload.len() < cursor + 1 {
        return false;
    }
    cursor += 1 + payload[cursor] as usize;
    if payload.len() < cursor + 2 {
        return false;
    }
    let extensions_len = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]) as usize;
    cursor += 2;
    let extensions_end = std::cmp::min(cursor + extensions_len, payload.len());
    while cursor + 4 <= extensions_end {
        let ext_type = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]);
        if ext_type == 0x0015 {
            return true;
        }
        let ext_len = u16::from_be_bytes([payload[cursor + 2], payload[cursor + 3]]) as usize;
        cursor += 4 + ext_len;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_client_hello(sni: &str, padding_len: Option<usize>) -> Vec<u8> {
        let mut exts = Vec::new();
        // SNI extension (0x0000)
        let sni_bytes = sni.as_bytes();
        let list_len = (3 + sni_bytes.len()) as u16;
        let ext_len = (2 + list_len) as u16;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_bytes);

        if let Some(plen) = padding_len {
            exts.extend_from_slice(&0x0015u16.to_be_bytes());
            exts.extend_from_slice(&(plen as u16).to_be_bytes());
            exts.resize(exts.len() + plen, 0u8);
        }

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // ClientVersion TLS 1.2
        body.extend_from_slice(&[0x11; 32]); // Random
        body.push(0x00); // SessionID len
        body.extend_from_slice(&2u16.to_be_bytes()); // CipherSuites len
        body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        body.push(0x01); // Compression methods len
        body.push(0x00); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let hs_len = body.len();
        let mut hs = Vec::new();
        hs.push(TLS_HANDSHAKE_CLIENT_HELLO);
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.push(TLS_RECORD_HANDSHAKE);
        rec.extend_from_slice(&[0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn padding_detection() {
        assert!(has_padding_extension(&build_sample_client_hello("app.example.com", Some(64))));
        assert!(has_padding_extension(&build_sample_client_hello("app.example.com", Some(0))));
        assert!(!has_padding_extension(&build_sample_client_hello("app.example.com", None)));
        assert!(!has_padding_extension(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
    }

    #[test]
    fn padding_detection_handles_truncated_hello() {
        let full = build_sample_client_hello("app.example.com", Some(64));
        for cut in 0..full.len() {
            // Must never panic on a ClientHello cut at any byte.
            let _ = has_padding_extension(&full[..cut]);
            let _ = parse_client_hello(&full[..cut]);
        }
    }

    #[test]
    fn record_len_reports_multi_segment_hello() {
        let full = build_sample_client_hello("app.example.com", Some(600));
        assert_eq!(client_hello_record_len(&full), Some(full.len()));
        let first = &full[..300];
        assert_eq!(client_hello_record_len(first), Some(full.len()));
        assert!(client_hello_record_len(first).unwrap() > first.len());
        assert_eq!(client_hello_record_len(b"\x17\x03\x03\x00\x10abcdefgh"), None);
    }

    #[test]
    fn sni_parsing() {
        let hello = build_sample_client_hello("app.example.com", Some(16));
        let info = parse_client_hello(&hello).unwrap();
        assert_eq!(info.sni, Some("app.example.com"));
        let off = info.sni_offset.unwrap();
        assert_eq!(&hello[off..off + 15], b"app.example.com");
    }
}
