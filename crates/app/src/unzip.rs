//! Takes one file out of a release's zip, which is a third of the size of the
//! exe in it. Only what those zips use: plain Deflate or stored, no Zip64.
//! What comes out is checked by the caller against the release's checksum.

/// The content of the entry called `name`, in whatever folder of the zip, if it
/// is there, whole, and no larger than `max` bytes.
pub fn entry(zip: &[u8], name: &str, max: usize) -> Option<Vec<u8>> {
    let u16_at = |at: usize| Some(u16::from_le_bytes(zip.get(at..at.checked_add(2)?)?.try_into().ok()?) as usize);
    let u32_at = |at: usize| Some(u32::from_le_bytes(zip.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize);

    // The list of entries is found through the record at the very end, which a
    // comment of up to 64 KB may follow.
    let end = (zip.len().saturating_sub(22 + 0xffff)..=zip.len().checked_sub(22)?).rev().find(|&at| zip[at..].starts_with(b"PK\x05\x06"))?;
    let mut at = u32_at(end + 16)?;
    for _ in 0..u16_at(end + 10)? {
        if !zip.get(at..)?.starts_with(b"PK\x01\x02") {
            return None;
        }
        let (method, packed, size) = (u16_at(at + 10)?, u32_at(at + 20)?, u32_at(at + 24)?);
        let (name_len, extra, comment) = (u16_at(at + 28)?, u16_at(at + 30)?, u16_at(at + 32)?);
        let path = zip.get(at + 46..at + 46 + name_len)?;
        if path.rsplit(|&b| b == b'/' || b == b'\\').next() == Some(name.as_bytes()) {
            let local = u32_at(at + 42)?;
            if size > max || !zip.get(local..)?.starts_with(b"PK\x03\x04") {
                return None;
            }
            let start = local + 30 + u16_at(local + 26)? + u16_at(local + 28)?;
            let data = zip.get(start..start.checked_add(packed)?)?;
            let out = match method {
                0 => data.to_vec(),
                8 => miniz_oxide::inflate::decompress_to_vec_with_limit(data, size).ok()?,
                _ => return None,
            };
            return (out.len() == size).then_some(out);
        }
        at += 46 + name_len + extra + comment;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::entry;

    /// A zip as 7-Zip writes it, without the checksums nothing here reads.
    fn zip(files: &[(&str, u16, &[u8])]) -> Vec<u8> {
        let (mut out, mut list) = (Vec::new(), Vec::new());
        for (name, method, data) in files {
            let packed = if *method == 8 { miniz_oxide::deflate::compress_to_vec(data, 9) } else { data.to_vec() };
            let sizes = [(packed.len() as u32).to_le_bytes(), (data.len() as u32).to_le_bytes()].concat();
            let at = out.len() as u32;
            out.extend(b"PK\x03\x04\x14\0\0\0");
            out.extend(method.to_le_bytes());
            out.extend([0; 8]);
            out.extend(&sizes);
            out.extend((name.len() as u16).to_le_bytes());
            out.extend([0; 2]);
            out.extend(name.as_bytes());
            out.extend(packed);
            list.extend(b"PK\x01\x02\x3f\0\x14\0\0\0");
            list.extend(method.to_le_bytes());
            list.extend([0; 8]);
            list.extend(&sizes);
            list.extend((name.len() as u16).to_le_bytes());
            list.extend([0; 12]);
            list.extend(at.to_le_bytes());
            list.extend(name.as_bytes());
        }
        let (at, len) = (out.len() as u32, list.len() as u32);
        out.extend(list);
        out.extend(b"PK\x05\x06\0\0\0\0");
        out.extend([(files.len() as u16).to_le_bytes(); 2].concat());
        out.extend(len.to_le_bytes());
        out.extend(at.to_le_bytes());
        out.extend([0; 2]);
        out
    }

    #[test]
    fn finds_the_exe_packed_or_stored() {
        let exe = b"MZ yeager yeager yeager yeager".repeat(50);
        let z = zip(&[("licenses/a.txt", 8, b"text"), ("LICENSE", 0, b"free"), ("folder/yeager.exe", 8, &exe)]);
        assert_eq!(entry(&z, "yeager.exe", 1 << 20), Some(exe.clone()));
        assert_eq!(entry(&z, "LICENSE", 1 << 20).as_deref(), Some(&b"free"[..]));
        assert_eq!(entry(&z, "other.exe", 1 << 20), None);
        assert_eq!(entry(&z, "yeager.exe", 100), None);
    }

    /// Cut short or changed anywhere, it gives nothing or something else, never a panic.
    #[test]
    fn survives_a_broken_zip() {
        let z = zip(&[("yeager.exe", 8, &b"MZ yeager".repeat(20))]);
        for n in 0..z.len() {
            entry(&z[..n], "yeager.exe", 1 << 20);
            for v in [0, 0x7f, 0xff] {
                let mut bad = z.clone();
                bad[n] = v;
                entry(&bad, "yeager.exe", 1 << 20);
            }
        }
    }
}
