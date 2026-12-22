//! The ABI v1 input envelope: the whole message context, little-endian,
//! u32 length-prefixed fields (mirrors the host's `encodeEnvelope` — the Go
//! round-trip is covered by host tests, the Rust side by `roundtrip` below).
//!
//! ```text
//! u32 len, data           message payload
//! u32 len, from           sender wallet (32 bytes)
//! u32 len, from_process   attesting process ("" for user messages)
//! u32 len, process_id     target process
//! u32 len, parent_tx      parent log id (32 bytes; zeros for user messages)
//! u64 emit_index          index within the parent log's emitted set
//! i64 timestamp           message creation time (unix seconds)
//! u64 nonce               scheduler order
//! u32 tag_count, {u32 len key, u32 len value}*
//! ```

/// Parsed message envelope handed to the vault state machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub data: Vec<u8>,
    pub from: [u8; 32],
    pub from_process: String,
    pub process_id: String,
    pub parent_tx: [u8; 32],
    pub emit_index: u64,
    pub timestamp: i64,
    pub nonce: u64,
    pub tags: Vec<(String, String)>,
}

impl Envelope {
    pub fn parse(buf: &[u8]) -> Result<Envelope, String> {
        let mut r = Reader { buf, pos: 0 };
        let data = r.bytes()?.to_vec();
        let from = r.fixed32()?;
        let from_process = r.string()?;
        let process_id = r.string()?;
        let parent_tx = r.fixed32()?;
        let emit_index = r.u64()?;
        let timestamp = r.i64()?;
        let nonce = r.u64()?;
        let tag_count = r.u32()?;
        if tag_count > 1024 {
            return Err(format!("vault: envelope declares {tag_count} tags"));
        }
        let mut tags = Vec::with_capacity(tag_count as usize);
        for _ in 0..tag_count {
            tags.push((r.string()?, r.string()?));
        }
        if r.pos != r.buf.len() {
            return Err(format!(
                "vault: envelope has {} trailing bytes",
                r.buf.len() - r.pos
            ));
        }
        Ok(Envelope {
            data,
            from,
            from_process,
            process_id,
            parent_tx,
            emit_index,
            timestamp,
            nonce,
            tags,
        })
    }

    /// Serializes back to the wire form (tests round-trip against parse;
    /// the host has its own encoder, cross-checked in Go tests).
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        put_bytes(&mut b, &self.data);
        put_bytes(&mut b, &self.from);
        put_bytes(&mut b, self.from_process.as_bytes());
        put_bytes(&mut b, self.process_id.as_bytes());
        put_bytes(&mut b, &self.parent_tx);
        b.extend_from_slice(&self.emit_index.to_le_bytes());
        b.extend_from_slice(&self.timestamp.to_le_bytes());
        b.extend_from_slice(&self.nonce.to_le_bytes());
        b.extend_from_slice(&(self.tags.len() as u32).to_le_bytes());
        for (k, v) in &self.tags {
            put_bytes(&mut b, k.as_bytes());
            put_bytes(&mut b, v.as_bytes());
        }
        b
    }

    /// First tag value with the given key (notice tags: Sender, Quantity, ...).
    pub fn tag(&self, key: &str) -> Option<&str> {
        self.tags
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    pub fn iter_tags(&self) -> impl Iterator<Item = (&str, &str)> {
        self.tags.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// The sender wallet as lowercase hex (64 chars).
    pub fn from_hex(&self) -> String {
        to_hex(&self.from)
    }

    /// The parent log id as lowercase hex (64 chars).
    pub fn parent_hex(&self) -> String {
        to_hex(&self.parent_tx)
    }

    pub fn has_parent(&self) -> bool {
        self.parent_tx != [0u8; 32]
    }
}

/// Lowercase hex encoding (the mesh's canonical address form).
pub fn to_hex(b: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(HEX[(x >> 4) as usize] as char);
        s.push(HEX[(x & 0xf) as usize] as char);
    }
    s
}

fn put_bytes(b: &mut Vec<u8>, s: &[u8]) {
    b.extend_from_slice(&(s.len() as u32).to_le_bytes());
    b.extend_from_slice(s);
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Result<u32, String> {
        let end = self.pos.checked_add(4).ok_or("vault: envelope truncated")?;
        if end > self.buf.len() {
            return Err("vault: envelope truncated".into());
        }
        let v = u32::from_le_bytes(self.buf[self.pos..end].try_into().unwrap());
        self.pos = end;
        Ok(v)
    }

    fn u64(&mut self) -> Result<u64, String> {
        let end = self.pos.checked_add(8).ok_or("vault: envelope truncated")?;
        if end > self.buf.len() {
            return Err("vault: envelope truncated".into());
        }
        let v = u64::from_le_bytes(self.buf[self.pos..end].try_into().unwrap());
        self.pos = end;
        Ok(v)
    }

    fn i64(&mut self) -> Result<i64, String> {
        Ok(self.u64()? as i64)
    }

    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let n = self.u32()? as usize;
        let end = self.pos.checked_add(n).ok_or("vault: envelope truncated")?;
        if end > self.buf.len() {
            return Err("vault: envelope truncated".into());
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn string(&mut self) -> Result<String, String> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| "vault: envelope field is not utf-8".into())
    }

    fn fixed32(&mut self) -> Result<[u8; 32], String> {
        let s = self.bytes()?;
        if s.len() != 32 {
            return Err(format!("vault: envelope field is {} bytes, want 32", s.len()));
        }
        let mut a = [0u8; 32];
        a.copy_from_slice(s);
        Ok(a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Envelope {
        Envelope {
            data: b"Credit-Notice 400000".to_vec(),
            from: [7u8; 32],
            from_process: "hb".into(),
            process_id: "vault".into(),
            parent_tx: [9u8; 32],
            emit_index: 3,
            timestamp: 1_700_000_000,
            nonce: 42,
            tags: vec![
                ("Sender".into(), to_hex(&[7u8; 32])),
                ("Quantity".into(), "400000".into()),
            ],
        }
    }

    #[test]
    fn roundtrip() {
        let e = sample();
        let enc = e.encode();
        let back = Envelope::parse(&enc).expect("parse encoded envelope");
        assert_eq!(back, e);
    }

    #[test]
    fn truncation_is_rejected() {
        let enc = sample().encode();
        for cut in [0, 3, 10, enc.len() - 1] {
            assert!(
                Envelope::parse(&enc[..cut]).is_err(),
                "cut at {cut} must not parse"
            );
        }
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut enc = sample().encode();
        enc.push(0);
        assert!(Envelope::parse(&enc).is_err());
    }

    #[test]
    fn tag_lookup() {
        let e = sample();
        assert_eq!(e.tag("Sender"), Some(to_hex(&[7u8; 32]).as_str()));
        assert_eq!(e.tag("Missing"), None);
        assert!(e.has_parent());
    }
}
