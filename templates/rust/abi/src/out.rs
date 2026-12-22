//! The ABI v1 result buffer: outputs, state diff, read/write key sets, and
//! the module's outbox (emissions), little-endian (mirrors the host's
//! `parseResult`).
//!
//! ```text
//! u32 err_len, err_bytes            (err_len = 0 on success; tail omitted
//!                                    when err_len > 0 — the host stops)
//! u32 outputs_len, outputs_bytes
//! u32 diff_count, per entry: u32 key_len key u32 val_len val
//! u32 reads_count,  per entry: u32 len bytes
//! u32 writes_count, per entry: u32 len bytes
//! u32 emissions_count, per entry:
//!   u32 len target, u32 len action, u32 len data, u32 sync,
//!   u32 tag_count, {u32 len key, u32 len value}*
//! ```

/// One outgoing message the node will route as the process's own emission
/// (From is stamped by the node from the process's fixed wallet — the module
/// never claims an identity).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Emission {
    pub target: String,
    pub action: String,
    pub data: String,
    pub sync: bool,
    pub tags: Vec<(String, String)>,
}

/// Everything one exec produced. On error only `err` is set — a failed op
/// commits nothing (no partial diff ever escapes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOut {
    pub err: Option<String>,
    pub outputs: String,
    pub diff: Vec<(String, Vec<u8>)>,
    pub reads: Vec<String>,
    pub writes: Vec<String>,
    pub emissions: Vec<Emission>,
}

impl ExecOut {
    pub fn ok(outputs: impl Into<String>) -> Self {
        ExecOut {
            err: None,
            outputs: outputs.into(),
            diff: Vec::new(),
            reads: Vec::new(),
            writes: Vec::new(),
            emissions: Vec::new(),
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        ExecOut {
            err: Some(msg.into()),
            outputs: String::new(),
            diff: Vec::new(),
            reads: Vec::new(),
            writes: Vec::new(),
            emissions: Vec::new(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        match &self.err {
            Some(e) => {
                put_bytes(&mut b, e.as_bytes());
                return b; // host stops at the error section — no tail
            }
            None => put_u32(&mut b, 0),
        }
        put_bytes(&mut b, self.outputs.as_bytes());

        put_u32(&mut b, self.diff.len() as u32);
        for (k, v) in &self.diff {
            put_bytes(&mut b, k.as_bytes());
            put_bytes(&mut b, v);
        }

        put_u32(&mut b, self.reads.len() as u32);
        for r in &self.reads {
            put_bytes(&mut b, r.as_bytes());
        }

        put_u32(&mut b, self.writes.len() as u32);
        for w in &self.writes {
            put_bytes(&mut b, w.as_bytes());
        }

        put_u32(&mut b, self.emissions.len() as u32);
        for e in &self.emissions {
            put_bytes(&mut b, e.target.as_bytes());
            put_bytes(&mut b, e.action.as_bytes());
            put_bytes(&mut b, e.data.as_bytes());
            put_u32(&mut b, e.sync as u32);
            put_u32(&mut b, e.tags.len() as u32);
            for (k, v) in &e.tags {
                put_bytes(&mut b, k.as_bytes());
                put_bytes(&mut b, v.as_bytes());
            }
        }
        b
    }
}

fn put_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_le_bytes());
}

fn put_bytes(b: &mut Vec<u8>, s: &[u8]) {
    put_u32(b, s.len() as u32);
    b.extend_from_slice(s);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_buffer_stops_after_error() {
        let out = ExecOut::err("vault: nope");
        let enc = out.encode();
        // u32 len + bytes, nothing else.
        assert_eq!(enc.len(), 4 + "vault: nope".len());
        let n = u32::from_le_bytes(enc[..4].try_into().unwrap()) as usize;
        assert_eq!(&enc[4..4 + n], b"vault: nope");
    }

    #[test]
    fn emission_roundtrip_shape() {
        let out = ExecOut {
            err: None,
            outputs: "ok".into(),
            diff: vec![("held".into(), b"0".to_vec())],
            reads: vec!["held".into()],
            writes: vec!["held".into()],
            emissions: vec![Emission {
                target: "hb".into(),
                action: "transfer".into(),
                data: "aa 1".into(),
                sync: false,
                tags: vec![("X-Order".into(), "d:1".into())],
            }],
        };
        let enc = out.encode();
        // Walk the framing the way the host does.
        let mut pos = 0usize;
        let u32at = |p: &mut usize| {
            let v = u32::from_le_bytes(enc[*p..*p + 4].try_into().unwrap());
            *p += 4;
            v
        };
        assert_eq!(u32at(&mut pos), 0); // err_len
        let out_len = u32at(&mut pos) as usize;
        pos += out_len;
        let diff_n = u32at(&mut pos);
        assert_eq!(diff_n, 1);
        for _ in 0..diff_n {
            let k = u32at(&mut pos) as usize;
            pos += k;
            let v = u32at(&mut pos) as usize;
            pos += v;
        }
        assert_eq!(u32at(&mut pos), 1); // reads
        let r = u32at(&mut pos) as usize;
        pos += r;
        assert_eq!(u32at(&mut pos), 1); // writes
        let w = u32at(&mut pos) as usize;
        pos += w;
        assert_eq!(u32at(&mut pos), 1); // emissions
        let t = u32at(&mut pos) as usize;
        assert_eq!(&enc[pos..pos + t], b"hb");
        pos += t;
        let a = u32at(&mut pos) as usize;
        assert_eq!(&enc[pos..pos + a], b"transfer");
        pos += a;
        let d = u32at(&mut pos) as usize;
        assert_eq!(&enc[pos..pos + d], b"aa 1");
        pos += d;
        assert_eq!(u32at(&mut pos), 0); // sync
        assert_eq!(u32at(&mut pos), 1); // tag count
        let k = u32at(&mut pos) as usize;
        assert_eq!(&enc[pos..pos + k], b"X-Order");
        pos += k;
        let v = u32at(&mut pos) as usize;
        assert_eq!(&enc[pos..pos + v], b"d:1");
        pos += v;
        assert_eq!(pos, enc.len(), "framing must consume the buffer exactly");
    }
}
