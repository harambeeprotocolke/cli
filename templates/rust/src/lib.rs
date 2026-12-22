//! Hello process (Rust) — the reference template for the `hb build` Rust
//! tier. It implements the SAME golden behavior as hello-as (AssemblyScript)
//! and hello-go (TinyGo): the Go conformance suite in `core/wasmvm` runs all
//! three artifacts against identical vectors and demands identical bytes.
//!
//! Protocol (Data string in, result buffer out):
//! ```text
//! ping        → "pong"
//! whoami      → {"from":...,"fromProcess":...,"parent":...,...} (exact JSON)
//! echo-tags   → "<count>:<k>=<v>,..." (envelope order — host-sorted)
//! set k=v     → "ok" + diff {k→v} + writes [k]
//! get k       → value | "missing" + reads [k]
//! emit        → "ok" + emission {hb, transfer, "hello world 7", X-Hello:1}
//! boom        → error "hello: boom"
//! anything    → error 'hello: unknown action "<first>"'
//! ```

// Native non-test builds don't reach the target-gated wasm export surface,
// and `exec` legitimately returns the ABI's (ptr, len) multi-value pair.
#![allow(dead_code)]
#![allow(improper_ctypes_definitions)]

use harambee_abi::{Envelope, ExecOut, StateRead};
#[cfg(target_arch = "wasm32")]
use harambee_abi::host;

enum Op<'a> {
    Ping,
    Whoami,
    EchoTags,
    Set(&'a str, &'a str),
    Get(&'a str),
    Emit,
    Boom,
}

/// State-free parse: shared by exec and hb_validate so admission refuses
/// exactly what execution would refuse. Borrows from `data` (the envelope's
/// own payload), never from a local.
fn parse<'a>(data: &'a [u8]) -> Result<Op<'a>, String> {
    let data = std::str::from_utf8(data).map_err(|_| "hello: invalid utf-8 action".to_string())?;
    let data = data.trim();
    if data.is_empty() {
        return Err("hello: empty action".into());
    }
    let mut parts = data.split_whitespace();
    let first = parts.next().unwrap();
    let rest: Vec<&str> = parts.collect();
    match first {
        "ping" if rest.is_empty() => Ok(Op::Ping),
        "whoami" if rest.is_empty() => Ok(Op::Whoami),
        "echo-tags" if rest.is_empty() => Ok(Op::EchoTags),
        "emit" if rest.is_empty() => Ok(Op::Emit),
        "boom" if rest.is_empty() => Ok(Op::Boom),
        "set" if rest.len() == 1 => match rest[0].split_once('=') {
            Some((k, v)) if !k.is_empty() => Ok(Op::Set(k, v)),
            _ => Err("hello: set requires key=value".into()),
        },
        "get" if rest.len() == 1 => Ok(Op::Get(rest[0])),
        "ping" | "whoami" | "echo-tags" | "emit" | "boom" | "set" | "get" => {
            Err(format!("hello: bad usage for \"{}\"", data))
        }
        _ => Err(format!("hello: unknown action \"{}\"", first)),
    }
}

/// Run one op against the given state view (native tests pass a map; the
/// wasm export passes the host snapshot).
pub fn run(env: &Envelope, st: &dyn StateRead) -> ExecOut {
    let op = match parse(&env.data) {
        Ok(op) => op,
        Err(e) => return ExecOut::err(e),
    };
    match op {
        Op::Ping => ExecOut::ok("pong"),
        Op::Whoami => ExecOut::ok(format!(
            concat!(
                "{{\"from\":\"{}\",",
                "\"fromProcess\":\"{}\",",
                "\"parent\":\"{}\",",
                "\"emitIndex\":{},",
                "\"timestamp\":{},",
                "\"nonce\":{}}}"
            ),
            env.from_hex(),
            env.from_process,
            env.parent_hex(),
            env.emit_index,
            env.timestamp,
            env.nonce
        )),
        Op::EchoTags => {
            let mut s = format!("{}:", env.tags.len());
            for (i, (k, v)) in env.tags.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(k);
                s.push('=');
                s.push_str(v);
            }
            ExecOut::ok(s)
        }
        Op::Set(k, v) => {
            let mut out = ExecOut::ok("ok");
            out.diff.push((k.to_string(), v.as_bytes().to_vec()));
            out.writes.push(k.to_string());
            out
        }
        Op::Get(k) => {
            let mut out = ExecOut::ok("missing");
            out.reads.push(k.to_string());
            if let Some(bytes) = st.get(k) {
                out.outputs = String::from_utf8_lossy(&bytes).into_owned();
            }
            out
        }
        Op::Emit => {
            let mut out = ExecOut::ok("ok");
            out.emissions.push(harambee_abi::Emission {
                target: "hb".into(),
                action: "transfer".into(),
                data: "hello world 7".into(),
                sync: false,
                tags: vec![("X-Hello".into(), "1".into())],
            });
            out
        }
        Op::Boom => ExecOut::err("hello: boom"),
    }
}

/// Admission check (state-free): refuse at the door what execution would
/// fail anyway.
pub fn check(env: &Envelope) -> Result<(), String> {
    parse(&env.data).map(|_| ())
}

// ─── wasm exports (the ABI v1 surface) ──────────────────────────────────────

#[cfg(target_arch = "wasm32")]
fn handle(env: &Envelope) -> ExecOut {
    run(env, &host::HostState)
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn hb_abi() -> u32 {
    harambee_abi::ABI
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn alloc(size: usize) -> *mut u8 {
    host::alloc(size)
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn reset() {
    host::reset()
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn exec(ptr: *mut u8, len: usize) -> usize {
    host::exec(ptr, len, handle)
}

#[cfg(target_arch = "wasm32")]
#[no_mangle]
pub extern "C" fn hb_validate(ptr: *mut u8, len: usize) -> i32 {
    host::validate(ptr, len, check)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct MapState(BTreeMap<String, Vec<u8>>);
    impl StateRead for MapState {
        fn get(&self, key: &str) -> Option<Vec<u8>> {
            self.0.get(key).cloned()
        }
    }

    fn env(data: &str) -> Envelope {
        Envelope {
            data: data.as_bytes().to_vec(),
            from: [0x11; 32],
            from_process: "hb".into(),
            process_id: "hello".into(),
            parent_tx: [0x22; 32],
            emit_index: 5,
            timestamp: 1_700_000_000,
            nonce: 7,
            tags: vec![("a".into(), "1".into()), ("b".into(), "2".into())],
        }
    }

    #[test]
    fn golden_shapes() {
        let st = MapState(BTreeMap::new());
        assert_eq!(run(&env("ping"), &st).outputs, "pong");
        assert_eq!(
            run(&env("echo-tags"), &st).outputs,
            "2:a=1,b=2"
        );
        assert_eq!(
            run(&env("whoami"), &st).outputs,
            "{\"from\":\"1111111111111111111111111111111111111111111111111111111111111111\",\
             \"fromProcess\":\"hb\",\
             \"parent\":\"2222222222222222222222222222222222222222222222222222222222222222\",\
             \"emitIndex\":5,\"timestamp\":1700000000,\"nonce\":7}"
        );
        assert_eq!(run(&env("boom"), &st).err.as_deref(), Some("hello: boom"));
        assert_eq!(
            run(&env("warp"), &st).err.as_deref(),
            Some("hello: unknown action \"warp\"")
        );
    }

    #[test]
    fn set_get_roundtrip() {
        let mut m = BTreeMap::new();
        let set = run(&env("set a=1"), &MapState(m.clone()));
        assert_eq!(set.outputs, "ok");
        assert_eq!(set.diff, vec![("a".to_string(), b"1".to_vec())]);
        assert_eq!(set.writes, vec!["a".to_string()]);
        assert!(set.reads.is_empty());
        for (k, v) in &set.diff {
            m.insert(k.clone(), v.clone());
        }
        let got = run(&env("get a"), &MapState(m));
        assert_eq!(got.outputs, "1");
        assert_eq!(got.reads, vec!["a".to_string()]);
        let miss = run(&env("get z"), &MapState(BTreeMap::new()));
        assert_eq!(miss.outputs, "missing");
    }

    #[test]
    fn emit_and_validate() {
        let st = MapState(BTreeMap::new());
        let out = run(&env("emit"), &st);
        assert_eq!(out.emissions.len(), 1);
        assert_eq!(out.emissions[0].target, "hb");
        assert_eq!(out.emissions[0].data, "hello world 7");
        assert!(check(&env("ping")).is_ok());
        assert!(check(&env("set noeq")).is_err());
        assert!(check(&env("get")).is_err());
        assert!(check(&env("warp")).is_err());
    }
}
