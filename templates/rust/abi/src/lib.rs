//! Shared ABI v1 plumbing for Harambee process modules: the input envelope,
//! the result buffer, and — on wasm32 — the host glue every process crate
//! re-exports (`hb_abi` / `alloc` / `reset` / `exec` / `hb_validate`).
//!
//! The runtime sees ONE contract regardless of the source language: same
//! envelope bytes in, same result buffer out, only `env.hb_get` imported.
//! Language templates (Rust here; AssemblyScript and TinyGo in sibling
//! directories) all target this contract, and the Go conformance suite in
//! `core/wasmvm` holds every artifact to identical golden behavior.

// Native non-test builds don't reach the target-gated wasm export surface,
// and the wasm `exec` legitimately returns the ABI's (ptr, len) multi-value
// pair — both lints are noise for this crate.
#![allow(dead_code)]
#![allow(improper_ctypes_definitions)]

pub mod envelope;
pub mod out;

pub use envelope::{to_hex, Envelope};
pub use out::{Emission, ExecOut};

/// The ABI version process crates export via `hb_abi`.
pub const ABI: u32 = 1;

/// The hb_get value buffer a process declares via `hb_getbuf` when its
/// state values exceed the host default (2048 — the embedded KV module's
/// fixed contract). Processes that don't export it read values ≤ 2048.
pub const GETBUF: u32 = 65536;

/// Read-only view of the process state (the host's snapshot during exec).
pub trait StateRead {
    fn get(&self, key: &str) -> Option<Vec<u8>>;
}

/// Host glue for wasm artifacts: the `env.hb_get` import, a bump arena for
/// host↔module buffers, and the exec/validate entry helpers. Compiled only
/// into wasm32 artifacts (native tests use their own state maps).
#[cfg(target_arch = "wasm32")]
pub mod host {
    use super::{Envelope, ExecOut, StateRead, GETBUF};
    use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    #[link(wasm_import_module = "env")]
    extern "C" {
        fn hb_get(key_ptr: *const u8, key_len: usize, out_ptr: *mut u8) -> u32;
    }

    const MISSING: u32 = 0xFFFF_FFFF;
    const TOO_LARGE: u32 = 0xFFFF_FFFE;

    /// State backed by the host snapshot for the current call.
    pub struct HostState;

    impl StateRead for HostState {
        fn get(&self, key: &str) -> Option<Vec<u8>> {
            thread_local! {
                static SCRATCH: std::cell::RefCell<Vec<u8>> =
                    std::cell::RefCell::new(vec![0u8; GETBUF as usize]);
            }
            SCRATCH.with(|cell| {
                let mut buf = cell.borrow_mut();
                let n = unsafe { hb_get(key.as_ptr(), key.len(), buf.as_mut_ptr()) };
                match n {
                    MISSING => None,
                    // An oversized value must never read as "missing" —
                    // that would silently zero a ledger. Trap instead.
                    TOO_LARGE => panic!("hb: state value exceeds the declared hb_get buffer"),
                    n if (n as usize) <= buf.len() => Some(buf[..n as usize].to_vec()),
                    _ => panic!("hb: hb_get returned an invalid length"),
                }
            })
        }
    }

    // Bump arena for host↔module buffers: the host's reset → alloc → write
    // → exec dance means input and result each live until the next call.
    const ARENA_CAP: usize = 1 << 18; // 256 KiB
    static mut ARENA: [u8; ARENA_CAP] = [0; ARENA_CAP];
    static ARENA_POS: AtomicUsize = AtomicUsize::new(0);

    /// Allocate `size` bytes from the bump arena (null on exhaustion — the
    /// host surfaces a failed input write as an execution error).
    pub fn alloc(size: usize) -> *mut u8 {
        let pos = ARENA_POS.load(Relaxed);
        if size > ARENA_CAP - pos {
            return core::ptr::null_mut();
        }
        let base = unsafe { core::ptr::addr_of_mut!(ARENA) }.cast::<u8>();
        ARENA_POS.store(pos + size, Relaxed);
        unsafe { base.add(pos) }
    }

    /// Reset the arena — called by the host before every input write.
    pub fn reset() {
        ARENA_POS.store(0, Relaxed);
    }

    /// Copy a result buffer into the arena, returning (ptr, len). One
    /// fresh-arena retry covers "previous buffers filled the arena"; a
    /// buffer larger than the arena itself falls back to a tiny error
    /// result (never a trap — the error must reach the host as a normal
    /// failed execution).
    fn arena_copy(bytes: &[u8]) -> (*mut u8, usize) {
        for _ in 0..2 {
            let p = alloc(bytes.len());
            if !p.is_null() {
                unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len()) };
                return (p, bytes.len());
            }
            reset();
        }
        let fb = ExecOut::err("hb: result buffer exhausted").encode();
        let p = alloc(fb.len()); // arena is empty now; fb is tiny
        unsafe { core::ptr::copy_nonoverlapping(fb.as_ptr(), p, fb.len()) };
        (p, fb.len())
    }

    // The exec result header: exec returns ONE wasm value — a pointer to
    // [u32 outPtr][u32 outLen] (little-endian). Rust's C ABI lowers a
    // multi-word return through a hidden sret parameter (3 params + 0
    // results), and AssemblyScript and TinyGo cannot express a multi-value
    // return at all — one shape, one host decode, deterministic per artifact.
    static mut EXEC_HDR: [u32; 2] = [0; 2];

    /// Exec entry: parse the envelope, run the process handler, encode the
    /// result buffer into the arena, and return a pointer to the 8-byte
    /// result header [u32 outPtr][u32 outLen] the host reads back.
    pub fn exec(
        input_ptr: *mut u8,
        input_len: usize,
        handle: fn(&Envelope) -> ExecOut,
    ) -> usize {
        let input = unsafe { core::slice::from_raw_parts(input_ptr, input_len) };
        let out = match Envelope::parse(input) {
            Ok(env) => handle(&env),
            Err(e) => ExecOut::err(e),
        };
        let (p, n) = arena_copy(&out.encode());
        unsafe {
            let hdr = core::ptr::addr_of_mut!(EXEC_HDR);
            (*hdr)[0] = p as u32;
            (*hdr)[1] = n as u32;
            hdr as usize
        }
    }

    /// Validate entry: parse the envelope and run the process's state-free
    /// admission checks. 0 = acceptable, nonzero = refuse at the door.
    pub fn validate(
        input_ptr: *mut u8,
        input_len: usize,
        check: fn(&Envelope) -> Result<(), String>,
    ) -> i32 {
        let input = unsafe { core::slice::from_raw_parts(input_ptr, input_len) };
        match Envelope::parse(input).and_then(|env| check(&env)) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    }
}
