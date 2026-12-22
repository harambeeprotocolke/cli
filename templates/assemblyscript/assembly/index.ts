/**
 * Harambee hello process (AssemblyScript) — ABI v1 conformance template.
 *
 * Same golden behavior as hello-rust and hello-go: the Go conformance
 * suite in `core/wasmvm` runs all three artifacts against identical
 * vectors and demands identical bytes.
 *
 * Protocol (Data string in, result buffer out):
 *   ping        → "pong"
 *   whoami      → {"from":...,"fromProcess":...,...} (exact JSON)
 *   echo-tags   → "<count>:<k>=<v>,..." (envelope order — host-sorted)
 *   set k=v     → "ok" + diff {k→v} + writes [k]
 *   get k       → value | "missing" + reads [k]
 *   emit        → "ok" + emission {hb, transfer, "hello world 7", X-Hello:1}
 *   boom        → error "hello: boom"
 *   anything    → error 'hello: unknown action "<first>"'
 *
 * Exports: hb_abi, alloc, reset, exec, hb_validate. Only import: env.hb_get.
 * exec returns a pointer to an 8-byte header [u32 outPtr][u32 outLen] —
 * AssemblyScript can't return the native (i32, i32) pair, so the host
 * accepts either result shape (deterministic per artifact bytes).
 */

// ─── host contract ───────────────────────────────────────────────────────────

// Buffers the host reads back stay pinned until the next reset (the host
// always does reset → alloc → write → exec, then reads the result).
let pinned: Uint8Array[] = [];

// Host default get buffer: no hb_getbuf export → values ≤ 2048 bytes.
const GETBUF: u32 = 2048;

@external("env", "hb_get")
declare function hb_get(keyPtr: usize, keyLen: u32, outPtr: usize): u32;

/**
 * AssemblyScript's default `abort` would be an `env.abort` import, which
 * is outside the module allowlist ({env.hb_get} only). Providing abort
 * with the builtin's exact signature shadows the import; the compiler's
 * abort path then lowers to a trap the host surfaces as a failed execution.
 */
/**
 * AssemblyScript's default `abort` would be an `env.abort` import, which
 * is outside the module allowlist ({env.hb_get} only). The build aliases
 * the builtin onto this function (`--use abort=hbAbort`); every would-be
 * abort then lowers to a trap the host surfaces as a failed execution.
 */
function hbAbort(
  message: string | null = null,
  fileName: string | null = null,
  lineNumber: u32 = 0,
  columnNumber: u32 = 0
): void {
  unreachable();
}

export function hb_abi(): u32 {
  return 1;
}

export function alloc(size: u32): usize {
  const buf = new Uint8Array(<i32>size);
  pinned.push(buf);
  return buf.dataStart;
}

export function reset(): void {
  pinned = [];
}

// ─── envelope ────────────────────────────────────────────────────────────────

const HEX: string = "0123456789abcdef";

function hexAt(p: usize, n: u32): string {
  let s = "";
  for (let i: u32 = 0; i < n; i++) {
    const b = load<u8>(p + <usize>i);
    s += HEX.charAt(<i32>(b >> 4)) + HEX.charAt(<i32>(b & 15));
  }
  return s;
}

class Reader {
  p: usize;
  end: usize;
  constructor(ptr: usize, len: u32) {
    this.p = ptr;
    this.end = ptr + <usize>len;
  }
  u32(): u32 {
    const v = load<u32>(this.p);
    this.p += 4;
    return v;
  }
  u64(): u64 {
    const v = load<u64>(this.p);
    this.p += 8;
    return v;
  }
  /** Length-prefixed UTF-8 field (every envelope field is prefixed). */
  str(): string {
    const n = this.u32();
    const s = String.UTF8.decodeUnsafe(this.p, n);
    this.p += <usize>n;
    return s;
  }
  /** Length-prefixed fixed bytes → hex (from / parent_tx). */
  fixedHex(expect: u32): string {
    const n = this.u32();
    const s = hexAt(this.p, n);
    this.p += <usize>n;
    return s;
  }
}

class Env {
  data: string = "";
  from: string = "";
  fromProcess: string = "";
  parent: string = "";
  emitIndex: u64 = 0;
  timestamp: i64 = 0;
  nonce: u64 = 0;
  tagsK: string[] = [];
  tagsV: string[] = [];
}

function parseEnv(ptr: usize, len: u32): Env {
  const r = new Reader(ptr, len);
  const e = new Env();
  e.data = r.str();
  e.from = r.fixedHex(32);
  e.fromProcess = r.str();
  r.str(); // process_id — unused by hello
  e.parent = r.fixedHex(32);
  e.emitIndex = r.u64();
  e.timestamp = r.u64();
  e.nonce = r.u64();
  const tc = r.u32();
  for (let i: u32 = 0; i < tc; i++) {
    e.tagsK.push(r.str());
    e.tagsV.push(r.str());
  }
  return e;
}

// ─── operation parsing (state-free — shared by exec and hb_validate) ─────────

const OP_PING: i32 = 0;
const OP_WHOAMI: i32 = 1;
const OP_ECHO_TAGS: i32 = 2;
const OP_EMIT: i32 = 3;
const OP_BOOM: i32 = 4;
const OP_SET: i32 = 5;
const OP_GET: i32 = 6;

class Parsed {
  code: i32 = -1;
  a: string = "";
  b: string = "";
  err: string = "";
}

function badUsage(r: Parsed, data: string): Parsed {
  r.err = 'hello: bad usage for "' + data + '"';
  return r;
}

function parseOp(data: string): Parsed {
  const r = new Parsed();
  if (data.length == 0) {
    r.err = "hello: empty action";
    return r;
  }
  // split_whitespace semantics for simple space-separated actions.
  const raw = data.split(" ");
  const t: string[] = [];
  for (let i = 0; i < raw.length; i++) {
    if (raw[i].length > 0) t.push(raw[i]);
  }
  const first = t[0];
  const n = t.length;
  switch (first) {
    case "ping":
      if (n == 1) { r.code = OP_PING; return r; }
      return badUsage(r, data);
    case "whoami":
      if (n == 1) { r.code = OP_WHOAMI; return r; }
      return badUsage(r, data);
    case "echo-tags":
      if (n == 1) { r.code = OP_ECHO_TAGS; return r; }
      return badUsage(r, data);
    case "emit":
      if (n == 1) { r.code = OP_EMIT; return r; }
      return badUsage(r, data);
    case "boom":
      if (n == 1) { r.code = OP_BOOM; return r; }
      return badUsage(r, data);
    case "set": {
      if (n == 2) {
        const eq = t[1].indexOf("=");
        if (eq > 0) {
          r.code = OP_SET;
          r.a = t[1].substring(0, eq);
          r.b = t[1].substring(eq + 1);
          return r;
        }
        r.err = "hello: set requires key=value";
        return r;
      }
      return badUsage(r, data);
    }
    case "get":
      if (n == 2) { r.code = OP_GET; r.a = t[1]; return r; }
      return badUsage(r, data);
    default:
      r.err = 'hello: unknown action "' + first + '"';
      return r;
  }
}

// ─── state (env.hb_get) ──────────────────────────────────────────────────────

const getOut: Uint8Array = new Uint8Array(<i32>GETBUF);

function stateGet(key: string): string | null {
  const kb = String.UTF8.encode(key);
  const n = <u32>kb.byteLength;
  const kn = hb_get(changetype<usize>(kb), n, getOut.dataStart);
  if (kn == 0xffffffff) return null; // missing
  if (kn > GETBUF) unreachable(); // oversized → trap, never read as "missing"
  return String.UTF8.decodeUnsafe(getOut.dataStart, kn);
}

// ─── result writer ───────────────────────────────────────────────────────────

class Emis {
  target: string = "";
  action: string = "";
  data: string = "";
  sync: u32 = 0;
  tk: string[] = [];
  tv: string[] = [];
}

class Writer {
  buf: Uint8Array;
  pos: u32 = 0;
  constructor() {
    this.buf = new Uint8Array(65536);
    pinned.push(this.buf);
  }
  u32(v: u32): void {
    store<u32>(this.buf.dataStart + this.pos, v);
    this.pos += 4;
  }
  str(s: string): void {
    const b = String.UTF8.encode(s);
    const n = <u32>b.byteLength;
    this.u32(n);
    memory.copy(this.buf.dataStart + this.pos, changetype<usize>(b), n);
    this.pos += n;
  }
  /** Error section only — the host stops there (no tail), like the Rust ABI. */
  err(s: string): void {
    this.str(s);
  }
  sections(
    outputs: string,
    diffK: string[],
    diffV: string[],
    reads: string[],
    writes: string[],
    em: Emis[]
  ): void {
    this.u32(0); // err_len = 0
    this.str(outputs);
    this.u32(<u32>diffK.length);
    for (let i = 0; i < diffK.length; i++) {
      this.str(diffK[i]);
      this.str(diffV[i]);
    }
    this.u32(<u32>reads.length);
    for (let i = 0; i < reads.length; i++) this.str(reads[i]);
    this.u32(<u32>writes.length);
    for (let i = 0; i < writes.length; i++) this.str(writes[i]);
    this.u32(<u32>em.length);
    for (let i = 0; i < em.length; i++) {
      const e = em[i];
      this.str(e.target);
      this.str(e.action);
      this.str(e.data);
      this.u32(e.sync);
      this.u32(<u32>e.tk.length);
      for (let j = 0; j < e.tk.length; j++) {
        this.str(e.tk[j]);
        this.str(e.tv[j]);
      }
    }
  }
}

function run(e: Env, r: Parsed, w: Writer): void {
  if (r.code == OP_PING) {
    w.sections("pong", [], [], [], [], []);
    return;
  }
  if (r.code == OP_WHOAMI) {
    const j =
      '{"from":"' + e.from +
      '","fromProcess":"' + e.fromProcess +
      '","parent":"' + e.parent +
      '","emitIndex":' + e.emitIndex.toString() +
      ',"timestamp":' + e.timestamp.toString() +
      ',"nonce":' + e.nonce.toString() + "}";
    w.sections(j, [], [], [], [], []);
    return;
  }
  if (r.code == OP_ECHO_TAGS) {
    let s = (e.tagsK.length.toString()) + ":";
    for (let i = 0; i < e.tagsK.length; i++) {
      if (i > 0) s += ",";
      s += e.tagsK[i] + "=" + e.tagsV[i];
    }
    w.sections(s, [], [], [], [], []);
    return;
  }
  if (r.code == OP_SET) {
    w.sections("ok", [r.a], [r.b], [], [r.a], []);
    return;
  }
  if (r.code == OP_GET) {
    const v = stateGet(r.a);
    w.sections(v == null ? "missing" : <string>v, [], [], [r.a], [], []);
    return;
  }
  if (r.code == OP_EMIT) {
    const e1 = new Emis();
    e1.target = "hb";
    e1.action = "transfer";
    e1.data = "hello world 7";
    e1.sync = 0;
    e1.tk = ["X-Hello"];
    e1.tv = ["1"];
    w.sections("ok", [], [], [], [], [e1]);
    return;
  }
  if (r.code == OP_BOOM) {
    w.err("hello: boom");
    return;
  }
  // parseOp never returns code = -1 with an empty err — unreachable.
  w.err("hello: unreachable");
}

// ─── wasm exports (the ABI v1 surface) ───────────────────────────────────────

export function exec(ptr: usize, len: u32): usize {
  const e = parseEnv(ptr, len);
  const op = parseOp(e.data);
  const w = new Writer();
  if (op.err.length > 0) {
    w.err(op.err);
  } else {
    run(e, op, w);
  }
  // Result shape: pointer to [u32 outPtr][u32 outLen] (host accepts this
  // single-value header form or Rust's native (ptr, len) pair).
  const hdr = new Uint8Array(8);
  store<u32>(hdr.dataStart, w.buf.dataStart);
  store<u32>(hdr.dataStart + 4, w.pos);
  pinned.push(hdr);
  return hdr.dataStart;
}

export function hb_validate(ptr: usize, len: u32): i32 {
  const e = parseEnv(ptr, len);
  const op = parseOp(e.data);
  return op.err.length > 0 ? 1 : 0;
}
