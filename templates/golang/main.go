//go:build tinygo

// Harambee hello process (TinyGo) — ABI v1 conformance template.
//
// Same golden behavior as hello-rust and hello-as: the Go conformance
// suite in core/wasmvm runs all three artifacts against identical vectors
// and demands identical bytes.
//
// Protocol (Data string in, result buffer out):
//
//	ping        → "pong"
//	whoami      → {"from":...,"fromProcess":...,...} (exact JSON)
//	echo-tags   → "<count>:<k>=<v>,..." (envelope order — host-sorted)
//	set k=v     → "ok" + diff {k→v} + writes [k]
//	get k       → value | "missing" + reads [k]
//	emit        → "ok" + emission {hb, transfer, "hello world 7", X-Hello:1}
//	boom        → error "hello: boom"
//	anything    → error 'hello: unknown action "<first>"'
//
// Exports: hb_abi, alloc, reset, exec, hb_validate. Only import: env.hb_get.
// exec returns a pointer to an 8-byte header [u32 outPtr][u32 outLen] —
// Go's export ABI is single-value, so the host accepts either result shape
// (deterministic per artifact bytes).
package main

import "unsafe"

// TinyGo needs the Go toolchain's wasm import pragma; freestanding
// wasm-unknown target, no WASI, no clock, no entropy.
//
//go:wasmimport env hb_get
func hb_get(keyPtr unsafe.Pointer, keyLen uint32, outPtr uint32) uint32

const (
	missing  = 0xffffffff
	getBufSz = 2048
)

var (
	getBuf [getBufSz]byte
	inBuf  []byte // pinned input (package var keeps it alive across the call)
	outBuf []byte // pinned result
	hdr    [8]byte
)

// ─── wasm exports (the ABI v1 surface) ──────────────────────────────────────

//export hb_abi
func hb_abi() uint32 { return 1 }

//export alloc
func alloc(size uint32) uint32 {
	if size == 0 {
		size = 1 // &inBuf[0] must be valid even for empty input
	}
	inBuf = make([]byte, size)
	return uint32(uintptr(unsafe.Pointer(&inBuf[0])))
}

//export reset
func reset() {
	inBuf = nil
	outBuf = nil
}

//export exec
func exec(ptr uint32, size uint32) uint32 {
	in := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(ptr))), size)
	e, perr := parseEnvelope(in)
	var out []byte
	if perr != "" {
		out = encodeErr(perr)
	} else {
		out = run(e)
	}
	outBuf = out
	putU32(hdr[0:4], uint32(uintptr(unsafe.Pointer(&outBuf[0]))))
	putU32(hdr[4:8], uint32(len(outBuf)))
	return uint32(uintptr(unsafe.Pointer(&hdr[0])))
}

//export hb_validate
func hb_validate(ptr uint32, size uint32) int32 {
	in := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(ptr))), size)
	e, perr := parseEnvelope(in)
	if perr != "" {
		return 1
	}
	if parseOp(e.data).err != "" {
		return 1
	}
	return 0
}

func main() {}

// ─── envelope ───────────────────────────────────────────────────────────────

type env struct {
	data        string
	from        string
	fromProcess string
	parent      string
	emitIndex   uint64
	timestamp   int64
	nonce       uint64
	tags        [][2]string
}

type reader struct {
	b []byte
	i int
}

func (r *reader) take(n int) ([]byte, bool) {
	if r.i+n > len(r.b) {
		return nil, false
	}
	s := r.b[r.i : r.i+n]
	r.i += n
	return s, true
}

func (r *reader) u32() (uint32, bool) {
	s, ok := r.take(4)
	if !ok {
		return 0, false
	}
	return le32(s), true
}

func (r *reader) u64() (uint64, bool) {
	s, ok := r.take(8)
	if !ok {
		return 0, false
	}
	return le64(s), true
}

// str reads a length-prefixed UTF-8 field (every envelope field is prefixed).
func (r *reader) str() (string, bool) {
	n, ok := r.u32()
	if !ok {
		return "", false
	}
	s, ok := r.take(int(n))
	if !ok {
		return "", false
	}
	return string(s), true
}

// fixedHex reads a length-prefixed fixed byte field as lowercase hex.
func (r *reader) fixedHex() (string, bool) {
	n, ok := r.u32()
	if !ok {
		return "", false
	}
	s, ok := r.take(int(n))
	if !ok {
		return "", false
	}
	return hex(s), true
}

const hexDigits = "0123456789abcdef"

func hex(b []byte) string {
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, hexDigits[c>>4], hexDigits[c&15])
	}
	return string(out)
}

func parseEnvelope(b []byte) (env, string) {
	var e env
	r := reader{b: b}
	var ok bool
	if e.data, ok = r.str(); !ok {
		return e, "hello: malformed envelope"
	}
	if e.from, ok = r.fixedHex(); !ok {
		return e, "hello: malformed envelope"
	}
	if e.fromProcess, ok = r.str(); !ok {
		return e, "hello: malformed envelope"
	}
	if _, ok = r.str(); !ok { // process_id — unused by hello
		return e, "hello: malformed envelope"
	}
	if e.parent, ok = r.fixedHex(); !ok {
		return e, "hello: malformed envelope"
	}
	var u uint64
	if u, ok = r.u64(); !ok {
		return e, "hello: malformed envelope"
	}
	e.emitIndex = u
	if u, ok = r.u64(); !ok {
		return e, "hello: malformed envelope"
	}
	e.timestamp = int64(u)
	if e.nonce, ok = r.u64(); !ok {
		return e, "hello: malformed envelope"
	}
	var tc uint32
	if tc, ok = r.u32(); !ok {
		return e, "hello: malformed envelope"
	}
	if tc > 1024 {
		return e, "hello: malformed envelope"
	}
	for i := uint32(0); i < tc; i++ {
		k, ok1 := r.str()
		v, ok2 := r.str()
		if !ok1 || !ok2 {
			return e, "hello: malformed envelope"
		}
		e.tags = append(e.tags, [2]string{k, v})
	}
	return e, ""
}

// ─── operation parsing (state-free — shared by exec and hb_validate) ────────

const (
	opPing = iota
	opWhoami
	opEchoTags
	opEmit
	opBoom
	opSet
	opGet
)

type op struct {
	code int
	a, b string
	err  string
}

func parseOp(data string) op {
	data = trimSpace(data)
	if data == "" {
		return op{err: "hello: empty action"}
	}
	t := fields(data)
	first := t[0]
	badUsage := func() op {
		return op{err: `hello: bad usage for "` + data + `"`}
	}
	switch first {
	case "ping":
		if len(t) == 1 {
			return op{code: opPing}
		}
		return badUsage()
	case "whoami":
		if len(t) == 1 {
			return op{code: opWhoami}
		}
		return badUsage()
	case "echo-tags":
		if len(t) == 1 {
			return op{code: opEchoTags}
		}
		return badUsage()
	case "emit":
		if len(t) == 1 {
			return op{code: opEmit}
		}
		return badUsage()
	case "boom":
		if len(t) == 1 {
			return op{code: opBoom}
		}
		return badUsage()
	case "set":
		if len(t) == 2 {
			if idx := indexByte(t[1], '='); idx > 0 {
				return op{code: opSet, a: t[1][:idx], b: t[1][idx+1:]}
			}
			return op{err: "hello: set requires key=value"}
		}
		return badUsage()
	case "get":
		if len(t) == 2 {
			return op{code: opGet, a: t[1]}
		}
		return badUsage()
	default:
		return op{err: `hello: unknown action "` + first + `"`}
	}
}

// ─── result writer (mirrors the ABI v1 result buffer) ───────────────────────

type emis struct {
	target, action, data string
	sync                 uint32
	tags                 [][2]string
}

type writer struct{ b []byte }

func (w *writer) u32(v uint32) { w.b = append(w.b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24)) }

func (w *writer) str(s string) {
	w.u32(uint32(len(s)))
	w.b = append(w.b, s...)
}

// encodeErr writes the error section only — the host stops there (no tail).
func encodeErr(msg string) []byte {
	var w writer
	w.str(msg)
	return w.b
}

func sections(outs string, diff [][2]string, reads, writes []string, em []emis) []byte {
	var w writer
	w.u32(0) // err_len = 0
	w.str(outs)
	w.u32(uint32(len(diff)))
	for _, kv := range diff {
		w.str(kv[0])
		w.str(kv[1])
	}
	w.u32(uint32(len(reads)))
	for _, r := range reads {
		w.str(r)
	}
	w.u32(uint32(len(writes)))
	for _, v := range writes {
		w.str(v)
	}
	w.u32(uint32(len(em)))
	for _, e := range em {
		w.str(e.target)
		w.str(e.action)
		w.str(e.data)
		w.u32(e.sync)
		w.u32(uint32(len(e.tags)))
		for _, kv := range e.tags {
			w.str(kv[0])
			w.str(kv[1])
		}
	}
	return w.b
}

// ─── state (env.hb_get) ─────────────────────────────────────────────────────

// stateGet returns (value, found).
func stateGet(key string) (string, bool) {
	kb := []byte(key)
	n := hb_get(unsafe.Pointer(&kb[0]), uint32(len(kb)), uint32(uintptr(unsafe.Pointer(&getBuf[0]))))
	if n == missing {
		return "", false
	}
	if n > getBufSz {
		panic("hello: state value exceeds get buffer") // deterministic trap
	}
	return string(getBuf[:n]), true
}

// ─── dispatch ───────────────────────────────────────────────────────────────

func run(e env) []byte {
	o := parseOp(e.data)
	if o.err != "" {
		return encodeErr(o.err)
	}
	switch o.code {
	case opPing:
		return sections("pong", nil, nil, nil, nil)
	case opWhoami:
		return sections(whoamiJSON(e), nil, nil, nil, nil)
	case opEchoTags:
		return sections(echoTags(e), nil, nil, nil, nil)
	case opSet:
		return sections("ok", [][2]string{{o.a, o.b}}, nil, []string{o.a}, nil)
	case opGet:
		v, found := stateGet(o.a)
		if !found {
			v = "missing"
		}
		return sections(v, nil, []string{o.a}, nil, nil)
	case opEmit:
		return sections("ok", nil, nil, nil, []emis{{
			target: "hb", action: "transfer", data: "hello world 7", sync: 0,
			tags: [][2]string{{"X-Hello", "1"}},
		}})
	case opBoom:
		return encodeErr("hello: boom")
	}
	return encodeErr("hello: unreachable")
}

func whoamiJSON(e env) string {
	var b []byte
	b = append(b, `{"from":"`...)
	b = append(b, e.from...)
	b = append(b, `","fromProcess":"`...)
	b = append(b, e.fromProcess...)
	b = append(b, `","parent":"`...)
	b = append(b, e.parent...)
	b = append(b, `","emitIndex":`...)
	b = appendUint(b, e.emitIndex)
	b = append(b, `,"timestamp":`...)
	b = appendInt(b, e.timestamp)
	b = append(b, `,"nonce":`...)
	b = appendUint(b, e.nonce)
	b = append(b, '}')
	return string(b)
}

func echoTags(e env) string {
	var b []byte
	b = appendUint(b, uint64(len(e.tags)))
	b = append(b, ':')
	for i, kv := range e.tags {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, kv[0]...)
		b = append(b, '=')
		b = append(b, kv[1]...)
	}
	return string(b)
}

// ─── small helpers (avoid fmt/reflect — keeps the artifact tiny) ────────────

func appendUint(b []byte, v uint64) []byte {
	if v == 0 {
		return append(b, '0')
	}
	var tmp [20]byte
	i := len(tmp)
	for v > 0 {
		i--
		tmp[i] = byte('0' + v%10)
		v /= 10
	}
	return append(b, tmp[i:]...)
}

func appendInt(b []byte, v int64) []byte {
	if v < 0 {
		return append(append(b, '-'), appendUint(nil, uint64(-v))...)
	}
	return appendUint(b, uint64(v))
}

func le32(b []byte) uint32 {
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
}

func le64(b []byte) uint64 {
	return uint64(le32(b)) | uint64(le32(b[4:]))<<32
}

func putU32(b []byte, v uint32) {
	b[0], b[1], b[2], b[3] = byte(v), byte(v>>8), byte(v>>16), byte(v>>24)
}

// trimSpace / fields / indexByte: tiny local versions so we don't pull the
// whole strings package into the artifact (freestanding target).
func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && isSpace(s[start]) {
		start++
	}
	for end > start && isSpace(s[end-1]) {
		end--
	}
	return s[start:end]
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'
}

func fields(s string) []string {
	var out []string
	start := -1
	for i := 0; i <= len(s); i++ {
		if i == len(s) || isSpace(s[i]) {
			if start >= 0 {
				out = append(out, s[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
	}
	return out
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}
