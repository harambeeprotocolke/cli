//go:build !tinygo

package main

// The real entry point lives in main.go, which is compiled only by TinyGo
// (it uses //go:wasmimport and a freestanding wasm target). This stub keeps
// the scaffold directory type-checkable by ordinary `go test ./...`; TinyGo
// excludes it via the !tinygo constraint.
func main() {}
