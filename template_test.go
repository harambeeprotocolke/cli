package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// TestTemplatesMatchHelloSources pins the embedded scaffold templates to the
// reference implementations the cross-language conformance suite validates
// (core/wasmvm: hello ×3 + vault). The scaffold IS those sources — when the
// ABI plumbing or the golden protocol changes, both must move together.
// Manifest files (Cargo.toml, package.json, go.mod) differ by design: they
// carry the {{NAME}} scaffold placeholder and hb build's output paths.
func TestTemplatesMatchHelloSources(t *testing.T) {
	// The reference sources live in the core repo (wasm/). Look for them in a
	// side-by-side checkout or through HB_CORE_WASM_DIR; skip when absent.
	refRoot := os.Getenv("HB_CORE_WASM_DIR")
	if refRoot == "" {
		for _, cand := range []string{"../wasm", "../core/wasm"} {
			if st, err := os.Stat(cand); err == nil && st.IsDir() {
				refRoot = cand
				break
			}
		}
	}
	if refRoot == "" {
		t.Skip("reference wasm sources not found — check out the core repo beside this repo or set HB_CORE_WASM_DIR")
	}

	cases := []struct{ template, reference string }{
		{"templates/rust/src/lib.rs", filepath.Join(refRoot, "hello-rust/src/lib.rs")},
		{"templates/rust/abi/Cargo.toml", filepath.Join(refRoot, "abi/Cargo.toml")},
		{"templates/assemblyscript/assembly/index.ts", filepath.Join(refRoot, "hello-as/assembly/index.ts")},
		{"templates/golang/main.go", filepath.Join(refRoot, "hello-go/main.go")},
	}
	for _, c := range cases {
		want, err := os.ReadFile(c.reference)
		if err != nil {
			t.Errorf("reference %s: %v", c.reference, err)
			continue
		}
		got, err := os.ReadFile(c.template)
		if err != nil {
			t.Errorf("template %s: %v", c.template, err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("template %s drifted from %s — re-copy it", c.template, c.reference)
		}
	}

	// Directory pins: every source file of the vendored abi crate must
	// exist byte-identical (walk the REFERENCE so new files are pinned too).
	refDir, tmplDir := filepath.Join(refRoot, "abi/src"), "templates/rust/abi/src"
	entries, err := os.ReadDir(refDir)
	if err != nil {
		t.Fatalf("reference dir %s: %v", refDir, err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		want, err := os.ReadFile(filepath.Join(refDir, e.Name()))
		if err != nil {
			t.Errorf("reference %s: %v", e.Name(), err)
			continue
		}
		got, err := os.ReadFile(filepath.Join(tmplDir, e.Name()))
		if err != nil {
			t.Errorf("template abi/src/%s missing: %v", e.Name(), err)
			continue
		}
		if !bytes.Equal(got, want) {
			t.Errorf("template %s drifted from %s — re-copy it", e.Name(), e.Name())
		}
	}
}

// TestScaffoldName: toolchain-safe project names from directory names.
func TestScaffoldName(t *testing.T) {
	cases := map[string]string{
		"My Vault":     "my-vault",
		"123proc":      "hb-123proc",
		"darkseid":     "darkseid",
		"..":           "hb-process",
		"Vault.App":    "vault-app",
		"good_name-99": "good_name-99",
	}
	for in, want := range cases {
		if got := scaffoldName(in); got != want {
			t.Errorf("scaffoldName(%q) = %q, want %q", in, got, want)
		}
	}
}
