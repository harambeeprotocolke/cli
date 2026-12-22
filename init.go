package main

import (
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The scaffold templates are the reference hello implementations (hello-rust,
// hello-as, hello-go + the shared wasm/abi crate) — cli/template_test.go pins
// them byte-for-byte to those sources so the scaffold can never drift from
// the artifacts the cross-language conformance suite validates.
//
//go:embed templates/rust templates/assemblyscript templates/golang
var templateFS embed.FS

// templateLangs maps every accepted language name/alias to its embedded
// template directory and the toolchain note `hb build` needs next.
var templateLangs = map[string]struct {
	dir  string
	next string
}{
	"rust": {
		dir:  "rust",
		next: "rustup target add wasm32-unknown-unknown   # if not already installed",
	},
	"assemblyscript": {
		dir:  "assemblyscript",
		next: "npm install                              # asc lives in devDependencies",
	},
	"golang": {
		dir:  "golang",
		next: "TinyGo: https://tinygo.org/getting-started/install/ (or $TINYGO)",
	},
}

// templateAliases normalizes the accepted spellings.
var templateAliases = map[string]string{
	"rust": "rust", "rs": "rust",
	"assemblyscript": "assemblyscript", "asc": "assemblyscript", "as": "assemblyscript",
	"golang": "golang", "go": "golang", "tinygo": "golang",
}

// cmdInit scaffolds a new process project from the reference templates:
//
//	hb init <rust|as|go> <dir>
//
// The scaffold compiles with `hb build` out of the box: same ABI v1 surface
// (hb_abi/alloc/reset/exec/hb_validate, imports ⊆ env.hb_get), same golden
// protocol the conformance suite runs. stdout = one JSON object.
func cmdInit(args []string) error {
	flags := flag.NewFlagSet("init", flag.ExitOnError)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() < 1 {
		return fmt.Errorf("usage: hb init <rust|as|go> <dir>")
	}
	key := strings.ToLower(flags.Arg(0))
	lang, ok := templateAliases[key]
	if !ok {
		return fmt.Errorf("init: unknown language %q (want rust, as, or go)", flags.Arg(0))
	}
	dir := flags.Arg(1)
	if dir == "" {
		return fmt.Errorf("usage: hb init <rust|as|go> <dir>")
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return fmt.Errorf("init: %s is not empty", dir)
	}

	name := scaffoldName(filepath.Base(filepath.Clean(dir)))
	root := "templates/" + templateLangs[lang].dir
	var written []string
	err := fs.WalkDir(templateFS, root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel := strings.TrimPrefix(path, root+"/")
		// `.tmpl` suffixes exist only to dodge the embed nested-module rule
		// (go.mod); the scaffold always writes the real filename.
		dst := filepath.Join(dir, filepath.FromSlash(strings.TrimSuffix(rel, ".tmpl")))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		b, err := templateFS.ReadFile(path)
		if err != nil {
			return err
		}
		b = []byte(strings.ReplaceAll(string(b), "{{NAME}}", name))
		if err := os.WriteFile(dst, b, 0o644); err != nil {
			return err
		}
		written = append(written, strings.TrimSuffix(rel, ".tmpl"))
		return nil
	})
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	sort.Strings(written)

	out := map[string]any{
		"ok":       true,
		"language": lang,
		"name":     name,
		"dir":      dir,
		"files":    written,
		"next": []string{
			"cd " + dir,
			templateLangs[lang].next,
			"hb build .        # gate + abi smoke, prints the module id",
		},
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// scaffoldName derives a toolchain-safe project name from the target
// directory: lowercase [a-z0-9_-], never starting with a digit (cargo crate
// rule), never empty.
func scaffoldName(base string) string {
	base = strings.ToLower(base)
	var b strings.Builder
	for _, r := range base {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		case r == ' ' || r == '.':
			b.WriteRune('-')
		}
	}
	s := strings.Trim(b.String(), "-_")
	if s == "" {
		s = "hb-process"
	}
	if s[0] < 'a' || s[0] > 'z' {
		s = "hb-" + s
	}
	return s
}
