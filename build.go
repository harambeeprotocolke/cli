package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/wasmvm"
)

// cmdBuild is the developer's source → gated artifact → chain loop (W4c):
//
//	hb build [dir] [-o out.wasm] [-node URL] [-deploy pid -state k=v,...]
//
// The project's MANIFEST is the only place language lives (SDD §20 — the
// chain never detects languages): Cargo.toml → cargo, package.json → asc,
// go.mod → TinyGo, mirroring wasm/build.sh. The artifact then runs through
// the pack-time admission the runtime enforces — wasmvm.GateArtifact
// (imports ⊆ env.hb_get, full ABI v1 export surface, hb_abi() == 1,
// instantiation under the host's memory cap) and wasmvm.ABISmoke (envelope
// vectors, byte-exact determinism, hb_validate ∈ {0,1}) — before it is
// content-addressed. With -node the gate-passed bytes are stored there
// (POST /api/v1/module) and the node's returned id must equal the local
// hash (I-PKG-2); with -deploy a process spawns from that module id.
//
// stdout = one JSON object (text in, JSON out); progress goes to stderr.
func cmdBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	nodeURL := fs.String("node", "", "running node URL: store the gated artifact there (POST /api/v1/module)")
	deployID := fs.String("deploy", "", "process id to deploy from the stored module (requires -node)")
	stateStr := fs.String("state", "", "initial state for -deploy: comma-separated k=v pairs")
	outPath := fs.String("o", "", "copy the gated artifact to this path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir := fs.Arg(0)
	if dir == "" {
		dir = "."
	}
	if *deployID != "" && *nodeURL == "" {
		return fmt.Errorf("build: -deploy requires -node")
	}
	state, err := parseStatePairs(*stateStr)
	if err != nil {
		return err
	}

	// 1. Manifest → toolchain → artifact path.
	target, err := compileProject(dir)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(target.artifact)
	if err != nil {
		return fmt.Errorf("build: artifact %s: %w", target.artifact, err)
	}

	// 2. Pack-time admission: refuse before content-addressing.
	ctx := context.Background()
	if err := wasmvm.GateArtifact(ctx, raw); err != nil {
		return fmt.Errorf("artifact gate: %w", err)
	}
	if err := wasmvm.ABISmoke(ctx, raw); err != nil {
		return fmt.Errorf("abi smoke: %w", err)
	}
	moduleID := hash.Sum256(raw)
	result := map[string]any{
		"ok":        true,
		"language":  target.lang,
		"artifact":  target.artifact,
		"bytes":     len(raw),
		"module_id": hex.EncodeToString(moduleID[:]),
		"gate":      "ok",
		"smoke":     "ok",
	}
	fmt.Fprintf(os.Stderr, "→ gate + abi smoke: ok (%d bytes)\n", len(raw))

	// 3. Optional local copy.
	if *outPath != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			return fmt.Errorf("build: %w", err)
		}
		if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
			return fmt.Errorf("build: %w", err)
		}
		result["copied"] = *outPath
	}

	// 4. Optional store on a running node — same bytes, same id (I-PKG-2).
	if *nodeURL != "" {
		remoteID, err := storeModule(*nodeURL, raw)
		if err != nil {
			return fmt.Errorf("build: store: %w", err)
		}
		local := hex.EncodeToString(moduleID[:])
		if remoteID != local {
			return fmt.Errorf("build: node stored %s, want %s (same bytes must hash equal)", remoteID, local)
		}
		result["stored"] = map[string]any{"node": *nodeURL, "module_id": remoteID}
		fmt.Fprintf(os.Stderr, "→ stored on %s\n", *nodeURL)
	}

	// 5. Optional deploy: the process registers from the stored module id.
	if *deployID != "" {
		resp, err := deployFromModule(*nodeURL, *deployID, moduleID, state)
		if err != nil {
			return fmt.Errorf("build: deploy: %w", err)
		}
		result["deploy"] = resp
		fmt.Fprintf(os.Stderr, "→ deployed %s\n", *deployID)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(result)
}

// compileTarget is one detected project: the language (display only — the
// chain never sees it) and the artifact the toolchain produced.
type compileTarget struct {
	lang     string
	artifact string
}

// compileProject detects the manifest and drives the toolchain. Commands
// mirror wasm/build.sh exactly so `hb build` and the reference rebuild
// produce the same artifacts.
func compileProject(dir string) (compileTarget, error) {
	switch {
	case fileExists(filepath.Join(dir, "Cargo.toml")):
		crate, err := cargoPackageName(dir)
		if err != nil {
			return compileTarget{}, err
		}
		// Cargo names cdylib artifacts with underscores.
		artifact := filepath.Join(dir, "target", "wasm32-unknown-unknown", "release",
			strings.ReplaceAll(crate, "-", "_")+".wasm")
		if err := runTool(dir, "cargo", "build", "--release", "--target", "wasm32-unknown-unknown"); err != nil {
			return compileTarget{}, err
		}
		return compileTarget{lang: "rust", artifact: artifact}, nil

	case fileExists(filepath.Join(dir, "package.json")):
		if !fileExists(filepath.Join(dir, "assembly", "index.ts")) {
			return compileTarget{}, fmt.Errorf("build: AssemblyScript project: expected entry assembly/index.ts")
		}
		// hbAbort is part of the contract: AS's default abort imports
		// env.abort, which the gate would (correctly) refuse.
		if err := runTool(dir, "npx", "asc", "assembly/index.ts",
			"--outFile", "build/module.wasm", "--optimize",
			"--use", "abort=assembly/index/hbAbort"); err != nil {
			return compileTarget{}, err
		}
		return compileTarget{lang: "assemblyscript", artifact: filepath.Join(dir, "build", "module.wasm")}, nil

	case fileExists(filepath.Join(dir, "go.mod")):
		tinygo, err := tinygoBin()
		if err != nil {
			return compileTarget{}, err
		}
		if err := runTool(dir, tinygo, "build", "-o", "build/module.wasm",
			"-target", "wasm-unknown", "-no-debug", "."); err != nil {
			return compileTarget{}, err
		}
		return compileTarget{lang: "golang", artifact: filepath.Join(dir, "build", "module.wasm")}, nil

	default:
		return compileTarget{}, fmt.Errorf(
			"build: no manifest in %s (want Cargo.toml → cargo, package.json → asc, go.mod → TinyGo)", dir)
	}
}

// cargoPackageName reads [package] name — the artifact filename cargo will
// emit (dashes become underscores).
func cargoPackageName(dir string) (string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "Cargo.toml"))
	if err != nil {
		return "", err
	}
	inPackage := false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			inPackage = line == "[package]"
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !inPackage || !ok || strings.TrimSpace(key) != "name" {
			continue
		}
		v := strings.TrimSpace(value)
		if len(v) >= 2 && v[0] == '"' {
			if j := strings.LastIndex(v, `"`); j > 0 {
				return v[1:j], nil
			}
		}
	}
	return "", fmt.Errorf("build: no [package] name in %s/Cargo.toml", dir)
}

// tinygoBin resolves TinyGo: $TINYGO, then the reference install at
// $HOME/tinygo/bin/tinygo (wasm/build.sh's default), then PATH.
func tinygoBin() (string, error) {
	if e := os.Getenv("TINYGO"); e != "" {
		return e, nil
	}
	home, err := os.UserHomeDir()
	if err == nil {
		bin := "tinygo"
		if runtime.GOOS == "windows" {
			bin += ".exe"
		}
		p := filepath.Join(home, "tinygo", "bin", bin)
		if fileExists(p) {
			return p, nil
		}
	}
	return "tinygo", nil // PATH — exec reports a clear error if absent
}

// runTool runs one toolchain command, echoing progress to stderr and
// returning the command's output tail on failure.
func runTool(dir, name string, args ...string) error {
	fmt.Fprintf(os.Stderr, "→ %s %s\n", name, strings.Join(args, " "))
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	const tail = 8 << 10
	if len(out) > tail {
		out = out[len(out)-tail:]
	}
	return fmt.Errorf("build: %s %s: %w\n%s", name, strings.Join(args, " "), err, out)
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// parseStatePairs parses `-state k=v,k2=v2` into the deploy initial state.
func parseStatePairs(s string) (map[string]string, error) {
	if s == "" {
		return nil, nil
	}
	out := map[string]string{}
	for _, kv := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("build: state %q is not k=v", kv)
		}
		out[strings.TrimSpace(k)] = v
	}
	return out, nil
}

// storeModule POSTs the artifact bytes to the node's module store and
// returns the id the node content-addressed them to.
func storeModule(nodeURL string, artifact []byte) (string, error) {
	resp, err := hbPost(nodeURL, "/api/v1/module", "application/wasm", artifact)
	if err != nil {
		return "", err
	}
	var out struct {
		ModuleID string `json:"module_id"`
		Bytes    int    `json:"bytes"`
	}
	if err := json.Unmarshal(resp, &out); err != nil {
		return "", fmt.Errorf("bad response: %w", err)
	}
	return out.ModuleID, nil
}

// deployFromModule spawns the process from the stored module id and returns
// the node's deploy response (txid, fee — amounts already strings there).
func deployFromModule(nodeURL, pid string, moduleID hash.H256, state map[string]string) (map[string]any, error) {
	body := map[string]any{
		"id":            pid,
		"module_format": wasmvm.ModuleFormatWasm,
		"module_id":     hex.EncodeToString(moduleID[:]),
	}
	if len(state) > 0 {
		body["state"] = state
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	resp, err := hbPost(nodeURL, "/api/v1/deploy", "application/json", raw)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(resp, &out); err != nil {
		return nil, fmt.Errorf("bad response: %w", err)
	}
	return out, nil
}

// hbClient is the CLI's HTTP client: 2xx returns the body — the endpoints
// speak JSON in, JSON out.
var hbClient = &http.Client{Timeout: 60 * time.Second}

func hbPost(nodeURL, path, contentType string, body []byte) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(nodeURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", contentType)
	return hbDo(req)
}

func hbGet(nodeURL, path string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, strings.TrimRight(nodeURL, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	return hbDo(req)
}

func hbDo(req *http.Request) ([]byte, error) {
	resp, err := hbClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(out)))
	}
	return out, nil
}
