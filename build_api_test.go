package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/wasmvm"
)

// TestModuleStoreAndDeploy is the node-side half of the hb build loop:
//
//	hb build . -node URL -deploy vault -state operator=...,owned=...
//
// POST /api/v1/module content-addresses the gate-passed artifact (I-PKG-2:
// the returned id is hash of the bytes), GET round-trips it, and
// POST /api/v1/deploy binds the spawn to that module id + initial state.
// The test drives the SAME client helpers cmdBuild uses.
func TestModuleStoreAndDeploy(t *testing.T) {
	kp, err := keys.Generate(nil)
	if err != nil {
		t.Fatalf("keys: %v", err)
	}
	nd, err := node.New("hbcli", kp, node.Options{Addr: "127.0.0.1:0"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = nd.Close() })
	mountNodeAPI(nd)
	nd.Start(context.Background())
	base := nd.Address()

	// Wait for the control surface (same probe WaitUp uses).
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := hbGet(base, "/api/v1/status"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("control surface never came up")
		}
		time.Sleep(50 * time.Millisecond)
	}

	artifact, err := os.ReadFile("../core/wasmvm/vault_module.wasm")
	if err != nil {
		t.Skipf("vault artifact absent (run wasm/build.sh): %v", err)
	}
	wantID := hash.Sum256(artifact)
	wantHex := hex.EncodeToString(wantID[:])

	// 1. Store: same bytes must hash equal on the node (I-PKG-2).
	gotHex, err := storeModule(base, artifact)
	if err != nil {
		t.Fatalf("storeModule: %v", err)
	}
	if gotHex != wantHex {
		t.Fatalf("stored id %s, want %s", gotHex, wantHex)
	}

	// 2. Roundtrip: the node serves the exact bytes back by content address.
	fetched, err := hbGet(base, "/api/v1/module?id="+gotHex)
	if err != nil {
		t.Fatalf("fetch module: %v", err)
	}
	if string(fetched) != string(artifact) {
		t.Fatalf("fetched %d bytes, want %d (identical)", len(fetched), len(artifact))
	}

	// 3. Deploy from the stored module id with initial state.
	operator := "1111111111111111111111111111111111111111111111111111111111111111"
	state := map[string]string{"operator": operator, "owned": "6000000"}
	resp, err := deployFromModule(base, "vault", wantID, state)
	if err != nil {
		t.Fatalf("deployFromModule: %v", err)
	}
	if _, ok := resp["txid"]; !ok {
		b, _ := json.Marshal(resp)
		t.Fatalf("deploy response has no txid: %s", b)
	}

	// 4. Chain fact: the registered process binds the module id, and the
	// spawn's initial state is the process state.
	p, ok := nd.Engine.GetProcess("vault")
	if !ok {
		t.Fatal("vault process not registered")
	}
	if p.ModuleID != wantID {
		t.Fatalf("process ModuleID %x, want %x", p.ModuleID, wantID)
	}
	if p.ModuleFormat != wasmvm.ModuleFormatWasm {
		t.Fatalf("process ModuleFormat %q, want wasm", p.ModuleFormat)
	}
	st, ok := nd.Engine.State("vault")
	if !ok {
		t.Fatal("no vault state")
	}
	if got := string(st["operator"]); got != operator {
		t.Fatalf("operator state %q, want %q", got, operator)
	}
	if got := string(st["owned"]); got != "6000000" {
		t.Fatalf("owned state %q, want 6000000", got)
	}

	// 5. The KV default still holds when no module id is sent (the field
	// addition must not change existing callers).
	respKV, err := deployFromModuleKV(base, "plainkv")
	if err != nil {
		t.Fatalf("deploy kv: %v", err)
	}
	if _, ok := respKV["txid"]; !ok {
		b, _ := json.Marshal(respKV)
		t.Fatalf("kv deploy response has no txid: %s", b)
	}
	pKV, ok := nd.Engine.GetProcess("plainkv")
	if !ok {
		t.Fatal("plainkv not registered")
	}
	if pKV.ModuleFormat == wasmvm.ModuleFormatWasm {
		t.Fatalf("kv process got wasm format %q", pKV.ModuleFormat)
	}
}

// deployFromModuleKV posts the pre-existing deploy contract (no module id).
func deployFromModuleKV(nodeURL, pid string) (map[string]any, error) {
	raw, err := json.Marshal(map[string]any{"id": pid})
	if err != nil {
		return nil, err
	}
	resp, err := hbPost(nodeURL, "/api/v1/deploy", "application/json", raw)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(resp, &out); err != nil {
		return nil, err
	}
	return out, nil
}
