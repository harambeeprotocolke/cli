package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/harambeeprotocolke/core/access"
	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/types"
	"github.com/harambeeprotocolke/core/wasmvm"
)

// cmdDeploy demonstrates the Package Registry (SDD §20 / master.md §19): a
// developer goes from source to a running, interactable process — content-
// address the artifact, publish its record to the registry (a chain fact),
// serve it by URL, deploy a process from the module, and verify the record
// against the artifact (I-PKG-2: same artifact bytes → same module id).
func cmdDeploy(args []string) error {
	fs := flag.NewFlagSet("deploy", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	kp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	n, err := node.New("deploy", kp, node.Options{Addr: "127.0.0.1:0"})
	if err != nil {
		return err
	}
	defer n.Close()
	api := access.NewAPI(n, access.NewSessionStore(0))
	api.Register(n.RegisterHandler)
	// The registry is a process like any other — chain-derived, so its
	// records are chain facts.
	if _, err := n.DeployProcess(&types.Process{
		ID:           "registry",
		Owner:        kp.Address(),
		ModuleFormat: scp.ModuleFormatRegistry,
		Children:     0,
		StorageTerm:  types.TermStandard,
		MotherTarget: 3,
	}, nil); err != nil {
		return err
	}
	n.Start(ctx)

	// 1. Content-address the artifact: the compiled KV WASM module, with the
	// build inputs (WAT source, go.sum) bound for reproducibility.
	artifact := wasmvm.KVModuleBytes()
	moduleID, err := n.StoreModule(artifact)
	if err != nil {
		return err
	}
	wat, _ := os.ReadFile("wasmvm/kv_module.wat")
	var sourceHash hash.H256
	if len(wat) > 0 {
		sourceHash = hash.Sum256(wat)
	}
	sum, _ := os.ReadFile("go.sum")
	var goSumHash hash.H256
	if len(sum) > 0 {
		goSumHash = hash.Sum256(sum)
	}

	fmt.Println("package registry (SDD §20): source → published module → running process")
	fmt.Println()
	fmt.Printf("  artifact:  kv_module.wasm (%d bytes)\n", len(artifact))
	fmt.Printf("  module id: %x (content hash of the artifact)\n", moduleID[:8])
	fmt.Printf("  source:    kv_module.wat %s\n", shortHash(sourceHash))
	fmt.Printf("  go.sum:    %s\n", shortHash(goSumHash))

	// 2. Publish the record to the registry: a signed chain event, so the
	// record replicates to the whole mesh like any log.
	const name, version = "harambee.dev/x/counter", "1.0.0"
	flags := "wasmsafe=1"
	if sourceHash != (hash.H256{}) {
		flags += " source=" + hex.EncodeToString(sourceHash[:])
	}
	if goSumHash != (hash.H256{}) {
		flags += " gosum=" + hex.EncodeToString(goSumHash[:])
	}
	msg := types.Message{
		ProcessID:    "registry",
		From:         kp.Address(),
		Action:       "registry",
		Data:         []byte(fmt.Sprintf("publish %s %s %s %s %s", name, version, wasmvm.ModuleFormatWasm, hex.EncodeToString(moduleID[:]), flags)),
		Nonce:        1,
		Priority:     types.PriorityLow,
		Timestamp:    types.Now(),
		SenderPubKey: kp.PublicKeyBytes(),
		DeclaredKeys: []string{"m:" + name + "@" + version},
	}
	msg.ID = types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
	sig, err := kp.Sign(msg.MessageBodyBytes())
	if err != nil {
		return err
	}
	msg.Signature = sig
	if ok, err := n.SubmitMessage(msg, 10_000_000_000_000_000_000); err != nil || !ok {
		return fmt.Errorf("publish submit: ok=%v err=%v", ok, err)
	}
	waitKey(n, "registry", "m:"+name+"@"+version)

	fmt.Printf("  publish:   %s@%s registered on-chain\n", name, version)

	// 3. Serve the record over the URL pipeline (dynamic reads, #25).
	var rec struct {
		Result types.Module `json:"result"`
	}
	if err := getJSON(n.Address()+"/registry~process@1.0/call/resolve/"+enc(name)+"/serialize~json@1.0", &rec); err != nil {
		return fmt.Errorf("URL resolve: %w", err)
	}
	fmt.Printf("  resolve:   GET /registry~process@1.0/call/resolve/%s → %s@%s · wasmsafe=%v ✓\n",
		name, rec.Result.Name, rec.Result.Version, rec.Result.WASMSafe)

	// 4. Deploy a process FROM the module: the spawn log carries the module
	// id, so what the process runs is a chain fact.
	if _, err := n.DeployProcess(&types.Process{
		ID:           "counter",
		Owner:        kp.Address(),
		ModuleFormat: wasmvm.ModuleFormatWasm,
		ModuleID:     moduleID,
		Children:     0,
		StorageTerm:  types.TermStandard,
		MotherTarget: 3,
	}, nil); err != nil {
		return err
	}
	fmt.Printf("  deploy:    process \"counter\" spawned from module %x (WASM)\n", moduleID[:8])

	// 5. Interact with the running process.
	if _, err := n.Submit("counter", "incr n", 10_000_000_000_000_000_000); err != nil {
		return err
	}
	waitKey(n, "counter", "n")
	st, _ := n.State("counter")
	fmt.Printf("  interact:  submit incr n → state n=%s (executed by the deployed module)\n", st["n"])

	// 6. Verify (I-PKG-2): fetch the artifact by its recorded id and confirm
	// it rehashes to the id — anyone with the artifact verifies the record.
	fetched, err := n.FetchModule(rec.Result.ModuleID)
	if err != nil {
		return err
	}
	if hash.Sum256(fetched) != rec.Result.ModuleID {
		return fmt.Errorf("verify: fetched artifact does not rehash to the recorded id")
	}
	srcOK := rec.Result.SourceHash == sourceHash
	fmt.Printf("  verify:    fetch by id → %d bytes · rehash matches · source hash matches=%v (I-PKG-2) ✓\n", len(fetched), srcOK)

	fmt.Println()
	fmt.Println("package registry: hb deploy — source → module id → on-chain record → running process ✓")
	return nil
}

// enc percent-encodes a segment for the URL pipeline (slashes in registry
// names stay inside one segment).
func enc(s string) string {
	out := ""
	for _, r := range s {
		switch {
		case r == '/' || r == '@' || r == ':' || r == '~':
			out += fmt.Sprintf("%%%02X", r)
		default:
			out += string(r)
		}
	}
	return out
}

func shortHash(h hash.H256) string {
	if h == (hash.H256{}) {
		return "(none)"
	}
	return hex.EncodeToString(h[:4]) + "…"
}

// waitKey polls until the process state contains the key.
func waitKey(n *node.Node, processID, key string) {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := n.State(processID); ok {
			if _, exists := st[key]; exists {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	st, _ := n.State(processID)
	fmt.Printf("  !! timed out waiting for %s/%s (state %v)\n", processID, key, st)
}
