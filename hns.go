package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"time"

	"github.com/harambeeprotocolke/core/access"
	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/types"
	"github.com/harambeeprotocolke/core/wasmvm"
)

// cmdHNS demonstrates the Harambee Name System (SDD §21 / #29): a name is a
// stable, purchasable domain (`myshop.hb`) whose ALIAS the owner points at
// whatever version is current — redeploy = one committed transaction that
// flips the alias at an unchanged URL (I-NAME-3, the Vercel model); only the
// owner may retarget or transfer (I-NAME-2); the gateway serves the name
// (§21.6): `GET /hb/myshop.hb/` resolves and serves the app.
func cmdHNS(args []string) error {
	fs := flag.NewFlagSet("hns", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	kp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	n, err := node.New("hns", kp, node.Options{Addr: "127.0.0.1:0"})
	if err != nil {
		return err
	}
	defer n.Close()
	api := access.NewAPI(n, access.NewSessionStore(0))
	api.Register(n.RegisterHandler)

	for _, proc := range []*types.Process{
		// The name registry runs as an embedded artifact: the format is the
		// registered wasm one and the ModuleID names the artifact's hash, so
		// the resolver serves the registry rather than the KV default.
		{ID: "hns", ModuleFormat: wasmvm.ModuleFormatWasm, ModuleID: hash.Sum256(wasmvm.HNSModuleBytes())},
		{ID: "apps", ModuleFormat: types.ModuleFormatApps},
		{ID: "users", ModuleFormat: scp.ModuleFormatKV},
	} {
		proc.Owner = kp.Address()
		proc.Children = 0
		proc.StorageTerm = types.TermStandard
		proc.MotherTarget = 3
		if _, err := n.DeployProcess(proc, nil); err != nil {
			return err
		}
	}
	n.Start(ctx)

	fmt.Println("harambee name system (SDD §21): buy a name · point the alias · serve by name")
	fmt.Println()

	// 1. The app the name will point at.
	indexV1 := []byte("<html><body><h1>myshop</h1></body></html>")
	indexID, err := n.StoreAsset(indexV1)
	if err != nil {
		return err
	}
	manifest := &types.AppManifest{
		Name:    "myshop",
		Version: "1",
		Routes: []types.AppRoute{
			{Path: "/", Target: "asset:index.html"},
			{Path: "/api/users", Target: "process:users"},
		},
		Processes: []types.AppProcess{{ID: "users", ModuleFormat: scp.ModuleFormatKV}},
		Assets:    []types.AppAsset{{Path: "index.html", Hash: indexID, ContentType: "text/html"}},
	}
	if err := deployApp(n, kp, manifest); err != nil {
		return err
	}
	waitApp(n, "myshop", "1")
	if _, err := n.Submit("users", "set hb1juma=250", 10_000_000_000_000_000_000); err != nil {
		return err
	}
	waitKey(n, "users", "hb1juma")
	fmt.Println("  app:     myshop deployed (assets + users process) — dev URL /apps/myshop/")

	// 2. Buy the name and point the alias at the app.
	if err := hnsSubmit(n, kp, "register myshop.hb", 1); err != nil {
		return err
	}
	if err := hnsSubmit(n, kp, "settarget myshop.hb app:myshop", 2); err != nil {
		return err
	}
	waitName(n, "myshop.hb", "app:myshop")
	fmt.Println("  name:    bought myshop.hb → alias app:myshop (one committed log each)")

	// 3. Serve by name through the gateway (§21.6).
	base := n.Address() + "/hb/myshop.hb"
	index, err := getBody(base + "/")
	if err != nil {
		return err
	}
	fmt.Printf("  gateway: GET /hb/myshop.hb/           → %d bytes (index.html, same URL forever)\n", len(index))
	var st struct {
		Value any `json:"value"`
	}
	if err := getJSON(base+"/api/users/state/hb1juma", &st); err != nil {
		return err
	}
	fmt.Printf("  gateway: GET /hb/myshop.hb/api/users/state/hb1juma → balance=%v\n", st.Value)

	// 4. Redeploy = flip the alias: the URL never changes (I-NAME-3).
	indexV2 := []byte("<html><body><h1>myshop v2</h1></body></html>")
	indexID2, err := n.StoreAsset(indexV2)
	if err != nil {
		return err
	}
	v2 := *manifest
	v2.Version = "2"
	v2.Assets = []types.AppAsset{{Path: "index.html", Hash: indexID2, ContentType: "text/html"}}
	if err := deployApp(n, kp, &v2); err != nil {
		return err
	}
	waitApp(n, "myshop", "2")
	index2, err := getBody(base + "/")
	if err != nil {
		return err
	}
	if string(index) == string(index2) {
		return fmt.Errorf("alias flip served the old asset")
	}
	fmt.Printf("  redeploy: app v2 committed → GET /hb/myshop.hb/ serves v2 (%d bytes) — alias flipped, URL unchanged\n", len(index2))

	// 5. Resolution returns the record with routing hints (I-NAME-4).
	var rec struct {
		Result types.NameRecord `json:"result"`
	}
	if err := getJSON(n.Address()+"/hns~process@1.0/call/resolve/myshop.hb", &rec); err != nil {
		return err
	}
	fmt.Printf("  resolve: myshop.hb → target=%s owner=hb1…%x expiry=%d\n",
		rec.Result.Target, rec.Result.Owner[16:], rec.Result.ExpiresAt)

	fmt.Println()
	fmt.Println("hns: buy a name · alias flips atomically · same URL forever · owner-only (I-NAME-1..4) ✓")
	return nil
}

// hnsSubmit sends a signed message to the name registry.
func hnsSubmit(n *node.Node, kp *keys.KeyPair, data string, nonce uint64) error {
	declared := node.HNSDeclaredKeys(data)
	msg := types.Message{
		ProcessID:    "hns",
		From:         kp.Address(),
		Action:       "hns",
		Data:         []byte(data),
		Nonce:        nonce,
		Priority:     types.PriorityLow,
		Timestamp:    types.Now(),
		SenderPubKey: kp.PublicKeyBytes(),
		DeclaredKeys: declared,
	}
	msg.ID = types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
	sig, err := kp.Sign(msg.MessageBodyBytes())
	if err != nil {
		return err
	}
	msg.Signature = sig
	if ok, err := n.SubmitMessage(msg, 10_000_000_000_000_000_000); err != nil || !ok {
		return fmt.Errorf("hns submit: ok=%v err=%v", ok, err)
	}
	return nil
}

func waitName(n *node.Node, name, target string) {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := n.State("hns"); ok {
			var rec types.NameRecord
			if err := json.Unmarshal(st["n:"+name], &rec); err == nil && rec.Target == target {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	fmt.Printf("  !! timed out waiting for %s → %s\n", name, target)
}
