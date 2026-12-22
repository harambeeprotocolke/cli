package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/harambeeprotocolke/core/access"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/types"
	"github.com/harambeeprotocolke/core/wasmvm"
)

// cmdApp demonstrates serverless applications (SDD §20 / #28): the
// HyperBEAM-style "processes as serverless functions" story — backend logic
// is processes, static content is Data-Layer assets, and the HTTP edge
// routes /api/* to processes (GET read / POST write) and static files to
// content-addressed assets. `hb deploy --app` = publish assets + deploy
// processes + commit the manifest in one chain event; a redeploy flips the
// same URL atomically, and rollback re-points it.
func cmdApp(args []string) error {
	fs := flag.NewFlagSet("app", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	kp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	n, err := node.New("app", kp, node.Options{Addr: "127.0.0.1:0"})
	if err != nil {
		return err
	}
	defer n.Close()
	api := access.NewAPI(n, access.NewSessionStore(0))
	api.Register(n.RegisterHandler)

	// The app registry + backend functions, chain-derived.
	for _, proc := range []*types.Process{
		{ID: "apps", ModuleFormat: types.ModuleFormatApps},
		{ID: "users", ModuleFormat: types.ModuleFormatKV},
		{ID: "orders", ModuleFormat: wasmvm.ModuleFormatWasm},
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

	fmt.Println("serverless apps (SDD §20): processes as functions · assets on the Data Layer · HTTP edge")
	fmt.Println()

	// 1. Static assets — content-addressed, immutable (I-APP-1).
	indexV1 := []byte("<html><body><h1>myshop</h1><script src=\"/app.js\"></script></body></html>")
	appJS := []byte("console.log('myshop v1')")
	indexID1, err := n.StoreAsset(indexV1)
	if err != nil {
		return err
	}
	appJSID, err := n.StoreAsset(appJS)
	if err != nil {
		return err
	}
	fmt.Printf("  assets:   index.html %x · app.js %x (content-addressed, immutable)\n", indexID1[:4], appJSID[:4])

	// 2. Backend functions (processes) + seed state.
	if _, err := n.Submit("users", "set hb1juma=250", 10_000_000_000_000_000_000); err != nil {
		return err
	}
	waitKey(n, "users", "hb1juma")

	// 3. The manifest — routes + processes + assets — committed in ONE log.
	manifest := &types.AppManifest{
		Name:    "myshop",
		Version: "1",
		Routes: []types.AppRoute{
			{Path: "/", Target: "asset:index.html"},
			{Path: "/app.js", Target: "asset:app.js"},
			{Path: "/api/users", Target: "process:users"},
			{Path: "/api/orders", Target: "process:orders"},
		},
		Processes: []types.AppProcess{
			{ID: "users", ModuleFormat: types.ModuleFormatKV},
			{ID: "orders", ModuleFormat: wasmvm.ModuleFormatWasm},
		},
		Assets: []types.AppAsset{
			{Path: "index.html", Hash: indexID1, ContentType: "text/html"},
			{Path: "app.js", Hash: appJSID, ContentType: "application/javascript"},
		},
	}
	if err := deployApp(n, kp, manifest); err != nil {
		return err
	}
	waitApp(n, "myshop", "1")
	fmt.Printf("  deploy:   hb deploy --app → myshop live (manifest v1, one committed log)\n")

	base := n.Address() + "/apps/myshop"

	// 4. The edge: static + /api/* routing (I-APP-2).
	index, err := getBody(base + "/")
	if err != nil {
		return err
	}
	fmt.Printf("  GET /apps/myshop/            → %d bytes (index.html from the Data Layer)\n", len(index))
	var st struct {
		Value any `json:"value"`
	}
	if err := getJSON(base+"/api/users/state/hb1juma", &st); err != nil {
		return err
	}
	fmt.Printf("  GET /apps/myshop/api/users/state/hb1juma → balance=%v (process read)\n", st.Value)

	// 5. POST a write through the edge.
	write, err := signedKVMsg(kp, "users", "set hb1okoth=50", []string{"hb1okoth"}, 2)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(access.TxRequest{Msg: write, Fee: 1_000_000_000_000_000})
	resp, err := http.Post(base+"/api/users", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("POST /api/users: status %d", resp.StatusCode)
	}
	waitKey(n, "users", "hb1okoth")
	fmt.Printf("  POST /apps/myshop/api/users  → accepted · committed (signed write through the edge)\n")

	// 6. Atomic redeploy at the SAME URL (§20.5): new asset, one manifest.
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
	fmt.Printf("  redeploy: same URL serves v2 (%d bytes) — atomic manifest flip, ~500ms\n", len(index2))
	if bytes.Equal(index, index2) {
		return fmt.Errorf("redeploy served the old asset")
	}

	// 7. Rollback: point the name back at v1 (§20.5).
	if err := rollbackApp(n, kp, "myshop", "1"); err != nil {
		return err
	}
	waitApp(n, "myshop", "1")
	index3, err := getBody(base + "/")
	if err != nil {
		return err
	}
	if !bytes.Equal(index3, index) {
		return fmt.Errorf("rollback did not restore v1")
	}
	fmt.Printf("  rollback: name re-pointed at v1 — old asset served again ✓\n")

	fmt.Println()
	fmt.Println("serverless: processes as functions · assets immutable · edge routing · atomic redeploy (I-APP-1..3) ✓")
	return nil
}

// deployApp publishes a manifest to the app registry as a signed chain event.
func deployApp(n *node.Node, kp *keys.KeyPair, manifest *types.AppManifest) error {
	raw, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	msg := types.Message{
		ProcessID:    "apps",
		From:         kp.Address(),
		Action:       "apps",
		Data:         []byte("deploy " + manifest.Name + " " + manifest.Version + " " + string(raw)),
		Nonce:        10,
		Timestamp:    types.Now(),
		SenderPubKey: kp.PublicKeyBytes(),
		DeclaredKeys: []string{"a:" + manifest.Name + "@" + manifest.Version, "a:" + manifest.Name},
	}
	msg.ID = types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
	sig, err := kp.Sign(msg.MessageBodyBytes())
	if err != nil {
		return err
	}
	msg.Signature = sig
	// Fee must cover the banded minimum for any process config.
	// 10 HB (1e19 mHB) is sufficient for worst-case (HIGH+PERM+10children+32replicas+USSD).
	if ok, err := n.SubmitMessage(msg, 10_000_000_000_000_000_000); err != nil || !ok {
		return fmt.Errorf("deploy submit: ok=%v err=%v", ok, err)
	}
	return nil
}

func rollbackApp(n *node.Node, kp *keys.KeyPair, name, version string) error {
	msg := types.Message{
		ProcessID:    "apps",
		From:         kp.Address(),
		Action:       "apps",
		Data:         []byte("rollback " + name + " " + version),
		Nonce:        11,
		Priority:     types.PriorityLow,
		Timestamp:    types.Now(),
		SenderPubKey: kp.PublicKeyBytes(),
		DeclaredKeys: []string{"a:" + name},
	}
	msg.ID = types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
	sig, err := kp.Sign(msg.MessageBodyBytes())
	if err != nil {
		return err
	}
	msg.Signature = sig
	if ok, err := n.SubmitMessage(msg, 10_000_000_000_000_000_000); err != nil || !ok {
		return fmt.Errorf("rollback submit: ok=%v err=%v", ok, err)
	}
	return nil
}

func waitApp(n *node.Node, name, version string) {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := n.State("apps"); ok {
			var m types.AppManifest
			if err := json.Unmarshal(st["a:"+name], &m); err == nil && m.Version == version {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	fmt.Printf("  !! timed out waiting for app %s@%s\n", name, version)
}

func getBody(url string) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

// signedKVMsg builds a signed KV message (declared footprint bound).
func signedKVMsg(kp *keys.KeyPair, processID, data string, declared []string, nonce uint64) (types.Message, error) {
	msg := types.Message{
		ProcessID:    processID,
		From:         kp.Address(),
		Action:       "kv",
		Data:         []byte(data),
		Nonce:        nonce,
		Priority:     types.PriorityNormal,
		Timestamp:    types.Now(),
		SenderPubKey: kp.PublicKeyBytes(),
		DeclaredKeys: declared,
	}
	msg.ID = types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
	sig, err := kp.Sign(msg.MessageBodyBytes())
	if err != nil {
		return msg, err
	}
	msg.Signature = sig
	return msg, nil
}
