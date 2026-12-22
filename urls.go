package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"time"

	"github.com/harambeeprotocolke/core/access"
	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/crypto/merkle"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/types"
)

// cmdURLs demonstrates Phase 9's URL-native access (SDD §17 / master.md §17):
// a process is readable by plain GET — the URL path is a pipeline of
// read-only operations (`now`, `module`, `state/<key>`, `call/<fn>/<arg>*`,
// `compute/<fn>`, `serialize~json@1.0|cbor@1.0|hex@1.0`) — and writable by a
// signed POST to the process URL. No SDK, no transaction envelope, no gas —
// just curl. Reads carry Merkle evidence (I-DR-2/3); a GET can never write
// (I-DR-4).
func cmdURLs(args []string) error {
	fs := flag.NewFlagSet("urls", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	kp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	n, err := node.New("urls", kp, node.Options{Addr: "127.0.0.1:0"})
	if err != nil {
		return err
	}
	defer n.Close()
	if err := n.SpawnProcess("payments", 0); err != nil {
		return err
	}
	api := access.NewAPI(n, access.NewSessionStore(0))
	api.Register(n.RegisterHandler)
	n.Start(ctx)

	base := n.Address() + "/payments~process@1.0"

	// Seed state through the write path (a signed transaction), then read it
	// back through the URL — the read needs no signature at all.
	msg := types.Message{
		ProcessID:    "payments",
		From:         kp.Address(),
		Action:       "kv",
		Data:         []byte("set hb1juma=250"),
		Nonce:        1,
		Priority:     types.PriorityNormal,
		Timestamp:    types.Now(),
		SenderPubKey: kp.PublicKeyBytes(),
		DeclaredKeys: []string{"hb1juma"},
	}
	msg.ID = types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
	sig, err := kp.Sign(msg.MessageBodyBytes())
	if err != nil {
		return err
	}
	msg.Signature = sig
	if ok, err := n.SubmitMessage(msg, 10_000_000_000_000_000_000); err != nil || !ok {
		return fmt.Errorf("seed submit: ok=%v err=%v", ok, err)
	}

	// The proposer commits asynchronously; wait for the seed write to land
	// before reading it back through the URL.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := n.State("payments"); ok && string(st["hb1juma"]) == "250" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	fmt.Println("url-native access (SDD §17): GET reads, POST writes, curl-only")
	fmt.Println()
	fmt.Println("  GET  /payments~process@1.0/now")
	var now struct {
		Height int64  `json:"height"`
		Root   string `json:"root"`
	}
	if err := getJSON(n.Address()+"/payments~process@1.0/now", &now); err != nil {
		return err
	}
	fmt.Printf("    height=%d root=%s…\n", now.Height, now.Root[:8])

	fmt.Println("  GET  /payments~process@1.0/state/hb1juma/serialize~json@1.0")
	var st struct {
		Key    string       `json:"key"`
		Value  any          `json:"value"`
		Proof  merkle.Proof `json:"proof"`
		Root   string       `json:"root"`
		Height int64        `json:"height"`
	}
	if err := getJSON(base+"/state/hb1juma/serialize~json@1.0", &st); err != nil {
		return err
	}
	rootBytes, _ := hex.DecodeString(st.Root)
	var root hash.H256
	copy(root[:], rootBytes)
	proofOK := merkle.Verify(root, hash.Sum256([]byte("250")), st.Proof)
	fmt.Printf("    value=%v · proof verifies=%v · height=%d\n", st.Value, proofOK, st.Height)

	fmt.Println("  GET  /payments~process@1.0/call/balanceOf/hb1juma")
	var call struct {
		Result      any                     `json:"result"`
		InputsProof map[string]merkle.Proof `json:"inputs_proof"`
	}
	if err := getJSON(base+"/call/balanceOf/hb1juma", &call); err != nil {
		return err
	}
	_, hasProof := call.InputsProof["hb1juma"]
	fmt.Printf("    result=%v · inputs_proof=%v\n", call.Result, hasProof)

	fmt.Println("  GET  /payments~process@1.0/state/hb1juma/serialize~hex@1.0")
	var hexOut struct {
		Value string `json:"value"`
	}
	if err := getJSON(base+"/state/hb1juma/serialize~hex@1.0", &hexOut); err != nil {
		return err
	}
	fmt.Printf("    value=%s (hex of \"250\")\n", hexOut.Value)

	fmt.Println("  GET  /payments~process@1.0/compute/count")
	var cnt struct {
		Result any `json:"result"`
	}
	if err := getJSON(base+"/compute/count", &cnt); err != nil {
		return err
	}
	fmt.Printf("    result=%v keys\n", cnt.Result)

	// POST the process URL: a signed write, no envelope beyond the TxRequest.
	fmt.Println("  POST /payments~process@1.0  (signed write: set hb1okoth=50)")
	write := msg
	write.Data = []byte("set hb1okoth=50")
	write.Nonce = 2
	write.DeclaredKeys = []string{"hb1okoth"}
	write.ID = types.NewMessageIDFull(write.From, write.ProcessID, write.Action, write.Data, write.Nonce, write.Priority, write.USSD, nil, write.DeclaredKeys, write.Children)
	write.Signature, err = kp.Sign(write.MessageBodyBytes())
	if err != nil {
		return err
	}
	body, _ := json.Marshal(access.TxRequest{Msg: write, Fee: 10_000_000_000_000_000_000})
	resp, err := http.Post(n.Address()+"/payments~process@1.0", "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		return fmt.Errorf("POST status %d, want 202", resp.StatusCode)
	}
	deadline2 := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline2) {
		if st, ok := n.State("payments"); ok && string(st["hb1okoth"]) == "50" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	var st2 struct {
		Value any `json:"value"`
	}
	if err := getJSON(base+"/state/hb1okoth", &st2); err != nil {
		return err
	}
	fmt.Printf("    accepted · state/hb1okoth=%v ✓\n", st2.Value)

	fmt.Println()
	fmt.Println("dynamic reads: no signature, no transaction, no gas — proof-carrying (I-DR-1..4) ✓")
	return nil
}

// getJSON GETs a URL and decodes a JSON response body.
func getJSON(url string, out any) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
