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
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/types"
)

const oauthSecret = "harambee-oauth-client-secret"

// demoCodeVerifier stands in for a real provider exchange in this CLI demo:
// the authorization code IS the subject. Production wires
// access.NewOAuthCodeVerifier so the subject comes from the provider, never
// from the caller — a secret alone must not be authority to claim an identity.
type demoCodeVerifier struct{}

func (demoCodeVerifier) Verify(_ context.Context, code string) (string, error) {
	if code == "" {
		return "", fmt.Errorf("empty authorization code")
	}
	return code, nil
}

// cmdAccess demonstrates Phase 5's access layer (SDD §9.5, §10): OAuth flows
// derive deterministic ML-DSA-44 wallets, the HTTP API submits signed
// transactions and serves reads from committed state, and 8-hour session
// tokens gate authenticated interactions.
func cmdAccess(args []string) error {
	fs := flag.NewFlagSet("access", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	// A node with the payments process, its proposer running, and the API
	// mounted on the gossip server.
	kp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	n, err := node.New("access", kp, node.Options{Addr: "127.0.0.1:0"})
	if err != nil {
		return err
	}
	defer n.Close()
	if err := n.SpawnProcess("payments", 0); err != nil {
		return err
	}
	api := access.NewAPI(n, access.NewSessionStore(0))
	api.AddProvider("google", []byte(oauthSecret))
	api.AddProviderVerifier("google", demoCodeVerifier{})
	api.Register(n.RegisterHandler)
	n.Start(ctx)

	postJSON := func(url string, body, out any) error {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		resp, err := http.Post(url, "application/json", bytes.NewReader(raw))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		return json.NewDecoder(resp.Body).Decode(out)
	}
	getJSON := func(url string, out any) error {
		resp, err := http.Get(url)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		return json.NewDecoder(resp.Body).Decode(out)
	}

	// 1. OAuth → wallet derivation + 8-hour session token (SDD §9.5).
	var oauth access.OAuthResponse
	if err := postJSON(n.Address()+"/api/v1/oauth/token",
		access.OAuthRequest{Provider: "google", Code: "alice@example.com"}, &oauth); err != nil {
		return fmt.Errorf("oauth: %w", err)
	}
	fmt.Printf("oauth: alice@example.com (google) → wallet %x… · session %s… (8h) ✓\n",
		oauth.Address[:4], oauth.Token[:8])

	// 2. The derived wallet signs a transaction, submitted via the API.
	derived, err := access.OAuthWallet("google", "alice@example.com", []byte(oauthSecret))
	if err != nil {
		return err
	}
	if derived.Address() != oauth.Address {
		return fmt.Errorf("derived wallet %x != oauth address %x", derived.Address(), oauth.Address)
	}
	fee, _ := econ.Fee(econ.DefaultBaseFee, types.PriorityNormal, types.TermStandard, 0, 3, false)
	msg := types.Message{
		ProcessID:    "payments",
		From:         derived.Address(),
		Action:       "kv",
		Data:         []byte("set greeting=Harambee"),
		Nonce:        1,
		Priority:     types.PriorityNormal,
		Timestamp:    types.Now(),
		SenderPubKey: derived.PublicKeyBytes(),
	}
	msg.ID = types.NewMessageIDFull(msg.From, "payments", "kv", msg.Data, 1, types.PriorityNormal, false, nil, nil, 0)
	sig, err := derived.Sign(msg.MessageBodyBytes())
	if err != nil {
		return err
	}
	msg.Signature = sig

	var tx access.TxResponse
	if err := postJSON(n.Address()+"/api/v1/tx", access.TxRequest{Msg: msg, Fee: fee}, &tx); err != nil {
		return fmt.Errorf("tx submit: %w", err)
	}
	if !tx.Accepted {
		return fmt.Errorf("tx rejected: %s", tx.Error)
	}
	if err := n.WaitForMsgCommitted(ctx, tx.MsgID, 10*time.Second); err != nil {
		return err
	}
	fmt.Printf("tx %x… submitted via API → committed ✓\n", tx.MsgID[:4])

	// 3. The read server serves the committed state (SDD §10.2).
	var st struct {
		Process string            `json:"process"`
		State   map[string]string `json:"state"`
		Root    hash.H256         `json:"root"`
	}
	if err := getJSON(n.Address()+"/api/v1/state?process=payments", &st); err != nil {
		return fmt.Errorf("state: %w", err)
	}
	if st.State["greeting"] != "Harambee" {
		return fmt.Errorf("state = %v, want greeting=Harambee", st.State)
	}
	fmt.Printf("read server: state=%v · root %x… ✓\n", st.State, st.Root[:4])

	// 4. Session tokens gate authenticated interactions.
	var sess access.SessionResponse
	if err := getJSON(n.Address()+"/api/v1/session?token="+oauth.Token, &sess); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	if !sess.Valid || sess.Address != derived.Address() {
		return fmt.Errorf("session invalid: %+v", sess)
	}
	var forged access.SessionResponse
	if err := getJSON(n.Address()+"/api/v1/session?token=forged", &forged); err != nil {
		return fmt.Errorf("session check: %w", err)
	}
	if forged.Valid {
		return fmt.Errorf("forged session validated")
	}
	fmt.Println("session: valid token → wallet · forged token rejected ✓")

	// 5. A tampered signature is rejected at the API door — the mempool's
	// admission runs on every submitted transaction.
	badMsg := msg
	badMsg.Signature[0] ^= 0xff
	var rej access.TxResponse
	if err := postJSON(n.Address()+"/api/v1/tx", access.TxRequest{Msg: badMsg, Fee: fee}, &rej); err != nil {
		return fmt.Errorf("tampered tx: %w", err)
	}
	if rej.Accepted {
		return fmt.Errorf("tampered tx accepted")
	}
	fmt.Printf("tampered tx rejected at admission: %s ✓\n", rej.Error)

	// 6. Content-addressable retrieval: every committed tx is archived as
	// packed chunks; the API serves the stored log back by data root (SDD §6).
	logs, err := n.Engine.PublishedLogs()
	if err != nil {
		return err
	}
	if len(logs) == 0 {
		return fmt.Errorf("no committed logs to fetch")
	}
	committed := logs[len(logs)-1]
	root, err := n.Chunks.DataRoot(committed)
	if err != nil {
		return err
	}
	var blob access.BlobResponse
	if err := getJSON(n.Address()+"/api/v1/blob?root="+hex.EncodeToString(root[:]), &blob); err != nil {
		return fmt.Errorf("blob: %w", err)
	}
	if blob.Log == nil || blob.Log.TxID != committed.TxID {
		return fmt.Errorf("blob mismatch: got tx %x, want %x", blob.Log.TxID, committed.TxID)
	}
	fmt.Printf("blob retrieval: root %x… → tx %x… served by content address ✓\n",
		root[:4], blob.Log.TxID[:4])

	fmt.Println("\naccess layer: HTTP API + OAuth→ML-DSA-44 + 8h sessions + read server + blobs ✓")
	return nil
}
