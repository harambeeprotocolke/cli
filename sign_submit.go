package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/types"
)

// cmdSignSubmit signs a transaction with a LOCAL key and submits it through
// POST /api/v1/submit-signed. The node never sees the private key — this is
// the custody-safe write path (the node-signed /api/v1/submit is operator
// tooling only).
//
// Usage:
//
//	hb-cli sign-submit --key node.key --url https://node:8080 \
//	  --process p2p --action kv --data "reserve <adID> ..." --fee 1000000000000000
func cmdSignSubmit(args []string) error {
	fs := flag.NewFlagSet("sign-submit", flag.ExitOnError)
	keyFile := fs.String("key", "", "path to the signing key file (required)")
	url := fs.String("url", "https://127.0.0.1:8080", "node HTTPS address")
	processID := fs.String("process", "", "target process ID (required)")
	action := fs.String("action", "kv", "message action")
	data := fs.String("data", "", "message data (required)")
	nonce := fs.Uint64("nonce", 0, "message nonce (0 = UnixNano; must be unique per message)")
	fee := fs.Uint64("fee", 1_000_000_000_000_000, "transaction fee (base units)")
	priority := fs.Uint("priority", 0, "priority band (0 normal)")
	ussd := fs.Bool("ussd", false, "mark as USSD-originated")
	declared := fs.String("declared", "", "comma-separated declared write keys (optional)")
	apiToken := fs.String("api-token", os.Getenv("HB_API_TOKEN"), "client API bearer token")
	async := fs.Bool("async", false, "return after enqueue instead of waiting for commit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *keyFile == "" || *processID == "" || *data == "" {
		return fmt.Errorf("--key, --process and --data are required")
	}
	if *apiToken == "" {
		return fmt.Errorf("--api-token (or HB_API_TOKEN) is required: mutating API routes are authenticated")
	}

	kp, err := keys.LoadOrGenerate(*keyFile)
	if err != nil {
		return fmt.Errorf("load key: %w", err)
	}

	n := *nonce
	if n == 0 {
		n = uint64(time.Now().UnixNano())
	}
	keysDeclared := []string(nil)
	for _, k := range strings.Split(*declared, ",") {
		if k = strings.TrimSpace(k); k != "" {
			keysDeclared = append(keysDeclared, k)
		}
	}

	msg := types.Message{
		ProcessID:    *processID,
		From:         kp.Address(),
		Action:       *action,
		Data:         []byte(*data),
		Nonce:        n,
		Priority:     types.Priority(*priority),
		USSD:         *ussd,
		Timestamp:    types.Now(),
		SenderPubKey: kp.PublicKeyBytes(),
		DeclaredKeys: keysDeclared,
	}
	msg.ID = types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
	sig, err := kp.Sign(msg.MessageBodyBytes())
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	msg.Signature = sig

	wire := map[string]any{
		"process":       msg.ProcessID,
		"from":          hex.EncodeToString(msg.From[:]),
		"action":        msg.Action,
		"data":          string(msg.Data),
		"nonce":         msg.Nonce,
		"priority":      uint8(msg.Priority),
		"ussd":          msg.USSD,
		"timestamp":     msg.Timestamp,
		"sender_pubkey": hex.EncodeToString(msg.SenderPubKey),
		"signature":     hex.EncodeToString(msg.Signature),
		"id":            hex.EncodeToString(msg.ID[:]),
		"declared_keys": msg.DeclaredKeys,
		"fee":           *fee,
	}
	body, err := json.Marshal(wire)
	if err != nil {
		return fmt.Errorf("encode: %w", err)
	}

	target := *url + "/api/v1/submit-signed"
	if *async {
		target += "?async=1"
	}
	req, err := http.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+*apiToken)
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("submit-signed: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("submit-signed failed (status %d): %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	var out struct {
		MsgID     string `json:"msg_id"`
		Committed bool   `json:"committed"`
		Queued    bool   `json:"queued"`
	}
	if err := json.Unmarshal(respBody, &out); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	signer := kp.Address()
	fmt.Printf("signed as %s\n", hex.EncodeToString(signer[:]))
	if out.Queued {
		fmt.Printf("✅ TX queued: %s\n", out.MsgID)
	} else {
		fmt.Printf("✅ TX %s committed=%v\n", out.MsgID, out.Committed)
	}
	return nil
}
