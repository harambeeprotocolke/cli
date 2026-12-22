package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/types"
)

func TestParseDeployFeePolicy(t *testing.T) {
	cases := []struct {
		in      string
		want    types.FeePolicy
		wantErr bool
	}{
		{"", types.FeePolicyOwnerPays, false},
		{"owner", types.FeePolicyOwnerPays, false},
		{"owner-pays", types.FeePolicyOwnerPays, false},
		{"sender", types.FeePolicySenderPays, false},
		{"sender-pays", types.FeePolicySenderPays, false},
		{"SENDER_PAYS", types.FeePolicySenderPays, false},
		{" split ", types.FeePolicySplit, false},
		{"bogus", 0, true},
	}
	for _, tc := range cases {
		got, err := parseDeployFeePolicy(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("%q: expected an error", tc.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%q: got %v, want %v", tc.in, got, tc.want)
		}
	}
}

// TestSignedSubmitRoundTrip pins the custody boundary: the node rebuilds the
// client's exact message from the envelope, verifies the embedded key owns
// From and signed the body, and derives the same id a replay would collide
// with. Tampering with any signed field must fail closed.
func TestSignedSubmitRoundTrip(t *testing.T) {
	kp, err := keys.Generate(nil)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	mk := func() signedSubmitWire {
		msg := types.Message{
			ProcessID:    "p2p",
			From:         kp.Address(),
			Action:       "kv",
			Data:         []byte("reserve ad 1 100"),
			Nonce:        7,
			Priority:     types.PriorityNormal,
			Timestamp:    types.Now(),
			SenderPubKey: kp.PublicKeyBytes(),
			DeclaredKeys: []string{"ad:1", "ord:1"},
		}
		msg.ID = types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
		sig, err := kp.Sign(msg.MessageBodyBytes())
		if err != nil {
			t.Fatalf("sign: %v", err)
		}
		return signedSubmitWire{
			Process:      msg.ProcessID,
			From:         fmt.Sprintf("%x", msg.From[:]),
			Action:       msg.Action,
			Data:         string(msg.Data),
			Nonce:        msg.Nonce,
			Priority:     uint8(msg.Priority),
			Timestamp:    msg.Timestamp,
			SenderPubKey: fmt.Sprintf("%x", msg.SenderPubKey),
			Signature:    fmt.Sprintf("%x", sig),
			ID:           fmt.Sprintf("%x", msg.ID[:]),
			DeclaredKeys: msg.DeclaredKeys,
			Fee:          1_000_000_000_000_000,
		}
	}

	w := mk()
	msg, err := signedSubmitMessage(w)
	if err != nil {
		t.Fatalf("valid envelope refused: %v", err)
	}
	if msg.From != kp.Address() || msg.ProcessID != "p2p" || string(msg.Data) != "reserve ad 1 100" {
		t.Fatalf("rebuilt message = %+v", msg)
	}
	// Same envelope → same message id: a replay is a duplicate, never a
	// second execution.
	again, err := signedSubmitMessage(w)
	if err != nil || again.ID != msg.ID {
		t.Fatalf("replay id = %x err=%v, want %x", again.ID, err, msg.ID)
	}

	bad := func(name string, mutate func(*signedSubmitWire)) {
		t.Helper()
		x := mk()
		mutate(&x)
		if _, err := signedSubmitMessage(x); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	bad("tampered data", func(w *signedSubmitWire) { w.Data = "reserve ad 1 1000000" })
	bad("tampered nonce", func(w *signedSubmitWire) { w.Nonce++ })
	bad("tampered id", func(w *signedSubmitWire) { w.ID = strings.Repeat("0", 64) })
	bad("wrong signer", func(w *signedSubmitWire) {
		other, _ := keys.Generate(nil)
		oa := other.Address()
		w.From = fmt.Sprintf("%x", oa[:])
	})
	bad("missing signature", func(w *signedSubmitWire) { w.Signature = "" })
	bad("missing timestamp", func(w *signedSubmitWire) { w.Timestamp = 0 })
	bad("unknown id form", func(w *signedSubmitWire) { w.ID = "zz" })
}
