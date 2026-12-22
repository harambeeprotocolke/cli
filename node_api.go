package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/mempool"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/sysres"
	"github.com/harambeeprotocolke/core/types"
	"github.com/harambeeprotocolke/core/wasmvm"
)

// mountNodeAPI registers the node's client API on the gossip server. Every
// endpoint is plain JSON; clients, the explorer and tests drive real nodes
// through them exactly as an external client would.
//
//	POST /api/v1/deploy   {id, children}        → {txid, fee}
//	POST /api/v1/submit[?await=apply] {process, data, fee, priority, ussd} → {id, committed, applied}
//	GET  /api/v1/tx/{id}                        → {committed}
//	GET  /api/v1/status                         → node + process status
//	GET  /api/v1/state/{process}                → sorted state fingerprint
//	GET  /api/v1/mem                            → Go + RSS memory snapshot
//	POST /api/v1/burst-drain                    → {ok}
//
// parseDeployFeePolicy maps the deploy API's fee_policy string to the
// protocol enum. The empty string keeps the historical OwnerPays default;
// the vault E2E deploys with "sender".
// Request-body ceilings for the client API. Submit envelopes are tiny; asset
// blobs are the one intentionally large upload.
const (
	maxSubmitBytes      = 64 << 10 // 64 KiB
	maxAssetUploadBytes = 32 << 20 // 32 MiB
)

// signedSubmitWire is the client-signed transaction envelope accepted by
// POST /api/v1/submit-signed. It carries the message EXACTLY as signed:
// every field below except fee/request_id is part of the signed body or the
// message id, so the node can rebuild it byte-for-byte and verify the
// signature without ever holding the user's private key.
//
// Hex is used for the binary fields (address, public key, signature, id) so
// the envelope stays readable and deterministic.
type signedSubmitWire struct {
	Process      string   `json:"process"`
	From         string   `json:"from"`
	Action       string   `json:"action"`
	Data         string   `json:"data"`
	Nonce        uint64   `json:"nonce"`
	Priority     uint8    `json:"priority"`
	USSD         bool     `json:"ussd"`
	Children     uint8    `json:"children"`
	Timestamp    int64    `json:"timestamp"`
	SenderPubKey string   `json:"sender_pubkey"`
	Signature    string   `json:"signature"`
	ID           string   `json:"id"`
	DeclaredKeys []string `json:"declared_keys"`
	Fee          uint64   `json:"fee"`
	RequestID    string   `json:"request_id"`
}

// signedSubmitMessage rebuilds and verifies a client-signed message. It is
// the custody boundary: the node only ever sees a public key and a signature.
func signedSubmitMessage(w signedSubmitWire) (types.Message, error) {
	var msg types.Message
	if strings.TrimSpace(w.Process) == "" {
		return msg, fmt.Errorf("process is required")
	}
	from, err := decodeHex32(w.From)
	if err != nil {
		return msg, fmt.Errorf("from: %w", err)
	}
	pub, err := hex.DecodeString(w.SenderPubKey)
	if err != nil || len(pub) == 0 {
		return msg, fmt.Errorf("sender_pubkey must be hex")
	}
	sig, err := hex.DecodeString(w.Signature)
	if err != nil || len(sig) == 0 {
		return msg, fmt.Errorf("signature must be hex")
	}
	if w.Timestamp == 0 {
		return msg, fmt.Errorf("timestamp is required")
	}
	action := w.Action
	if action == "" {
		action = "kv"
	}
	msg = types.Message{
		ProcessID:    w.Process,
		From:         from,
		Action:       action,
		Data:         []byte(w.Data),
		Nonce:        w.Nonce,
		Priority:     types.Priority(w.Priority),
		USSD:         w.USSD,
		Children:     w.Children,
		Timestamp:    w.Timestamp,
		SenderPubKey: pub,
		Signature:    sig,
		DeclaredKeys: w.DeclaredKeys,
	}
	kp, err := keys.FromPublicKey(pub)
	if err != nil {
		return msg, fmt.Errorf("sender_pubkey: %w", err)
	}
	if kp.Address() != from {
		return msg, fmt.Errorf("from does not match sender_pubkey")
	}
	wantID := types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
	if w.ID != "" {
		id, err := decodeHex32(w.ID)
		if err != nil {
			return msg, fmt.Errorf("id: %w", err)
		}
		if id != wantID {
			return msg, fmt.Errorf("id does not match the signed content")
		}
	}
	msg.ID = wantID
	if !kp.Verify(msg.MessageBodyBytes(), sig) {
		return msg, fmt.Errorf("bad signature")
	}
	return msg, nil
}

// decodeHex32 decodes exactly 32 bytes of hex into an H256.
func decodeHex32(s string) (hash.H256, error) {
	var h hash.H256
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return h, fmt.Errorf("want 64 hex characters")
	}
	copy(h[:], b)
	return h, nil
}

func parseDeployFeePolicy(s string) (types.FeePolicy, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "owner", "owner-pays", "owner_pays":
		return types.FeePolicyOwnerPays, nil
	case "sender", "sender-pays", "sender_pays":
		return types.FeePolicySenderPays, nil
	case "split":
		return types.FeePolicySplit, nil
	default:
		return 0, fmt.Errorf("unknown fee_policy %q (want owner|sender|split)", s)
	}
}

func mountNodeAPI(n *node.Node) {
	// Asset upload (POST) and fetch (GET) for Data Layer blobs.
	n.RegisterHandler("/api/v1/asset", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			// Upload: store raw bytes in Data Layer. Cap the body before
			// reading: an unauthenticated or buggy client could otherwise
			// make the node allocate without bound.
			r.Body = http.MaxBytesReader(w, r.Body, maxAssetUploadBytes)
			data, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
				return
			}
			h, err := n.StoreAsset(data)
			if err != nil {
				http.Error(w, "store: "+err.Error(), http.StatusInternalServerError)
				return
			}
			writeAPIJSON(w, map[string]any{"hash": hex.EncodeToString(h[:]), "ok": true})

		case http.MethodGet:
			// Fetch: serve blob by hex hash (pull-based sync)
			hexHash := r.URL.Query().Get("hash")
			if hexHash == "" {
				http.Error(w, "hash required", http.StatusBadRequest)
				return
			}
			decoded, err := hex.DecodeString(hexHash)
			if err != nil || len(decoded) != 32 {
				http.Error(w, "invalid hash", http.StatusBadRequest)
				return
			}
			var h hash.H256
			copy(h[:], decoded)
			bytes, err := n.FetchAsset(h)
			if err != nil {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Write(bytes)

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// Module artifact store (SDD §20): `hb build` POSTs its gate-passed wasm
	// bytes and the node content-addresses them — the returned id is the
	// hash of the bytes (I-PKG-2: same bytes, same id, every node) and is
	// what a spawn's module_id binds. GET serves the bytes back by id
	// (re-hashed on read, so a corrupt record is never served).
	n.RegisterHandler("/api/v1/module", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			data, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
				return
			}
			id, err := n.StoreModule(data)
			if err != nil {
				http.Error(w, "store: "+err.Error(), http.StatusInternalServerError)
				return
			}
			writeAPIJSON(w, map[string]any{
				"module_id": hex.EncodeToString(id[:]), "bytes": len(data), "ok": true,
			})

		case http.MethodGet:
			raw := r.URL.Query().Get("id")
			decoded, err := hex.DecodeString(raw)
			if err != nil || len(decoded) != 32 {
				http.Error(w, "invalid module id", http.StatusBadRequest)
				return
			}
			var id hash.H256
			copy(id[:], decoded)
			artifact, err := n.FetchModule(id)
			if err != nil {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/wasm")
			_, _ = w.Write(artifact)

		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
	n.RegisterHandler("/api/v1/deploy", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ID            string            `json:"id"`
			Name          string            `json:"name"` // HNS name for the process (e.g. "occupykenya.hb")
			Children      uint8             `json:"children"`
			Mothers       []string          `json:"mothers"`
			PrimaryMother string            `json:"primary_mother"`
			ModuleFormat  string            `json:"module_format"`
			ModuleID      string            `json:"module_id"`
			State         map[string]string `json:"state"`
			// FeePolicy selects who pays execution fees. Empty keeps the
			// historical OwnerPays default; the vault E2E needs "sender".
			FeePolicy string `json:"fee_policy"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
			return
		}
		feePolicy, err := parseDeployFeePolicy(req.FeePolicy)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var logEntry *types.ExecutionLog
		var missing []string
		// err is declared by the fee-policy parse above.
		// Determine module format: explicit field > module_id implies the
		// stored wasm artifact > default KV
		modFmt := req.ModuleFormat
		if modFmt == "" {
			if req.ModuleID != "" {
				modFmt = wasmvm.ModuleFormatWasm
			} else {
				modFmt = scp.ModuleFormatKV
			}
		}
		if len(req.Mothers) > 0 || modFmt != scp.ModuleFormatKV {
			// Deploy with explicit mother set or non-KV module (Harambee model).
			// Apps are processes like any other: durability beyond the founder
			// is DEMAND-DRIVEN (auto-scale follows mempool depth — SDD §22),
			// so an app nobody uses keeps the single mother that founded it
			// and an app in demand grows toward MaxMothers, every added
			// mother having passed the stake vault's bond gate.
			//
			// (Deploying with mothers=[thisNode] and NO auto-scale config once
			// left MotherTarget=1 with nothing to grow it, so the app never
			// replicated: only the birth node held the process/assets and every
			// other node 404'd the name. AutoScale below is what fixed that —
			// not the mother count.)
			motherTarget := uint8(len(req.Mothers))
			if motherTarget < types.DefaultMinMothers {
				motherTarget = types.DefaultMinMothers
			}
			maxMothers := uint16(len(req.Mothers))
			if maxMothers <= uint16(motherTarget) {
				// A ceiling that cannot rise above the floor is not a
				// ceiling: it would pin the app at its founding size for
				// ever. Fall back to the protocol default.
				maxMothers = 32
			}
			proc := &types.Process{
				ID:            req.ID,
				Name:          req.Name,
				Owner:         n.Keys.Address(),
				ModuleFormat:  modFmt,
				Children:      req.Children,
				StorageTerm:   types.TermStandard,
				MotherTarget:  motherTarget,
				Mothers:       req.Mothers,
				PrimaryMother: req.PrimaryMother,
				// Auto-scale like core infrastructure: follow mempool depth
				// up toward the ceiling and back down when quiet. There is
				// no load-independent leg — growth is earned by use, and the
				// stake vault gates who may be admitted.
				AutoScale:          true,
				MinMothers:         types.DefaultMinMothers,
				MaxMothers:         maxMothers,
				ScaleUpThreshold:   50,
				ScaleDownThreshold: 5,
				ScaleCooldownSec:   3,
				ScaleCost:          1_000_000_000_000_000, // 0.001 HB per scale event
				FeePolicy:          feePolicy,
			}
			// A stored module id binds the spawn to those exact bytes (SDD
			// §20); the format defaults to wasm when one is sent (above).
			var initial map[string][]byte
			if req.ModuleID != "" {
				decoded, err := hex.DecodeString(req.ModuleID)
				if err != nil || len(decoded) != 32 {
					http.Error(w, "bad module_id (want 64 hex chars)", http.StatusBadRequest)
					return
				}
				copy(proc.ModuleID[:], decoded)
			}
			if len(req.State) > 0 {
				initial = make(map[string][]byte, len(req.State))
				for k, v := range req.State {
					initial[k] = []byte(v)
				}
			}
			logEntry, missing, err = n.DeployProcessConfirmed(proc, initial, 8*time.Second)
		} else {
			kv := n.NewKVProcess(req.ID, req.Children)
			kv.FeePolicy = feePolicy
			logEntry, missing, err = n.DeployProcessConfirmed(kv, nil, 8*time.Second)
		}
		if err != nil {
			http.Error(w, "deploy: "+err.Error(), http.StatusBadRequest)
			return
		}
		if len(missing) > 0 {
			// P0.6: published on-chain but NOT yet adopted by every designated
			// mother — report pending, never success.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"pending": true, "missing": missing,
				"txid": logEntry.TxID, "fee": logEntry.Fee, "fee_hb": econ.FormatHB(logEntry.Fee),
			})
			return
		}
		writeAPIJSON(w, map[string]any{"txid": logEntry.TxID, "fee": logEntry.Fee, "fee_hb": econ.FormatHB(logEntry.Fee)})
	})

	n.RegisterHandler("/api/v1/submit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		// A submit payload is a tiny JSON envelope; cap it so a hostile body
		// cannot force an unbounded allocation before authentication and
		// admission even see the message.
		r.Body = http.MaxBytesReader(w, r.Body, maxSubmitBytes)
		var req struct {
			Process   string `json:"process"`
			Data      string `json:"data"`
			Fee       uint64 `json:"fee"`
			Priority  uint8  `json:"priority"`
			USSD      bool   `json:"ussd"`
			Children  uint8  `json:"children"`
			RequestID string `json:"request_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
			return
		}
		var id hash.H256
		var err error
		if req.Children > 0 {
			id, err = n.SubmitPriorityRequestedWithChildren(req.Process, req.Data, req.Fee, types.Priority(req.Priority), req.USSD, req.RequestID, req.Children)
		} else {
			id, err = n.SubmitPriorityRequested(req.Process, req.Data, req.Fee, types.Priority(req.Priority), req.USSD, req.RequestID)
		}
		if err != nil {
			// Single-writer ingress: the process's primary mother is the
			// only node that may sign and admit the write. Tell the caller
			// exactly where to resubmit (id + dialable URL).
			if writeAPINotPrimary(w, err) {
				return
			}
			// Load shedding (budget-derived pool cap): tell the sender to
			// back off and retry — 429 + Retry-After, not a client error.
			if errors.Is(err, mempool.ErrFull) {
				w.Header().Set("Retry-After", "1")
				http.Error(w, "submit: "+err.Error(), http.StatusTooManyRequests)
				return
			}
			http.Error(w, "submit: "+err.Error(), http.StatusBadRequest)
			return
		}
		// ?async=1: enqueue-only, return the id immediately. The default
		// synchronous path is the contract for real callers (the sender
		// must know success/failure — SDD §17); the async form exists so a
		// load driver can fire a deep queue and measure the system's true
		// commit rate (the sync form caps throughput at workers ÷ latency).
		// Completion is checked via /tx/status or the process's applied
		// counter, not by this response.
		if r.URL.Query().Get("async") == "1" {
			writeAPIJSON(w, map[string]any{"id": id, "msg_id": fmt.Sprintf("%x", id[:]), "ok": true, "queued": true})
			return
		}
		// Wait for the transaction to commit before returning 200 (SDD §17).
		// Fire-and-forget is unacceptable: the caller must know whether the
		// transaction succeeded or failed, not just that it was enqueued.
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
		defer cancel()
		if err := n.WaitForMsgCommitted(ctx, id, 3*time.Minute); err != nil {
			// A recorded terminal (dev) failure is returned to the sender
			// as 422 with the EXACT error — dev errors go back to the
			// developer (SDD §11); anything else is a timeout.
			if msg, ok := n.TerminalFailure(id); ok {
				http.Error(w, msg, http.StatusUnprocessableEntity)
			} else {
				http.Error(w, fmt.Sprintf("commit failed: %v", err), http.StatusGatewayTimeout)
			}
			return
		}
		// Belt and braces: the failure hook races the commit marker.
		if msg, ok := n.TerminalFailure(id); ok {
			http.Error(w, msg, http.StatusUnprocessableEntity)
			return
		}
		// The commit wait above may have returned on a MOTHER's word (mesh
		// probe) while this node's own state has not applied the log yet. A
		// caller that reads state from this node would see stale data, so
		// ?await=apply gives the local replica a short, bounded window to
		// catch up. Timeout is informational — the write IS committed; the
		// response says applied:false and the caller can read a mother or
		// poll /api/v1/tx/{id}. The bound is a replica-lag window, not the
		// commit wait: waiting the full commit timeout here would turn a
		// slow gossip replica into a slow API.
		applied := n.Engine.IsMsgCommitted(id)
		if !applied && r.URL.Query().Get("await") == "apply" {
			actx, acancel := context.WithTimeout(r.Context(), 10*time.Second)
			applied = n.WaitForMsgApplied(actx, id, 10*time.Second)
			acancel()
		}
		resp := map[string]any{"id": id, "msg_id": fmt.Sprintf("%x", id[:]), "ok": true, "committed": true, "applied": applied}
		if !applied {
			resp["note"] = "committed on the mesh; this replica has not applied it yet — read from a mother or poll /api/v1/tx/{id}"
		}
		writeAPIJSON(w, resp)
	})

	// POST /api/v1/submit-signed → admit a CLIENT-SIGNED message.
	//
	// The node never signs for the user: it reconstructs the exact
	// types.Message the client signed, verifies the embedded key owns From
	// and that Signature covers MessageBodyBytes, then admits it through the
	// same primary-mother path as /api/v1/submit. Nonce and timestamp are
	// bound into the message id and signed body, and the mempool/committed
	// index dedupes a replayed copy; stale and future-dated messages are
	// refused by admission. This is the custody-safe write path: the private
	// key never leaves the client.
	n.RegisterHandler("/api/v1/submit-signed", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxSubmitBytes)
		var wire signedSubmitWire
		if err := json.NewDecoder(r.Body).Decode(&wire); err != nil {
			http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
			return
		}
		msg, err := signedSubmitMessage(wire)
		if err != nil {
			http.Error(w, "submit-signed: "+err.Error(), http.StatusBadRequest)
			return
		}
		if _, err := n.SubmitMessageRequested(msg, wire.Fee, wire.RequestID); err != nil {
			if writeAPINotPrimary(w, err) {
				return
			}
			if errors.Is(err, mempool.ErrFull) {
				w.Header().Set("Retry-After", "1")
				http.Error(w, "submit-signed: "+err.Error(), http.StatusTooManyRequests)
				return
			}
			http.Error(w, "submit-signed: "+err.Error(), http.StatusBadRequest)
			return
		}
		id := msg.ID
		if r.URL.Query().Get("async") == "1" {
			writeAPIJSON(w, map[string]any{"id": id, "msg_id": fmt.Sprintf("%x", id[:]), "ok": true, "queued": true})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
		defer cancel()
		if err := n.WaitForMsgCommitted(ctx, id, 3*time.Minute); err != nil {
			if msg, ok := n.TerminalFailure(id); ok {
				http.Error(w, msg, http.StatusUnprocessableEntity)
			} else {
				http.Error(w, fmt.Sprintf("commit failed: %v", err), http.StatusGatewayTimeout)
			}
			return
		}
		if msg, ok := n.TerminalFailure(id); ok {
			http.Error(w, msg, http.StatusUnprocessableEntity)
			return
		}
		applied := n.Engine.IsMsgCommitted(id)
		if !applied && r.URL.Query().Get("await") == "apply" {
			actx, acancel := context.WithTimeout(r.Context(), 10*time.Second)
			applied = n.WaitForMsgApplied(actx, id, 10*time.Second)
			acancel()
		}
		writeAPIJSON(w, map[string]any{"id": id, "msg_id": fmt.Sprintf("%x", id[:]), "ok": true, "committed": true, "applied": applied})
	})

	// POST /api/v1/spawn {id, children?, module?, mothers?} → spawn a
	// process on this node (mempool path: the spawn log gossips and every
	// node registers it). children omitted/0 = the default dial (1
	// ring-selected verifier for user processes; core processes are
	// exempt). module: "kv" (default), "add", "mul", "sub", or "div" — the
	// verifiable-computation demo modules. mothers: OPTIONAL developer-
	// pinned mother set (SDD §6.3 path 1) — public URLs or stable node
	// keys, first entry becomes PrimaryMother; omitted = autoscaler-
	// managed default.
	n.RegisterHandler("/api/v1/spawn", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			ID       string   `json:"id"`
			Children *uint8   `json:"children"`
			Module   string   `json:"module"`
			Mothers  []string `json:"mothers"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json: "+err.Error(), http.StatusBadRequest)
			return
		}
		id := strings.TrimSpace(body.ID)
		if id == "" {
			http.Error(w, "id required", http.StatusBadRequest)
			return
		}
		if _, exists := n.Engine.GetProcess(id); exists {
			writeAPIJSON(w, map[string]any{"ok": true, "id": id, "note": "already exists"})
			return
		}
		children := uint8(0) // 0 → user default (1 verifier for non-core, core exempt)
		if body.Children != nil {
			children = *body.Children
		}
		var err error
		switch strings.TrimSpace(body.Module) {
		case "", "kv":
			if len(body.Mothers) > 0 {
				err = n.SpawnProcessPinned(id, "kv", children, body.Mothers)
			} else {
				err = n.SpawnProcess(id, children)
			}
		case "add", "mul", "sub", "div", "mulr":
			err = n.SpawnProcessPinned(id, strings.TrimSpace(body.Module), children, body.Mothers)
		default:
			http.Error(w, "unknown module: "+body.Module+" (want kv | add | mul | sub | div | mulr)", http.StatusBadRequest)
			return
		}
		if err != nil {
			http.Error(w, "spawn: "+err.Error(), http.StatusInternalServerError)
			return
		}
		p, _ := n.Engine.GetProcess(id)
		resp := map[string]any{"ok": true, "id": id, "children": p.Children}
		writeAPIJSON(w, resp)
	})

	// POST /api/v1/found-core → explicitly deploy the core processes
	// (hb, hns, gateway, apps) through the normal chain path (no-genesis
	// equal-peers mesh, SDD §9.2): no node founds them implicitly at boot;
	// the operator designates a founder per boot by calling this once. The
	// spawn logs gossip mesh-wide, so every node registers the core four
	// as chain facts. Idempotent per process; safe to call on any node.
	n.RegisterHandler("/api/v1/found-core", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if err := n.FoundCoreProcesses(); err != nil {
			http.Error(w, "found-core: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeAPIJSON(w, map[string]any{
			"ok":        true,
			"processes": []string{"hb", "hns", "gateway", "stakevault"},
		})
	})

	// POST /api/v1/resync {seed?} → re-pull the FULL chain stream from the
	// seed (or the given URL) right now. The boot auto-heal uses its own
	// timer; this endpoint is the on-demand form: a node that booted while
	// the core four were missing (or while hns state was empty) catches up
	// without a restart. GenesisSyncBestEffort is dedup-safe — already-held
	// logs are no-ops, so calling it at any time is harmless.
	n.RegisterHandler("/api/v1/resync", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Seed string `json:"seed"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&req)
		}
		seed := req.Seed
		if seed == "" {
			if peers := n.Peers(); len(peers) > 0 {
				seed = peers[0]
			}
		}
		if seed == "" {
			http.Error(w, "resync: no seed (node has no peers and none given)", http.StatusBadRequest)
			return
		}
		if err := n.GenesisSyncBestEffort(r.Context(), seed); err != nil {
			http.Error(w, "resync: "+err.Error(), http.StatusBadGateway)
			return
		}
		writeAPIJSON(w, map[string]any{"ok": true, "seed": seed})
	})

	n.RegisterHandler("/api/v1/tx/", func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimPrefix(r.URL.Path, "/api/v1/tx/")
		if len(raw) != 64 {
			http.Error(w, "bad tx id", http.StatusBadRequest)
			return
		}
		var id hash.H256
		if _, err := hex.Decode(id[:], []byte(raw)); err != nil {
			http.Error(w, "bad tx id", http.StatusBadRequest)
			return
		}
		committed := n.Engine.IsMsgCommitted(id)
		resp := map[string]any{"committed": committed}
		if errStr, ok := n.TerminalFailure(id); ok {
			resp["failed"] = true
			resp["error"] = errStr
		}
		// Mother/child verification surface (SDD v3.0 §6.5): report the log's
		// children dial and the ring-selected verifier addresses that attested
		// it, so the explorer/tests can PROVE a computation was verified.
		if logs, err := n.Engine.PublishedLogs(); err == nil {
			for _, l := range logs {
				if l.MsgID == id {
					resp["children"] = l.Children
					resp["status"] = string(l.Status)
					ids := make([]string, 0, len(l.ChildIDs))
					for _, c := range l.ChildIDs {
						ids = append(ids, fmt.Sprintf("%x", c))
					}
					resp["verifiers"] = ids
					resp["output"] = string(l.Outputs)
					break
				}
			}
		}
		writeAPIJSON(w, resp)
	})

	n.RegisterHandler("/api/v1/status", func(w http.ResponseWriter, r *http.Request) {
		procs := map[string]any{}
		for _, id := range n.Engine.KnownProcesses() {
			p, ok := n.Engine.GetProcess(id)
			if !ok {
				continue
			}
			// A bonded standby holds the registry record but no replica. Say so
			// explicitly instead of reporting the same empty map as an unknown
			// process: operators must see "current, not replicating".
			if !n.ServesLocalReads(id) {
				procs[id] = map[string]any{
					"replicated":    false,
					"children":      p.Children,
					"mother_target": p.MotherTarget,
					"mothers":       p.Mothers,
					"mother_count":  len(p.Mothers),
					"term":          p.StorageTerm,
				}
				continue
			}
			procs[id] = map[string]any{
				"replicated":    true,
				"children":      p.Children,
				"mother_target": p.MotherTarget,
				"mothers":       p.Mothers,      // ACTUAL mother set (explorer renders this array)
				"mother_count":  len(p.Mothers), // real replication figure (declared≠actual until scaled)
				"term":          p.StorageTerm,
				"balance":       func() uint64 { b, _ := n.Engine.Balance(id); return b }(),
				"balance_hb":    econ.FormatHB(func() uint64 { b, _ := n.Engine.Balance(id); return b }()),
				"applied_slot":  n.Engine.AppliedSlot(id),
			}
		}
		writeAPIJSON(w, map[string]any{
			"id":              n.ID,
			"node_id":         n.NodeID(),
			"addr":            n.Address(),
			"owner":           fmt.Sprintf("%x", n.Keys.Address()),
			"chain_root":      n.Engine.ChainRoot(),
			"mempool_pending": n.Mempool.Len(),
			"processes":       procs,
		})
	})

	n.RegisterHandler("/api/v1/state/", func(w http.ResponseWriter, r *http.Request) {
		pid := strings.TrimPrefix(r.URL.Path, "/api/v1/state/")
		st, ok := n.Engine.State(pid)
		if !ok {
			http.Error(w, "unknown process", http.StatusNotFound)
			return
		}
		// Known but not replicated here (adopted registry record, or a record
		// whose mothers are all elsewhere): its state map is frozen at the last
		// local apply, so answering from it is a silent stale read and, since
		// callers diff this endpoint across nodes, a false agreement.
		if !n.ServesLocalReads(pid) {
			http.Error(w, "not a replica", http.StatusServiceUnavailable)
			return
		}
		keys := make([]string, 0, len(st))
		for k := range st {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var fp strings.Builder
		for _, k := range keys {
			fp.WriteString(k + "=" + string(st[k]) + ";")
		}
		writeAPIJSON(w, map[string]any{"process": pid, "keys": len(keys), "fingerprint": fp.String()})
	})

	n.RegisterHandler("/api/v1/mem", func(w http.ResponseWriter, r *http.Request) {
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		writeAPIJSON(w, map[string]any{
			"heap_alloc": ms.HeapAlloc,
			"heap_sys":   ms.HeapSys,
			"num_gc":     ms.NumGC,
			"goroutines": runtime.NumGoroutine(),
			"rss":        apiRSSBytes(),
		})
	})

	n.RegisterHandler("/api/v1/burst-drain", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		n.BurstDrain()
		writeAPIJSON(w, map[string]any{"ok": true})
	})

	// Dynamic mother scaling endpoints.
	n.RegisterHandler("/api/v1/add-mother", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Process string `json:"process"`
			Mother  string `json:"mother"` // 32-byte node ID (SHA256(pubkey))
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
			return
		}
		// Store the 32-byte node ID in the process's mother list.
		if err := n.Engine.AddMother(req.Process, req.Mother); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Notify ALL mothers about the updated list so they register the process.
		go n.NotifyAllMothers(req.Process)
		writeAPIJSON(w, map[string]any{"ok": true, "process": req.Process, "added": req.Mother})
	})
	n.RegisterHandler("/api/v1/remove-mother", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Process string `json:"process"`
			Mother  string `json:"mother"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := n.Engine.RemoveMother(req.Process, req.Mother); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeAPIJSON(w, map[string]any{"ok": true, "process": req.Process, "removed": req.Mother})
	})

	// Drill surface: raise a slash accusation against a bonded holder (SDD
	// §6.6). Signs the event with THIS node's key and submits it to the vault
	// as `slash <event>` — exactly BroadcastSlash's path, reachable over HTTP
	// like every other control action. The vault re-verifies the event
	// signature and that the challenger is bonded; the accusation's truth is
	// the challenger's signature today (the evidence wave replaces that with
	// a challenge log and a slot-derived deadline).
	n.RegisterHandler("/api/v1/slash", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Holder string `json:"holder"` // 32-byte holder address (hex)
			// Offence optionally names the fault being punished. Supplying
			// the SAME offence twice is refused after the first punishment
			// (the vault keys its guard on offence+holder); omitting it keeps
			// the legacy per-accusation behaviour for untrusted/legacy
			// callers.
			Offence string `json:"offence"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
			return
		}
		raw, err := hex.DecodeString(strings.TrimSpace(req.Holder))
		if err != nil || len(raw) != 32 {
			http.Error(w, "holder must be 32-byte hex", http.StatusBadRequest)
			return
		}
		var holder hash.H256
		copy(holder[:], raw)
		var offence hash.H256
		if req.Offence != "" {
			oraw, oerr := hex.DecodeString(strings.TrimSpace(req.Offence))
			if oerr != nil || len(oraw) != 32 {
				http.Error(w, "offence must be 32-byte hex", http.StatusBadRequest)
				return
			}
			copy(offence[:], oraw)
			if n.Engine.SlashApplied(offence, holder) {
				http.Error(w, "offence already punished for this holder", http.StatusConflict)
				return
			}
		}
		slashed := n.BroadcastSlashFor(holder, offence)
		if slashed.Sign() == 0 {
			http.Error(w, "slash not raised (no bond to take, or this node holds none — see node log)", http.StatusUnprocessableEntity)
			return
		}
		writeAPIJSON(w, map[string]any{"ok": true, "slashed": slashed.String(), "offence": req.Offence})
	})

	// Operator repair (P0.8): designate a process's primary mother (I-PMC-1).
	// Must be a member of the process's mother set; use the registry
	// node_id (motherKey) form.
	n.RegisterHandler("/api/v1/set-primary", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Process string `json:"process"`
			Mother  string `json:"mother"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad body: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := n.Engine.SetPrimaryMother(req.Process, req.Mother); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		n.BumpProcessEpoch(req.Process) // P1.1: membership changed
		writeAPIJSON(w, map[string]any{"ok": true, "process": req.Process, "primary": req.Mother})
	})

	// Node stats endpoint for explorer (SDD §23).
	// Computes data directly from the engine — no accumulator needed.
	// P2 telemetry: eviction causes, failover, registry pushes, invariants.
	n.RegisterHandler("/api/v1/telemetry", func(w http.ResponseWriter, r *http.Request) {
		writeAPIJSON(w, n.Telemetry())
	})
	n.RegisterHandler("/api/v1/stats", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		stats := n.ExplorerStats() // counters + identity + chain, one source of truth
		if stats.PublicURL == "" {
			// LAN-pinned node: PublicURL() stays empty (a LAN pin is never
			// an internet claim), but the explorer attributes a fetched
			// stats payload to its registry record by publicUrl — report
			// the operator-pinned name base so the match works.
			stats.PublicURL = lanPublishBaseURL
		}
		writeAPIJSON(w, stats)
	})

	// Node stats history endpoint for explorer charts.
	n.RegisterHandler("/api/v1/stats/history", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		nStr := r.URL.Query().Get("n")
		count := 100
		if nStr != "" {
			if v, err := strconv.Atoi(nStr); err == nil && v > 0 {
				count = v
			}
		}
		history := n.StatsHistory().Recent(count)
		writeAPIJSON(w, map[string]any{"snapshots": history})
	})

	// Transaction list endpoint for explorer.
	n.RegisterHandler("/api/v1/transactions", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		nStr := r.URL.Query().Get("n")
		count := 30 // default: top 30
		if nStr != "" {
			if v, err := strconv.Atoi(nStr); err == nil && v > 0 {
				count = v
			}
		}
		txs := n.RecentTxs(count)
		writeAPIJSON(w, map[string]any{"transactions": txs, "total": len(txs)})
	})

	// Token holders endpoint for explorer.
	n.RegisterHandler("/api/v1/token-holders", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", http.StatusMethodNotAllowed)
			return
		}
		tokenProc := scp.GenesisTokenID // HB token ledger (SDD §22)
		st, ok := n.Engine.State(tokenProc)
		if !ok {
			writeAPIJSON(w, map[string]any{"holders": []any{}, "total": 0})
			return
		}
		var holders []map[string]any
		var totalSupply float64
		for k, v := range st {
			if len(k) > 4 && k[:4] == "bal:" {
				addr := k[4:]
				balStr := string(v)
				var bal float64
				fmt.Sscanf(balStr, "%f", &bal)
				if bal > 0 {
					holder := map[string]any{
						"address": addr,
						"balance": balStr,
						// FULL precision: format from the EXACT integer string the
						// ledger stores — float64 cannot represent 20-digit mHB
						// balances and rounded small wallets to 0.00.
						"balance_hb": econ.FormatHBStringExact(balStr),
					}
					// Protocol wallets get their display names (SDD §11.8, §21.6):
					// the explorer renders these as labeled rows instead of
					// opaque hashes.
					if label, known := scp.ProtocolWalletLabels[addr]; known {
						holder["label"] = label
						holder["protocol"] = true
					}
					holders = append(holders, holder)
					totalSupply += bal
				}
			}
		}
		// Add percentage allocation.
		for _, h := range holders {
			var bal float64
			fmt.Sscanf(h["balance"].(string), "%f", &bal)
			if totalSupply > 0 {
				h["percent"] = fmt.Sprintf("%.2f", bal/totalSupply*100)
			} else {
				h["percent"] = "0.00"
			}
		}
		// Richest first (SDD §20 explorer holder list): sort by balance,
		// descending, before serving.
		sort.SliceStable(holders, func(i, j int) bool {
			bi, _ := strconv.ParseFloat(holders[i]["balance"].(string), 64)
			bj, _ := strconv.ParseFloat(holders[j]["balance"].(string), 64)
			return bi > bj
		})
		writeAPIJSON(w, map[string]any{"holders": holders, "total": len(holders), "total_supply": totalSupply})
	})

	// NOTE: /registry/nodes is owned by network.MountRegistryAPI (canonical
	// registry with nodeIDs, ranked endpoints and reachability). Explorer
	// aggregation reads that same endpoint — its NodeInfo JSON is a superset
	// of the old shape (addr, node_id, name, online are all present).
}

func writeAPIJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// writeAPINotPrimary maps the node's single-writer ingress refusal to the
// machine-readable 421 response. The body carries the process's actual
// primary mother identity (stable nodeID/mother key) and its dialable URL, so
// an SDK can resubmit there and an operator can copy them. Reports whether the
// error was a *node.NotPrimaryError.
func writeAPINotPrimary(w http.ResponseWriter, err error) bool {
	var np *node.NotPrimaryError
	if !errors.As(err, &np) {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusMisdirectedRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":       "not_primary",
		"message":     np.Error(),
		"process":     np.ProcessID,
		"primary":     np.Primary,
		"primary_id":  np.PrimaryID,
		"primary_url": np.PrimaryURL,
		"self":        np.SelfID,
		"self_url":    np.SelfURL,
	})
	return true
}

// apiRSSBytes returns this process's resident set size (cross-platform,
// see sysres); 0 when unavailable.
func apiRSSBytes() uint64 { return sysres.SelfRSS() }
