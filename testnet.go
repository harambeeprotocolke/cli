package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/node"
)

// cmdTestnet brings up a 3-node mesh in one process, submits messages with
// deliberately out-of-order fees to node 1's mempool, and demonstrates that
// the proposer drains them in fee-priority order while gossip replicates every
// committed log — every node ends with the same chain root and derived state.
func cmdTestnet(args []string) error {
	fs := flag.NewFlagSet("testnet", flag.ExitOnError)
	msgs := fs.Int("msgs", 3, "number of messages to submit to the mempool on node 1")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx := context.Background()

	kp1, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	kp2, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	kp3, err := keys.Generate(nil)
	if err != nil {
		return err
	}

	// Bootstrap topology: n1 is the seed; n2 and n3 know n1 (and each other).
	n1, err := node.New("n1", kp1, node.Options{Addr: "127.0.0.1:0"})
	if err != nil {
		return err
	}
	defer n1.Close()
	n2, err := node.New("n2", kp2, node.Options{Addr: "127.0.0.1:0", Peers: []string{n1.Address()}})
	if err != nil {
		return err
	}
	defer n2.Close()
	n3, err := node.New("n3", kp3, node.Options{Addr: "127.0.0.1:0", Peers: []string{n1.Address(), n2.Address()}})
	if err != nil {
		return err
	}
	defer n3.Close()
	// n1 learns about n2/n3 so it can gossip outward.
	n1.AddPeer(n2.Address())
	n1.AddPeer(n3.Address())

	// Every node runs the same processes ("replicate logs, derive state"): one
	// native Go KV process and one WASM-compiled KV process (Phase 8 hybrid).
	for _, n := range []*node.Node{n1, n2, n3} {
		if err := n.SpawnProcess("payments", 0); err != nil {
			return fmt.Errorf("spawn on %s: %w", n.ID, err)
		}
		if err := n.SpawnWasmProcess("counter", 0); err != nil {
			return fmt.Errorf("spawn wasm on %s: %w", n.ID, err)
		}
	}

	fmt.Println("3-node mesh up:")
	for _, n := range []*node.Node{n1, n2, n3} {
		fmt.Printf("  %s @ %s peers=%v\n", n.ID, n.Address(), n.Peers())
	}

	// Submit all messages before starting the proposers, so the drain order
	// is pure fee priority rather than arrival timing.
	type meta struct {
		key string
		fee uint64
	}
	submitted := map[hash.H256]meta{}
	fmt.Printf("submitting %d messages to n1's mempool (drain order = fee desc):\n", *msgs)
	for i := 1; i <= *msgs; i++ {
		key := fmt.Sprintf("k%d", i)
		data := fmt.Sprintf("set %s=%d", key, i)
		// Banded-compliant fees (≥ 112,500 = the LOW/STANDARD/children-0/
		// motherTarget-3 minimum at the default base), kept distinct so drain
		// order is pure fee priority.
		fee := uint64(10_000_000_000_000_000) * uint64(i) // ~0.01 HB per tx
		msgID, err := n1.Submit("payments", data, fee)
		if err != nil {
			return fmt.Errorf("submit %d: %w", i, err)
		}
		submitted[msgID] = meta{key: key, fee: fee}
		fmt.Printf("  submitted %s fee=%s (%d) pending=%d\n", key, econ.FormatHB(fee), fee, n1.Mempool.Pending("payments"))
	}

	// Two messages to the WASM process (banded-compliant fee each, FIFO
	// order): incr n → 1, 2.
	for i := 1; i <= 2; i++ {
		if _, err := n1.Submit("counter", "incr n", 10_000_000_000_000_000_000); err != nil {
			return fmt.Errorf("submit wasm %d: %w", i, err)
		}
	}

	// Start the proposers: n1 drains its mempool; n2/n3 have empty pools and
	// only apply gossip.
	n1.Start(ctx)
	n2.Start(ctx)
	n3.Start(ctx)

	// Wait for the proposer to drain the whole queue on n1 (payments + wasm).
	if err := n1.WaitForLogCount(ctx, *msgs+2, 10*time.Second); err != nil {
		return fmt.Errorf("n1 drain: %w", err)
	}

	// Print the actual commit order from the publish ledger (sequence order).
	fmt.Println("n1 committed in fee-priority order:")
	logs, err := n1.Engine.PublishedLogs()
	if err != nil {
		return err
	}
	for i, l := range logs {
		var diff map[string]string
		if err := json.Unmarshal(l.StateDiff, &diff); err != nil {
			return fmt.Errorf("decode diff %d: %w", i, err)
		}
		key := ""
		for k := range diff {
			key = k
		}
		if m, ok := submitted[l.MsgID]; ok {
			fmt.Printf("  %d. %s (fee %s) tx %x\n", i+1, m.key, econ.FormatHB(m.fee), l.TxID)
		} else {
			fmt.Printf("  %d. counter:%s (wasm) tx %x\n", i+1, key, l.TxID)
		}
	}

	// Measure the Phase 7 gossip gate with one live log: a synchronous commit
	// broadcasts immediately, so time-to-convergence is pure gossip + polling
	// — not mempool drain (which had already converged the mesh above).
	probe, err := n1.SendMessage(ctx, "payments", "set probe=live", 999)
	if err != nil {
		return fmt.Errorf("probe send: %w", err)
	}
	fmt.Printf("live gossip probe: tx %x\n", probe.TxID)
	start := time.Now()
	target := n1.Engine.ChainRoot()
	for _, n := range []*node.Node{n2, n3} {
		root, err := n.WaitForConvergence(ctx, target, 10*time.Second)
		if err != nil {
			return fmt.Errorf("%s: %w", n.ID, err)
		}
		fmt.Printf("  %s converged: %x\n", n.ID, root)
	}
	latency := time.Since(start)
	if latency > 500*time.Millisecond {
		fmt.Printf("  gossip latency: %s — exceeds the 500 ms Phase 7 gate on this machine\n", latency)
	} else {
		fmt.Printf("  gossip latency (live log → mesh converged): %s (< 500 ms gate ✓)\n", latency)
	}

	// Prove each node derived the same state independently.
	s1, _ := n1.Engine.State("payments")
	s2, _ := n2.Engine.State("payments")
	s3, _ := n3.Engine.State("payments")
	for i := 1; i <= *msgs; i++ {
		key := fmt.Sprintf("k%d", i)
		want := fmt.Sprintf("%d", i)
		if string(s1[key]) != want || string(s2[key]) != want || string(s3[key]) != want {
			return fmt.Errorf("state divergence on %s: %q %q %q", key, s1[key], s2[key], s3[key])
		}
	}
	// The WASM process must have derived the same counter state everywhere.
	c1, _ := n1.Engine.State("counter")
	c2, _ := n2.Engine.State("counter")
	c3, _ := n3.Engine.State("counter")
	if string(c1["n"]) != "2" || string(c2["n"]) != "2" || string(c3["n"]) != "2" {
		return fmt.Errorf("wasm counter divergence: %q %q %q", c1["n"], c2["n"], c3["n"])
	}

	fmt.Printf("\nmesh converged: all 3 nodes share chain root %x\n", target)
	fmt.Printf("  payments=%v\n  counter (wasm)=%v\n", s1, c1)

	// Storage fusion (Phase 4): every committed log was archived as packed
	// chunks at the publish finality boundary. Show the archive on n1 and
	// round-trip each blob back to its committed log.
	fmt.Println("\nchunk archive (irys storage layer fused in):")
	blobs, err := n1.Chunks.Blobs()
	if err != nil {
		return fmt.Errorf("chunk blobs: %w", err)
	}
	logs, err = n1.Engine.PublishedLogs()
	if err != nil {
		return err
	}
	if len(blobs) != len(logs) {
		return fmt.Errorf("archive has %d blobs but publish ledger has %d logs", len(blobs), len(logs))
	}
	for i, b := range blobs {
		// Round-trip: unpack the chunks, reassemble, and compare against the
		// log this blob should be (archive order == publish order).
		got, err := n1.Chunks.Retrieve(b.DataRoot)
		if err != nil {
			return fmt.Errorf("retrieve blob %d: %w", i, err)
		}
		if got.TxID != logs[i].TxID {
			return fmt.Errorf("blob %d round-trips to tx %x, want %x", i, got.TxID, logs[i].TxID)
		}
		fmt.Printf("  blob %d: dataRoot %x · %d B · %d chunk(s) · term %s · round-trip ✓\n",
			i+1, b.DataRoot, b.DataSize, b.Chunks, b.StorageTerm)
	}
	fmt.Printf("  %d committed logs archived as packed chunks ✓\n", len(blobs))

	// Backfill reconciliation: the archive is derived from the log stream, so
	// any blob missing after a crash or a failed best-effort archival is
	// re-archived from its log. A fresh mesh has nothing missing.
	backfilled, err := n1.BackfillArchive()
	if err != nil {
		return fmt.Errorf("backfill: %w", err)
	}
	fmt.Printf("  backfill: %d blob(s) missing, archive consistent ✓\n", backfilled)

	fmt.Println("3-node testnet: priority mempool + native + WASM processes + chunk archive ✓")
	return nil
}
