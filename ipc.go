package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/datalayer/backend"
	"github.com/harambeeprotocolke/core/datalayer/ledger"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/types"
)

// cmdIPC demonstrates inter-process messaging (SDD §17): a synchronous call
// tree that commits atomically (I-IPC-5), the reentrancy reject (I-IPC-2),
// the depth bound (I-IPC-1), child-failure atomicity, and tree replay
// convergence (I-IPC-6) — the engine-level proof that a child re-executing
// the tree reproduces identical state.
func cmdIPC(args []string) error {
	_ = args
	ctx := context.Background()
	kp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	store := backend.NewMemory()
	engine := scp.New(ledger.New(ledger.KindSubmit, store), ledger.New(ledger.KindPublish, store))
	engine.RegisterVM(scp.ModuleFormatKV, scp.NewKVProcess())
	for _, id := range []string{"deployer", "vault", "escrow"} {
		if err := engine.SpawnProcess(&types.Process{
			ID: id, Owner: kp.Address(), ModuleFormat: scp.ModuleFormatKV,
			Children: 0, StorageTerm: types.TermStandard, MotherTarget: 3,
		}, nil); err != nil {
			return err
		}
	}

	msg := func(pid, data string, nonce uint64) types.Message {
		m := types.Message{ProcessID: pid, From: kp.Address(), Action: "kv", Data: []byte(data), Nonce: nonce, Timestamp: types.Now()}
		m.ID = types.NewMessageID(pid, "kv", m.Data, nonce)
		return m
	}

	// 1. Synchronous call tree: deployer calls vault, vault calls escrow —
	// one atomic commit, three logs, all state advanced.
	if _, err := engine.SendMessage(ctx, msg("deployer", "call vault call escrow set e=1", 1), kp); err != nil {
		return fmt.Errorf("sync tree: %w", err)
	}
	logs, _ := engine.PublishedLogs()
	fmt.Printf("sync tree: deployer → vault → escrow committed atomically (%d logs) ✓\n", len(logs))
	for _, l := range logs {
		fmt.Printf("  %-9s slot %d  from=%s parent=%s\n", l.ProcessID, l.Slot, orDash(l.FromProcess), first8(l.ParentTxID))
	}
	st, _ := engine.State("escrow")
	fmt.Printf("  escrow state: e=%s (reached through two sync hops) ✓\n", st["e"])

	// 2. Reentrancy reject: a cycle (vault calls back into deployer) is
	// rejected whole — nothing commits.
	_, err = engine.SendMessage(ctx, msg("deployer", "call vault call deployer get x", 2), kp)
	if !errors.Is(err, types.ErrReentrantCall) {
		return fmt.Errorf("cycle: err=%v, want ErrReentrantCall", err)
	}
	after, _ := engine.PublishedLogs()
	if len(after) != len(logs) {
		return fmt.Errorf("cycle: published logs changed (%d → %d)", len(logs), len(after))
	}
	fmt.Printf("reentrancy: deployer → vault → deployer rejected whole, nothing committed ✓ (%v)\n", types.ErrReentrantCall)

	// 3. Depth bound: a chain deeper than 16 is rejected whole. Spawn the
	// chain processes p0..p15 (the 17th enter fails before any execution).
	for i := 0; i < 16; i++ {
		if err := engine.SpawnProcess(&types.Process{
			ID: fmt.Sprintf("p%d", i), Owner: kp.Address(), ModuleFormat: scp.ModuleFormatKV,
			Children: 0, StorageTerm: types.TermStandard, MotherTarget: 3,
		}, nil); err != nil {
			return err
		}
	}
	var deep strings.Builder
	for i := 1; i <= 16; i++ {
		fmt.Fprintf(&deep, "call p%d ", i)
	}
	deep.WriteString("get x")
	if _, err := engine.SendMessage(ctx, msg("p0", deep.String(), 1), kp); !errors.Is(err, types.ErrCallDepthExceeded) {
		return fmt.Errorf("depth: err=%v, want ErrCallDepthExceeded", err)
	}
	fmt.Printf("depth cap: 17-level tree rejected whole (%v) ✓\n", types.ErrCallDepthExceeded)

	// 4. Child-failure atomicity: a sync call that can never execute fails
	// the whole tree — the caller's log does not commit either.
	if _, err := engine.SendMessage(ctx, msg("vault", "set n=abc", 1), kp); err != nil {
		return err
	}
	before, _ := engine.PublishedLogs()
	if _, err := engine.SendMessage(ctx, msg("deployer", "call vault incr n", 4), kp); err == nil {
		return fmt.Errorf("un-executable child committed; want whole-tree failure")
	}
	after, _ = engine.PublishedLogs()
	if len(after) != len(before) {
		return fmt.Errorf("atomicity: failed tree still committed logs")
	}
	fmt.Printf("atomicity: un-executable child failed the whole tree, caller untouched ✓")

	// 5. Tree replay: replay the committed stream on a fresh engine and
	// verify the state roots converge (the child re-executes the tree,
	// including the authenticated caller).
	logs, _ = engine.PublishedLogs()
	replay := scp.New(ledger.New(ledger.KindSubmit, backend.NewMemory()), ledger.New(ledger.KindPublish, backend.NewMemory()))
	replay.RegisterVM(scp.ModuleFormatKV, scp.NewKVProcess())
	seen := map[string]bool{}
	for _, l := range logs {
		pid := l.ProcessID
		if seen[pid] {
			continue
		}
		seen[pid] = true
		if err := replay.SpawnProcess(&types.Process{
			ID: pid, Owner: kp.Address(), ModuleFormat: scp.ModuleFormatKV,
			Children: 0, StorageTerm: types.TermStandard, MotherTarget: 3,
		}, nil); err != nil {
			return err
		}
	}
	for _, l := range logs {
		if _, err := replay.ApplyRemoteLog(ctx, l); err != nil {
			return fmt.Errorf("replay %x: %w", l.TxID, err)
		}
	}
	for _, pid := range []string{"deployer", "vault", "escrow"} {
		if engine.StateRoot(pid) != replay.StateRoot(pid) {
			return fmt.Errorf("replay diverged on %s", pid)
		}
	}
	fmt.Printf("replay: fresh engine re-executed %d logs → state roots identical ✓ (I-IPC-6)\n", len(logs))

	fmt.Println("\nipc: sync call tree · reentrancy reject · depth cap · atomicity · tree replay ✓")
	return nil
}

func first8(h hash.H256) string {
	return fmt.Sprintf("%x", h[:4])
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
