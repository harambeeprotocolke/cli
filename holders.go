package main

import (
	"context"
	"flag"
	"fmt"
	"math/big"
	"time"

	"github.com/harambeeprotocolke/core/consensus"
	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/types"
)

// cmdHolders demonstrates the mother-holder slice of the storage layer (SDD
// §6.6, §10.3): a blob's declared durability (motherTarget) designates
// stake-weighted holders via the deterministic hash ring seeded from the
// data root, plus a deterministic reserve slot — the retention pool. Pool
// members keep their copies; non-holders prune (the archive is derived
// state); and holders answer storage challenges with Merkle proofs that
// verify against the data root.
func cmdHolders(args []string) error {
	fs := flag.NewFlagSet("holders", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	// Four staked nodes; the process demands 2 motherTarget, so 2 of the 4 are
	// designated holders and 1 more fills the deterministic reserve slot —
	// 3 hold, 1 prunes.
	kps := make([]*keys.KeyPair, 4)
	for i := range kps {
		kp, err := keys.Generate(nil)
		if err != nil {
			return err
		}
		kps[i] = kp
	}
	// Each node owns its own stake registry — stake state is per-node, and
	// slash events propagate between nodes via gossip. All registries carry
	// the same stakes so holder/verifier derivations agree mesh-wide.
	newReg := func() *consensus.Registry {
		r := consensus.NewRegistry(big.NewInt(1000))
		for _, kp := range kps {
			r.Stake(kp.Address(), big.NewInt(5000))
		}
		return r
	}

	n1, err := node.New("n1", kps[0], node.Options{Addr: "127.0.0.1:0", StakeRegistry: newReg()})
	if err != nil {
		return err
	}
	defer n1.Close()
	n2, err := node.New("n2", kps[1], node.Options{Addr: "127.0.0.1:0", Peers: []string{n1.Address()}, StakeRegistry: newReg()})
	if err != nil {
		return err
	}
	defer n2.Close()
	n3, err := node.New("n3", kps[2], node.Options{Addr: "127.0.0.1:0", Peers: []string{n1.Address()}, StakeRegistry: newReg()})
	if err != nil {
		return err
	}
	defer n3.Close()
	n4, err := node.New("n4", kps[3], node.Options{Addr: "127.0.0.1:0", Peers: []string{n1.Address()}, StakeRegistry: newReg()})
	if err != nil {
		return err
	}
	defer n4.Close()
	n1.AddPeer(n2.Address())
	n1.AddPeer(n3.Address())
	n1.AddPeer(n4.Address())
	nodes := []*node.Node{n1, n2, n3, n4}

	for _, n := range nodes {
		proc := &types.Process{
			ID:           "store",
			Owner:        n.Keys.Address(),
			ModuleFormat: scp.ModuleFormatKV,
			Children:     0,
			StorageTerm:  types.TermStandard,
			MotherTarget: 2,
		}
		if err := n.Engine.SpawnProcess(proc, nil); err != nil {
			return fmt.Errorf("spawn on %s: %w", n.ID, err)
		}
	}

	// Commit a blob: every node archives it from the gossiped log.
	log, err := n1.SendMessage(ctx, "store", "set greeting=Harambee", 1)
	if err != nil {
		return fmt.Errorf("send: %w", err)
	}
	target := n1.Engine.ChainRoot()
	for _, n := range []*node.Node{n2, n3, n4} {
		if _, err := n.WaitForConvergence(ctx, target, 5*time.Second); err != nil {
			return fmt.Errorf("%s did not converge: %w", n.ID, err)
		}
	}
	root, err := n1.Chunks.DataRoot(log)
	if err != nil {
		return err
	}

	// Deterministic retention pool: every node derives the same set — the 2
	// designated holders plus the 1 reserve slot.
	set := n1.HoldersOf(root, 2)
	fmt.Println("retention pool (mothers=2 → 2 designated + 1 reserve):")
	holderSet := map[hash.H256]bool{}
	for _, h := range set {
		holderSet[h] = true
		fmt.Printf("  pool member %x…\n", h[:4])
	}
	agreed := true
	for _, n := range nodes {
		other := n.HoldersOf(root, 2)
		if len(other) != len(set) {
			agreed = false
		}
		for i := range other {
			if other[i] != set[i] {
				agreed = false
			}
		}
	}
	fmt.Printf("  retention pool derived identically on all 4 nodes: %v\n", agreed)

	// Non-holders prune; holders keep. The archive is derived state, so a
	// non-holder can always re-derive its pruned copy via backfill.
	fmt.Println("durability enforcement:")
	for _, n := range nodes {
		pruned, err := n.PruneNonHolders()
		if err != nil {
			return fmt.Errorf("%s prune: %w", n.ID, err)
		}
		role := "holder  "
		if !holderSet[n.Keys.Address()] {
			role = "non-holder"
		}
		ok, err := n.Chunks.Archived(root)
		if err != nil {
			return err
		}
		fmt.Printf("  %s %s: pruned=%d blob-stored=%v\n", n.ID, role, pruned, ok)
	}

	// A holder answers a storage challenge with a Merkle proof of a random
	// chunk; the proof verifies against the data root on the challenger.
	var holder *node.Node
	for _, n := range nodes {
		if holderSet[n.Keys.Address()] {
			holder = n
			break
		}
	}
	// A live holder answers the challenge correctly.
	if err := n1.ChallengeHolder(ctx, holder.Address(), root, 42); err != nil {
		return fmt.Errorf("holder challenge failed: %w", err)
	}
	fmt.Printf("storage challenge (root %x…):\n", root[:4])
	fmt.Printf("  holder %s proved the blob (Merkle proof verified) ✓\n", holder.ID)

	// Slashing on challenge failure (SDD §6.6 + §11.7): the designated holder
	// goes offline, the challenger gets no proof, and the holder loses 25% of
	// its bond — 70% of it to the challenger that observed the failure, the
	// rest to the Read Pool (the Fund is not credited by a slash).
	fmt.Println("slash on challenge failure:")
	var victim *node.Node
	for _, n := range nodes {
		if holderSet[n.Keys.Address()] && n != holder {
			victim = n
			break
		}
	}
	if err := victim.Close(); err != nil {
		return fmt.Errorf("close victim: %w", err)
	}
	if err := n1.ChallengeHolder(ctx, victim.Address(), root, 7); err == nil {
		return fmt.Errorf("challenge of a dead holder must fail")
	}
	slashed := n1.BroadcastSlash(victim.Keys.Address())
	// The slash event propagates: every node applies the exact same vault
	// log, so stakes converge mesh-wide. FundBalance is the waiting probe —
	// it advances only with committed fees, so equality with the origin's
	// value means the receivers applied what the origin had when sampled.
	targetFund := n1.Engine.FundBalance()
	for _, n := range nodes {
		if n == victim {
			continue
		}
		if err := n.WaitForFund(ctx, targetFund, 5*time.Second); err != nil {
			return fmt.Errorf("%s: %w", n.ID, err)
		}
	}
	fmt.Printf("  holder %s went offline → challenge failed → slashed %d (-25%%)\n", victim.ID, slashed)
	for _, n := range nodes {
		if n == victim {
			continue
		}
		reg := n.Engine.StakeRegistry()
		fmt.Printf("  %s: stake %d · fund %d (slash applied mesh-wide)\n",
			n.ID, reg.StakeOf(victim.Keys.Address()), n.Engine.FundBalance())
	}

	// Lazy re-derive: the archive is derived state, so a pruned non-holder
	// reconstructs a blob from the committed log stream on demand.
	fmt.Println("lazy re-derive:")
	var nonHolder *node.Node
	for _, n := range nodes {
		if n != victim && !holderSet[n.Keys.Address()] {
			nonHolder = n
			break
		}
	}
	if nonHolder != nil {
		if _, err := nonHolder.RetrieveBlob(root); err != nil {
			return fmt.Errorf("re-derive on %s: %w", nonHolder.ID, err)
		}
		fmt.Printf("  %s (non-holder) re-derived blob %x… from the committed log stream ✓\n",
			nonHolder.ID, root[:4])
	}

	return nil
}
