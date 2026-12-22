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

// cmdHeal demonstrates the storage self-healing loop (SDD §10.3, I-REP-1 /
// I-HEAL-1): a blob with motherTarget=2 on a 3-node mesh loses a designated
// holder, and the acting holder's heal pass — probe → slash → re-replicate
// to the deterministic reserve — restores the healthy count to the declared
// floor. -failover kills the PRIMARY holder instead, so the successor
// designated holder takes over (primary-failover). Runs one pass by
// default; -passes/-interval run the periodic loop to show the floor is
// maintained continuously.
func cmdHeal(args []string) error {
	fs := flag.NewFlagSet("heal", flag.ExitOnError)
	passes := fs.Int("passes", 1, "number of heal passes to run")
	interval := fs.Duration("interval", 300*time.Millisecond, "pause between passes")
	failover := fs.Bool("failover", false, "kill the PRIMARY designated holder so the successor takes over")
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
	// Each node owns its own stake registry — stake state is per-node, and
	// slash events propagate between nodes via gossip (SDD §11.7). All
	// registries carry the same stakes so holder derivations agree.
	newReg := func() *consensus.Registry {
		r := consensus.NewRegistry(big.NewInt(1000))
		for _, kp := range []*keys.KeyPair{kp1, kp2, kp3} {
			r.Stake(kp.Address(), big.NewInt(5000))
		}
		return r
	}

	n1, err := node.New("n1", kp1, node.Options{Addr: "127.0.0.1:0", StakeRegistry: newReg()})
	if err != nil {
		return err
	}
	defer n1.Close()
	n2, err := node.New("n2", kp2, node.Options{Addr: "127.0.0.1:0", Peers: []string{n1.Address()}, StakeRegistry: newReg()})
	if err != nil {
		return err
	}
	defer n2.Close()
	n3, err := node.New("n3", kp3, node.Options{Addr: "127.0.0.1:0", Peers: []string{n1.Address()}, StakeRegistry: newReg()})
	if err != nil {
		return err
	}
	defer n3.Close()
	nodes := []*node.Node{n1, n2, n3}
	for _, a := range nodes {
		for _, b := range nodes {
			if a != b {
				a.AddPeer(b.Address())
			}
		}
		a.MeshRing()
	}

	// The process demands 2 motherTarget: 2 of the 3 staked nodes are designated
	// holders of each archived blob.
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

	// Commit a blob; every node archives it from the gossiped log.
	log, err := n1.SendMessage(ctx, "store", "set greeting=Harambee", 1)
	if err != nil {
		return fmt.Errorf("send: %w", err)
	}
	target := n1.Engine.ChainRoot()
	for _, n := range []*node.Node{n2, n3} {
		if _, err := n.WaitForConvergence(ctx, target, 5*time.Second); err != nil {
			return fmt.Errorf("%s did not converge: %w", n.ID, err)
		}
	}
	root, err := n1.Chunks.DataRoot(log)
	if err != nil {
		return err
	}

	designated := consensus.HolderSet(n1.Engine.StakeRegistry(), root, 2)
	if len(designated) != 2 {
		return fmt.Errorf("designated holders = %d, want 2", len(designated))
	}
	pool := consensus.HolderPool(n1.Engine.StakeRegistry(), root, 2)
	fmt.Printf("blob %x… committed · mothers=2 · retention pool (designated + 1 reserve):\n", root[:4])
	var victim, primaryNode, healer, replacement *node.Node
	for _, n := range nodes {
		role := "non-holder"
		if n.Keys.Address() == designated[0] {
			role = "primary holder"
		} else if n.Keys.Address() == designated[1] {
			role = "holder"
		} else if inPool(pool, n.Keys.Address()) {
			role = "reserve holder"
		}
		switch n.Keys.Address() {
		case designated[0]:
			primaryNode = n
			if !*failover {
				healer = n // normally the primary acts
			}
		case designated[1]:
			victim = n
			if *failover {
				healer = n // primary-failover: the successor takes over
			}
		default:
			replacement = n
		}
		fmt.Printf("  %s (%s)\n", n.ID, role)
	}
	if victim == nil || primaryNode == nil || replacement == nil || healer == nil {
		return fmt.Errorf("could not map the designated set")
	}

	// Learn the mesh URL ↔ address registry while every node is alive: a
	// dead holder can never be asked.
	healer.RefreshPeerIdentities()

	// The holder goes offline: it can no longer prove the blob, so the
	// healthy count drops below the declared floor.
	dead := victim
	if *failover {
		dead = primaryNode
	}
	if err := dead.Close(); err != nil {
		return fmt.Errorf("close %s: %w", dead.ID, err)
	}
	fmt.Printf("\n%s (%s) goes offline → healthy count drops below the mother count · %s becomes the acting healer\n",
		dead.ID, map[bool]string{true: "primary", false: "holder"}[*failover], healer.ID)

	for pass := 1; pass <= *passes; pass++ {
		if pass > 1 {
			time.Sleep(*interval)
		}
		healed, slashed, err := healer.HealOnce(ctx)
		if err != nil {
			return fmt.Errorf("heal pass %d: %w", pass, err)
		}
		fmt.Printf("  pass %d: healed=%d slashed=%d\n", pass, healed, slashed)
	}

	// After the heal: the replacement holds the blob, the failed holder was
	// slashed 25% (converged mesh-wide via the gossiped event), and the
	// healthy count is back at the floor.
	ok, err := replacement.Chunks.Archived(root)
	if err != nil || !ok {
		return fmt.Errorf("replacement does not hold the blob after heal: ok=%v err=%v", ok, err)
	}
	stake := big.NewInt(5000)
	penalty := consensus.SlashPenalty(stake)
	wantStake := new(big.Int).Sub(new(big.Int).Set(stake), penalty)
	for _, n := range nodes {
		if n == dead {
			continue
		}
		gotStake := n.Engine.StakeRegistry().StakeOf(dead.Keys.Address())
		fund := n.Engine.FundBalance()
		fmt.Printf("  %s: %s stake=%s (−25%%) · fund=%d\n", n.ID, dead.ID, gotStake, fund)
		if gotStake.Cmp(wantStake) != 0 {
			return fmt.Errorf("%s: %s stake %s, want %s (slash must converge mesh-wide)", n.ID, dead.ID, gotStake, wantStake)
		}
	}
	fmt.Printf("  healthy holders after heal: %d (floor 2) · replacement %s holds the blob ✓\n",
		healer.HealHealthyCount(root), replacement.ID)

	// The healed copy is durable: the replacement is a deterministic reserve
	// member, so pruning retains it (no transient replacements).
	if pruned, err := replacement.PruneNonHolders(); err != nil {
		return fmt.Errorf("replacement prune: %w", err)
	} else if pruned != 0 {
		return fmt.Errorf("replacement pruned %d blobs — reserve members must retain", pruned)
	}
	ok, err = replacement.Chunks.Archived(root)
	if err != nil || !ok {
		return fmt.Errorf("replacement lost the blob to pruning")
	}
	fmt.Printf("  replacement survives PruneNonHolders (reserve-pool retention) ✓\n")

	// Idempotence: a further pass must neither slash again nor re-distribute.
	healed, slashed, err := healer.HealOnce(ctx)
	if err != nil {
		return err
	}
	if healed != 0 || slashed != 0 {
		return fmt.Errorf("extra pass healed=%d slashed=%d, want 0/0 (no double slash, no re-distribution)", healed, slashed)
	}
	fmt.Printf("  extra pass: healed=0 slashed=0 ✓ (floor maintained, no double slash)\n")
	fmt.Printf("\nself-healing loop: I-REP-1 (≥ mothers healthy holders) restored, durable, and maintained ✓\n")
	return nil
}

// inPool reports whether addr is a member of the retention pool.
func inPool(pool []hash.H256, addr hash.H256) bool {
	for _, p := range pool {
		if p == addr {
			return true
		}
	}
	return false
}
