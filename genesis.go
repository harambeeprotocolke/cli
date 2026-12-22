package main

import (
	"context"
	"flag"
	"fmt"

	"github.com/harambeeprotocolke/core/config"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/node"
)

// cmdGenesis demonstrates the chain-origin boundary (SDD §16, I-GEN-1): a
// sovereign genesis pins a node to one chain, and every node on that chain
// builds the same anchor from the same rules. A same-genesis mesh syncs
// normally; a node on a different genesis is refused at discovery and sync —
// it never derives state from a stream that did not originate on its chain.
func cmdGenesis(args []string) error {
	fs := flag.NewFlagSet("genesis", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	// The sovereign genesis: Kenyan validators + 3-of-5 snapshot signers +
	// fixed fund/fee rules. Same inputs ⇒ same anchor everywhere.
	sovereign := func() *config.Genesis {
		g := config.NewGenesis(
			[]string{"hb1…v1", "hb1…v2", "hb1…v3", "hb1…v4", "hb1…v5"},
			[]string{"hb1…s1", "hb1…s2", "hb1…s3", "hb1…s4", "hb1…s5"},
			1_000_000,
		)
		return &g
	}

	newNode := func(id string, g *config.Genesis) (*node.Node, error) {
		kp, err := keys.Generate(nil)
		if err != nil {
			return nil, err
		}
		return node.New(id, kp, node.Options{Addr: "127.0.0.1:0", Genesis: g})
	}

	n1, err := newNode("n1", sovereign())
	if err != nil {
		return err
	}
	defer n1.Close()
	n2, err := newNode("n2", sovereign())
	if err != nil {
		return err
	}
	defer n2.Close()
	a1, a2 := n1.GenesisAnchor(), n2.GenesisAnchor()
	if a1 != a2 {
		return fmt.Errorf("same-genesis anchors diverged: %x vs %x", a1, a2)
	}
	anchor := a1
	fmt.Printf("sovereign genesis: 5 validators · 5 signers · fund 5%% · base 1000000\n")
	fmt.Printf("  same inputs ⇒ same anchor %x… on every node (I-GEN-1) ✓\n", anchor[:4])

	// A same-genesis mesh: n1 commits, n2 syncs, roots agree.
	if err := n1.SpawnProcess("payments", 0); err != nil {
		return err
	}
	if err := n2.SpawnProcess("payments", 0); err != nil {
		return err
	}
	if _, err := n1.SendMessage(ctx, "payments", "set greeting=Harambee", 1); err != nil {
		return err
	}
	n1.AddPeer(n2.Address())
	if err := n2.SyncFrom(ctx, n1.Address()); err != nil {
		return fmt.Errorf("same-genesis sync: %w", err)
	}
	if r := n2.Engine.ChainRoot(); r != n1.Engine.ChainRoot() {
		return fmt.Errorf("n2 root %x != n1 root %x", r, n1.Engine.ChainRoot())
	}
	fmt.Printf("  same-genesis mesh: n2 synced %d log(s) from n1 · chain root agreed ✓\n", n2.Height())

	// A different-chain node is refused at the boundary — before any state
	// is applied.
	other := config.NewGenesis([]string{"hb1…v9"}, []string{"hb1…s9"}, 1_000_000)
	n3, err := newNode("n3", &other)
	if err != nil {
		return err
	}
	defer n3.Close()
	if err := n3.SpawnProcess("payments", 0); err != nil {
		return err
	}
	if _, err := n3.Discover(ctx, n1.Address()); err == nil {
		return fmt.Errorf("discovery from a different-chain seed must be refused")
	}
	a3 := n3.GenesisAnchor()
	fmt.Printf("  different-chain node n3 (anchor %x…) refused at discovery ✓\n", a3[:4])
	if err := n3.SyncFrom(ctx, n1.Address()); err == nil {
		return fmt.Errorf("sync from a different-chain peer must be refused")
	}
	if logs, _ := n3.Engine.PublishedLogs(); len(logs) != 0 {
		return fmt.Errorf("different-chain node applied %d logs, want 0", len(logs))
	}
	fmt.Printf("  different-chain node refused at sync · applied 0 logs ✓\n")

	fmt.Println("\ngenesis: chain origin pinned · same-chain mesh converges · foreign chains refused ✓")
	return nil
}
