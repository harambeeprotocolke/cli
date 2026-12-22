package main

import (
	"context"
	"flag"
	"fmt"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// cmdRing demonstrates the consistent hash ring and deterministic role
// assignment (SDD v3.0 §6.3): every node builds the same ring over the mesh,
// so every node derives the same mother (executor) and the same N children
// (verifiers) for a process — and a live dial-2 commit is attested by exactly
// the ring-assigned children, executing in parallel (§6.5).
func cmdRing(args []string) error {
	fs := flag.NewFlagSet("ring", flag.ExitOnError)
	nodes := fs.Int("nodes", 4, "number of nodes in the mesh (2..6)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *nodes < 2 || *nodes > 6 {
		return fmt.Errorf("ring: nodes must be 2..6, got %d", *nodes)
	}

	ctx := context.Background()

	// Build the mesh: node 1 is the seed; every later node knows all prior
	// ones, and the seed learns everyone (a fully-connected mesh).
	ns := make([]*node.Node, *nodes)
	addrKey := map[string]hash.H256{}
	for i := 0; i < *nodes; i++ {
		kp, err := keys.Generate(nil)
		if err != nil {
			return err
		}
		opts := node.Options{Addr: "127.0.0.1:0"}
		for j := 0; j < i; j++ {
			opts.Peers = append(opts.Peers, ns[j].Address())
		}
		n, err := node.New(fmt.Sprintf("n%d", i+1), kp, opts)
		if err != nil {
			return err
		}
		defer n.Close()
		ns[i] = n
		addrKey[n.Address()] = kp.Address()
	}
	for _, n := range ns {
		for _, m := range ns {
			if m != n {
				n.AddPeer(m.Address())
			}
		}
	}

	fmt.Printf("%d-node mesh up:\n", *nodes)
	for _, n := range ns {
		key := n.Keys.Address()
		fmt.Printf("  %s @ %s (key %x…) peers=%d\n", n.ID, n.Address(), key[:4], len(n.Peers()))
	}

	// Every node builds the ring from the same membership and derives the
	// same roles for the same process.
	fmt.Println("\nrole assignment (consistent hash ring, §6.3):")
	process := "land-registry"
	var firstRoles string
	for i, n := range ns {
		ring := n.MeshRing()
		roles := n.AssignRoles(process, 2)
		fmt.Printf("  %s: ring=%d member(s) → mother %s · children %v\n",
			n.ID, ring.Size(), shortAddr(roles.Mother), shortList(roles.Children))
		flat := roles.Mother + "|" + joinList(roles.Children)
		if i == 0 {
			firstRoles = flat
		} else if flat != firstRoles {
			return fmt.Errorf("role assignment diverged: %q vs %q", firstRoles, flat)
		}
	}
	fmt.Printf("  roles identical on all %d nodes ✓ (same ring ⇒ same mother/children)\n", *nodes)

	// The ring-assigned children are the attestors for a live dial-2 commit:
	// the mother executes, the two children re-verify in parallel (§6.5), and
	// the committed log records exactly the ring children.
	attestor := ns[0]
	for _, n := range ns {
		if err := n.SpawnProcess(process, 2); err != nil {
			return fmt.Errorf("spawn on %s: %w", n.ID, err)
		}
	}
	roles := attestor.AssignRoles(process, 2)
	attestor.Engine.SetAttestationHook(func(_ context.Context, log *types.ExecutionLog, _ *state.Working, i int) (hash.H256, error) {
		r := attestor.AssignRoles(log.ProcessID, int(log.Children))
		if i >= len(r.Children) {
			return hash.H256{}, fmt.Errorf("child index %d beyond ring children %v", i, r.Children)
		}
		return addrKey[r.Children[i]], nil
	})

	fmt.Println("\nlive commit (dial 2, attested by ring-assigned children in parallel):")
	log, err := attestor.SendMessage(ctx, process, "set county=Kajiado", 1)
	if err != nil {
		return fmt.Errorf("send: %w", err)
	}
	want := []hash.H256{addrKey[roles.Children[0]], addrKey[roles.Children[1]]}
	if len(log.ChildIDs) != 2 || log.ChildIDs[0] != want[0] || log.ChildIDs[1] != want[1] {
		return fmt.Errorf("committed children = %v, want ring children %v", log.ChildIDs, want)
	}
	fmt.Printf("  tx %x… · executor (mother) %s\n", log.TxID[:4], shortAddr(roles.Mother))
	for i, c := range log.ChildIDs {
		fmt.Printf("  child %d: %x… (ring-assigned verifier, attested in parallel) ✓\n", i+1, c[:4])
	}
	for _, n := range ns[1:] {
		if _, err := n.WaitForConvergence(ctx, attestor.Engine.ChainRoot(), 10*time.Second); err != nil {
			return fmt.Errorf("%s: %w", n.ID, err)
		}
	}
	st, ok := attestor.Engine.State(process)
	if !ok || string(st["county"]) != "Kajiado" {
		return fmt.Errorf("state after commit = %v", st)
	}
	for _, n := range ns[1:] {
		s, _ := n.Engine.State(process)
		if string(s["county"]) != "Kajiado" {
			return fmt.Errorf("%s diverged: %v", n.ID, s)
		}
	}
	root := attestor.Engine.ChainRoot()
	fmt.Printf("  state[county] = Kajiado on all %d nodes ✓ (chain root %x…)\n", *nodes, root[:4])

	fmt.Printf("\n%d-node ring: deterministic role assignment + parallel attestation ✓\n", *nodes)
	return nil
}

// shortAddr shortens a gossip address for display.
func shortAddr(addr string) string {
	if len(addr) <= 24 {
		return addr
	}
	return addr[:24] + "…"
}

// shortList renders a list of short addresses.
func shortList(addrs []string) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = shortAddr(a)
	}
	return out
}

// joinList joins strings with " · ".
func joinList(items []string) string {
	s := ""
	for i, it := range items {
		if i > 0 {
			s += " · "
		}
		s += it
	}
	return s
}
