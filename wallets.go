package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/mempool"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/types"
	"github.com/harambeeprotocolke/core/wallet"
)

// cmdWallets demonstrates Phase 5 identity: dual wallets (public vs. IDP
// identity), an accredited IDP issuing credentials, ZK-free selective
// disclosure (over-18 proven without revealing the birthdate), and the DApp
// RequireIdentity admission gate on a live mesh.
func cmdWallets(args []string) error {
	fs := flag.NewFlagSet("wallets", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	// An accredited IDP and two citizens: Alice holds an identity credential,
	// Bob a plain public wallet.
	idpKp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	idp := wallet.NewIDP(idpKp)
	aliceKp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	bobKp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	bob := wallet.NewPublic(bobKp)

	// The IDP holds Alice's birthdate and issues two credentials: the full
	// record (retained at the IDP) and a granular predicate credential for
	// selective disclosure (SDD §9.3) — the birthdate never leaves the IDP.
	full, err := idp.Issue(aliceKp.Address(), map[string]string{"name": "Alice", "birthdate": "1990-01-01"})
	if err != nil {
		return err
	}
	over18, err := idp.IssuePredicate(aliceKp.Address(), "over18", true)
	if err != nil {
		return err
	}
	alice := wallet.NewIdentity(aliceKp, over18)

	fmt.Println("identity:")
	fmt.Printf("  IDP %x holds alice's full record (name + birthdate) at the IDP\n", idp.Address())
	if full.HasClaim("birthdate", "1990-01-01") != true {
		return fmt.Errorf("IDP-side credential missing birthdate")
	}
	if over18.HasClaim("birthdate", "1990-01-01") {
		return fmt.Errorf("predicate credential leaked the birthdate")
	}
	if err := over18.Verify(); err != nil {
		return fmt.Errorf("predicate credential verify: %w", err)
	}
	if !over18.HasClaim("over18", "true") {
		return fmt.Errorf("predicate credential missing over18=true")
	}
	accredited := map[hash.H256]struct{}{idp.Address(): {}}
	if err := wallet.RequireIdentityWallet(alice.Prove(), accredited); err != nil {
		return fmt.Errorf("require identity: %w", err)
	}
	fmt.Println("  alice's wallet holds ONLY the predicate credential: over18=true")
	fmt.Println("  over-18 proven with a signed predicate — no birthdate disclosed ✓")

	// A 2-node mesh runs a DApp-regulated process that requires identity.
	kp1, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	kp2, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	idps := []hash.H256{idp.Address()}
	n1, err := node.New("n1", kp1, node.Options{Addr: "127.0.0.1:0", AccreditedIDPs: idps})
	if err != nil {
		return err
	}
	defer n1.Close()
	n2, err := node.New("n2", kp2, node.Options{Addr: "127.0.0.1:0", Peers: []string{n1.Address()}, AccreditedIDPs: idps})
	if err != nil {
		return err
	}
	defer n2.Close()
	n1.AddPeer(n2.Address())
	for _, n := range []*node.Node{n1, n2} {
		if err := n.SpawnProcessOpt("registry", 0, true); err != nil {
			return fmt.Errorf("spawn registry on %s: %w", n.ID, err)
		}
	}
	fmt.Println("\nmesh: 'registry' requires an identity wallet (DApp floor, SDD §9.4):")

	// The banded fee both submissions must cover (NORMAL/STANDARD/children-0).
	fee, _ := econ.Fee(econ.DefaultBaseFee, types.PriorityNormal, types.TermStandard, 0, 3, false)

	// 1. Bob's anonymous submission is rejected at the door.
	anon := types.Message{
		ProcessID:    "registry",
		From:         bob.Address(),
		Action:       "kv",
		Data:         []byte("set vote=anon"),
		Nonce:        1,
		Priority:     types.PriorityNormal,
		Timestamp:    types.Now(),
		SenderPubKey: bob.PublicKeyBytes(),
	}
	anon.ID = types.NewMessageIDFull(anon.From, "registry", "kv", anon.Data, 1, types.PriorityNormal, false, nil, nil, 0)
	sig, err := bob.Sign(anon.MessageBodyBytes())
	if err != nil {
		return err
	}
	anon.Signature = sig
	if _, err := n1.SubmitMessage(anon, fee); !errors.Is(err, mempool.ErrIdentityRequired) {
		return fmt.Errorf("anonymous submit: err = %v, want ErrIdentityRequired", err)
	}
	fmt.Println("  bob (public wallet) → rejected at admission: ErrIdentityRequired ✓")

	// 2. Alice's identity-bound submission commits, gossips, and converges.
	aliceMsg := types.Message{
		ProcessID:    "registry",
		From:         alice.Address(),
		Action:       "kv",
		Data:         []byte("set vote=alice"),
		Nonce:        1,
		Priority:     types.PriorityNormal,
		Timestamp:    types.Now(),
		SenderPubKey: alice.PublicKeyBytes(),
		Identity:     alice.Prove(),
	}
	aliceMsg.ID = types.NewMessageIDFull(aliceMsg.From, "registry", "kv", aliceMsg.Data, 1, types.PriorityNormal, false, aliceMsg.Identity, nil, 0)
	sig, err = alice.Sign(aliceMsg.MessageBodyBytes())
	if err != nil {
		return err
	}
	aliceMsg.Signature = sig
	ok, err := n1.SubmitMessage(aliceMsg, fee)
	if err != nil {
		return fmt.Errorf("identity submit: %w", err)
	}
	if !ok {
		return fmt.Errorf("identity submit not enqueued")
	}
	n1.Start(ctx)
	n2.Start(ctx)
	if err := n1.WaitForMsgCommitted(ctx, aliceMsg.ID, 10*time.Second); err != nil {
		return err
	}
	target := n1.Engine.ChainRoot()
	root, err := n2.WaitForConvergence(ctx, target, 10*time.Second)
	if err != nil {
		return err
	}
	if root != target {
		return fmt.Errorf("n2 root %x != target %x", root, target)
	}
	s2, _ := n2.Engine.State("registry")
	if string(s2["vote"]) != "alice" {
		return fmt.Errorf("derived state on n2 = %v, want vote=alice", s2)
	}
	fmt.Println("  alice (identity wallet) → committed, gossiped, converged ✓")

	fmt.Println("\nwallets & identity: dual wallets + IDP credentials + selective disclosure + DApp gate ✓")
	return nil
}
