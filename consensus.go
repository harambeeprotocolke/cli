package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"time"

	"github.com/harambeeprotocolke/core/consensus"
	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/state/smt"
	"github.com/harambeeprotocolke/core/types"
)

// cmdConsensus demonstrates Phase 6 staking (SDD §11.6–11.7): the stake
// registry with auto-whitelisting, stake-weighted child-verifier selection
// (DR-10), a live commit paying the selected children, and slashing when a
// false verification is caught on re-execution.
func cmdConsensus(args []string) error {
	fs := flag.NewFlagSet("consensus", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	// 1. Stake registry: three staked verifiers, whitelist at 1000.
	reg := consensus.NewRegistry(big.NewInt(1000))
	v1, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	v2, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	v3, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	reg.Stake(v1.Address(), big.NewInt(2000))
	reg.Stake(v2.Address(), big.NewInt(3000))
	reg.Stake(v3.Address(), big.NewInt(5000))
	verifiers := []*keys.KeyPair{v1, v2, v3}
	fmt.Println("stake registry (auto-whitelist at 1000):")
	for _, v := range verifiers {
		addr := v.Address()
		fmt.Printf("  verifier %x… stake=%s whitelisted=%v\n", addr[:4], reg.StakeOf(addr), reg.Whitelisted(addr))
	}

	// 2. Stake-weighted selection over 200 tx seeds (children 2 per tx):
	// larger stakes win more picks — deterministically, per DR-10.
	selections := map[hash.H256]int{}
	for i := 0; i < 200; i++ {
		seed := hash.Sum256([]byte{byte(i), byte(i >> 8), byte(i >> 16), byte(i >> 24)})
		for _, s := range consensus.SelectVerifiers(reg, seed, 2) {
			selections[s]++
		}
	}
	fmt.Println("\nstake-weighted selection over 200 tx (children 2 each):")
	var picksSmall, picksBig int
	for _, v := range verifiers {
		addr := v.Address()
		fmt.Printf("  %x… stake=%s selected=%d/400\n", addr[:4], reg.StakeOf(addr), selections[addr])
		if v == v1 {
			picksSmall = selections[addr]
		}
		if v == v3 {
			picksBig = selections[addr]
		}
	}
	if picksBig <= picksSmall {
		return fmt.Errorf("stake bias failed: biggest staker picked %d, smallest %d", picksBig, picksSmall)
	}
	fmt.Println("  bigger stake → selected more often ✓")

	// 3. Live commit: the engine picks its children from the registry and
	// pays them their 30% share.
	nkp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	n, err := node.New("stake", nkp, node.Options{Addr: "127.0.0.1:0"})
	if err != nil {
		return err
	}
	defer n.Close()
	if err := n.SpawnProcess("vote", 2); err != nil {
		return err
	}
	n.Engine.SetStakeRegistry(reg)
	// Children re-verify concurrently (§6.5); each derives the same
	// stake-weighted selection from the log seed and reports by dial index.
	n.Engine.SetAttestationHook(func(_ context.Context, log *types.ExecutionLog, _ *state.Working, i int) (hash.H256, error) {
		sel := n.Engine.SelectChildren(log.MsgID, 2)
		if len(sel) != 2 {
			return hash.H256{}, fmt.Errorf("need 2 whitelisted verifiers, got %d", len(sel))
		}
		return sel[i], nil
	})
	n.Start(ctx)

	fee, err := econ.Fee(econ.DefaultBaseFee, types.PriorityNormal, types.TermStandard, 2, 3, false)
	if err != nil {
		return err
	}
	msgID, err := n.SubmitPriority("vote", "set v=1", fee, types.PriorityNormal, false)
	if err != nil {
		return err
	}
	if err := n.WaitForMsgCommitted(ctx, msgID, 5*time.Second); err != nil {
		return err
	}
	// The stake-weighted selection is deterministic from the message seed, so
	// the post-commit derivation matches what the attesting children used.
	selected := n.Engine.SelectChildren(msgID, 2)
	if len(selected) != 2 {
		return fmt.Errorf("need 2 whitelisted verifiers, got %d", len(selected))
	}
	split := econ.SplitPayment(fee, 2)
	fmt.Println("\nlive commit (dial 2, attested by stake-selected children):")
	for _, s := range selected {
		got := n.Engine.BalanceOf(s)
		if got != split.ChildShare/2 {
			return fmt.Errorf("child %x earned %d, want %d", s, got, split.ChildShare/2)
		}
		fmt.Printf("  child %x… stake=%s earned=%d (30%% share split 2 ways)\n", s[:4], reg.StakeOf(s), got)
	}
	fmt.Printf("  children selected deterministically from the stake registry ✓\n")

	// 4. Slashing: a rogue executor's log fails re-execution, and the
	// attesting children lose 25% of their stake (SDD §11.7); the slashed
	// stake flows into the Self-Reliance Fund.
	rogue, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	execMsg := types.Message{ProcessID: "vote", From: rogue.Address(), Action: "kv", Data: []byte("set v=2")}
	_, diff, readKeys, writeKeys, err := scp.NewKVProcess().Exec(ctx, execMsg, state.NewWorkingAt(smt.New()))
	if err != nil {
		return err
	}
	stateDiff, err := json.Marshal(diff)
	if err != nil {
		return err
	}
	rogueLog := &types.ExecutionLog{
		ProcessID: "vote",
		MsgID:     hash.Sum256([]byte("rogue-tx")),
		// The rogue log must carry the next expected per-process slot
		// (the committed "set v=1" occupies slot 0) — otherwise the slot
		// gate rejects it as a duplicate before re-execution can catch the
		// tampering.
		Slot:           n.Engine.AppliedSlot("vote"),
		Inputs:         execMsg.Data,
		ReadKeys:       readKeys,
		WriteKeys:      writeKeys,
		ConflictHash:   scp.ConflictHash(readKeys, writeKeys),
		Outputs:        []byte("tampered"), // does not match the real execution
		Children:       2,
		StorageTerm:    types.TermStandard,
		MotherTarget:   3,
		Priority:       types.PriorityNormal,
		Fee:            fee,
		Owner:          nkp.Address(),
		ExecutorID:     rogue.Address(),
		ExecutorPubKey: rogue.PublicKeyBytes(),
		ChildIDs:       selected,
		StateDiff:      stateDiff,
		Timestamp:      types.Now(),
		Status:         types.StatusPublished,
	}
	rogueLog.TxID = hash.Sum256(rogueLog.BodyBytes())
	sig, err := rogue.Sign(rogueLog.BodyBytes())
	if err != nil {
		return err
	}
	rogueLog.Signature = sig

	stakeBefore := map[hash.H256]*big.Int{}
	for _, s := range selected {
		stakeBefore[s] = n.Engine.StakeOf(s)
	}
	fundBefore := n.Engine.FundBalance()
	if _, err := n.Engine.ApplyRemoteLog(ctx, rogueLog); !errors.Is(err, scp.ErrVerificationMismatch) {
		return fmt.Errorf("rogue log: err = %v, want ErrVerificationMismatch", err)
	}
	fmt.Println("\nslashing (false verification, SDD §11.7):")
	totalSlashed := new(big.Int)
	for _, s := range selected {
		slashed := new(big.Int).Sub(stakeBefore[s], n.Engine.StakeOf(s))
		totalSlashed.Add(totalSlashed, slashed)
		fmt.Printf("  child %x… stake %s → %s (-25%%) · slashed %s\n", s[:4], stakeBefore[s], n.Engine.StakeOf(s), slashed)
	}
	if want := fundBefore + totalSlashed.Uint64(); n.Engine.FundBalance() != want {
		return fmt.Errorf("fund = %d, want %d", n.Engine.FundBalance(), want)
	}
	fmt.Printf("  rogue log rejected · %s slashed into the Self-Reliance Fund ✓\n", totalSlashed)

	fmt.Println("\nconsensus: staking + auto-whitelist + stake-weighted selection + slashing ✓")
	return nil
}
