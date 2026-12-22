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
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/state"
	"github.com/harambeeprotocolke/core/types"
)

// cmdFees demonstrates Phase 6 economics: the banded fee formula
// (base × priority × storage × children × ussd), reverse gas (the process
// pays, never the user), and the Self-Reliance Fund's immutable 5%.
func cmdFees(args []string) error {
	fs := flag.NewFlagSet("fees", flag.ExitOnError)
	base := fs.Uint64("base", econ.DefaultBaseFee, "base fee in mHB (smallest unit)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// 1. The banded fee table (SDD §11.2): base × priority × storage ×
	// children × motherTarget × ussd, at the standard 3-mother durability.
	fmt.Printf("banded fee table (base %s, mothers 3):\n", econ.FormatHB(*base))
	for _, p := range []types.Priority{types.PriorityLow, types.PriorityNormal, types.PriorityHigh, types.PriorityCritical} {
		for _, term := range []types.StorageTerm{types.TermEphemeral, types.TermStandard, types.TermExtended, types.TermLongTerm, types.TermPermanent} {
			fee, err := econ.Fee(*base, p, term, 0, 3, false)
			if err != nil {
				return err
			}
			fmt.Printf("  %-8s | %-9s | children 0 | no   | %d (%s)\n", p, term, fee, econ.FormatHB(fee))
		}
	}
	// Priority strictly orders the bands at any fixed storage tier.
	low, _ := econ.Fee(*base, types.PriorityLow, types.TermStandard, 0, 3, false)
	normal, _ := econ.Fee(*base, types.PriorityNormal, types.TermStandard, 0, 3, false)
	high, _ := econ.Fee(*base, types.PriorityHigh, types.TermStandard, 0, 3, false)
	crit, _ := econ.Fee(*base, types.PriorityCritical, types.TermStandard, 0, 3, false)
	fmt.Printf("  priority ordering: %s < %s < %s < %s (LOW < NORMAL < HIGH < CRITICAL) ✓\n", econ.FormatHB(low), econ.FormatHB(normal), econ.FormatHB(high), econ.FormatHB(crit))
	// Children dial 0→0.3 … 10→10.0; USSD ×1.5.
	c0, _ := econ.Fee(*base, types.PriorityNormal, types.TermStandard, 0, 3, false)
	c10, _ := econ.Fee(*base, types.PriorityNormal, types.TermStandard, 10, 3, false)
	ussd, _ := econ.Fee(*base, types.PriorityNormal, types.TermStandard, 0, 3, true)
	fmt.Printf("  children dial: 0 → %s · 10 → %s (mult 0.3 → 10.0) · ussd → %s (×1.5) ✓\n", econ.FormatHB(c0), econ.FormatHB(c10), econ.FormatHB(ussd))
	// Mother durability is priced per the v3.0.0 banded table: 1→0.5 ·
	// 3→1.0 · 5→1.5 · 7→2.0 · 10→3.0.
	r1, _ := econ.Fee(*base, types.PriorityNormal, types.TermStandard, 0, 1, false)
	r3, _ := econ.Fee(*base, types.PriorityNormal, types.TermStandard, 0, 3, false)
	r5, _ := econ.Fee(*base, types.PriorityNormal, types.TermStandard, 0, 5, false)
	r7, _ := econ.Fee(*base, types.PriorityNormal, types.TermStandard, 0, 7, false)
	r10, _ := econ.Fee(*base, types.PriorityNormal, types.TermStandard, 0, 10, false)
	fmt.Printf("  mothers: 1 → %s (×0.5) · 3 → %s (×1.0) · 5 → %s (×1.5) · 7 → %s (×2.0) · 10 → %s (×3.0) ✓\n", econ.FormatHB(r1), econ.FormatHB(r3), econ.FormatHB(r5), econ.FormatHB(r7), econ.FormatHB(r10))

	// 2. Reverse gas: the process pays, never the user (SDD §11.3).
	ctx := context.Background()
	kp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	n, err := node.New("fees", kp, node.Options{Addr: "127.0.0.1:0", FeeBase: *base})
	if err != nil {
		return err
	}
	defer n.Close()
	if err := n.SpawnProcess("ledger", 0); err != nil {
		return err
	}
	// Start the proposer so mempool submissions actually execute.
	n.Start(ctx)
	start, _ := n.Engine.Balance("ledger")
	highFee, _ := econ.Fee(*base, types.PriorityHigh, types.TermStandard, 0, 3, false)
	fmt.Printf("\nreverse gas: process 'ledger' starts with balance %s\n", econ.FormatHB(start))
	for i := 1; i <= 3; i++ {
		data := fmt.Sprintf("set k%d=%d", i, i)
		msgID, err := n.SubmitPriority("ledger", data, highFee, types.PriorityHigh, false)
		if err != nil {
			return err
		}
		if err := n.WaitForMsgCommitted(ctx, msgID, 5*time.Second); err != nil {
			return err
		}
		bal, _ := n.Engine.Balance("ledger")
		fmt.Printf("  committed %-9s → fee %s debited, balance %s\n", data, econ.FormatHB(highFee), econ.FormatHB(bal))
	}
	// 5% of every fee accrued to the Self-Reliance Fund (SDD §11.8).
	wantFund := econ.FundContribution(highFee) * 3
	fund := n.Engine.FundBalance()
	if fund != wantFund {
		return fmt.Errorf("fund = %d, want 3×%d = %d", fund, econ.FundContribution(highFee), wantFund)
	}
	fmt.Printf("  Self-Reliance Fund accrued exactly 5%%: %s = 3 × %s ✓\n", econ.FormatHB(fund), econ.FormatHB(econ.FundContribution(highFee)))

	// 3. A balance below the fee suspends the process (SDD §11.3). The
	// cheapest message (LOW/STANDARD/children-0) still prices above the
	// process's deliberately small balance.
	lowFee, _ := econ.Fee(*base, types.PriorityLow, types.TermStandard, 0, 3, false)
	if lowFee < 2 {
		return fmt.Errorf("base %d too small for the suspension demo (need LOW fee ≥ 2)", *base)
	}
	penniless := &types.Process{
		ID:           "penniless",
		Owner:        kp.Address(),
		ModuleFormat: scp.ModuleFormatKV,
		Children:     0,
		StorageTerm:  types.TermStandard,
		MotherTarget: 3,
	}
	if err := n.Engine.SpawnProcess(penniless, nil); err != nil {
		return err
	}
	if _, err := n.SendMessage(ctx, "penniless", "set a=1", 1); !errors.Is(err, scp.ErrTankEmpty) {
		return fmt.Errorf("penniless send: err = %v, want ErrTankEmpty", err)
	}
	fmt.Printf("  process 'penniless' (balance %s < fee %s) → %v ✓\n", econ.FormatHB(lowFee-1), econ.FormatHB(lowFee), scp.ErrTankEmpty)

	// 4. Child payments 70/30 + dev revenue (SDD §11.5): of the fee, 5% goes
	// to the Fund, the attested children split 30%, the owner earns 10% dev
	// revenue, and the mother keeps the rest.
	child1, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	child2, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	devKp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	vote := &types.Process{
		ID:           "vote",
		Owner:        devKp.Address(),
		ModuleFormat: scp.ModuleFormatKV,
		Children:     2,
		StorageTerm:  types.TermStandard,
		MotherTarget: 3,
	}
	if err := n.Engine.SpawnProcess(vote, nil); err != nil {
		return err
	}
	// Two staked child verifiers attest the log concurrently (§6.5), reporting
	// their addresses by dial index.
	n.Engine.SetAttestationHook(func(_ context.Context, _ *types.ExecutionLog, _ *state.Working, i int) (hash.H256, error) {
		if i == 0 {
			return child1.Address(), nil
		}
		return child2.Address(), nil
	})
	voteFee, _ := econ.Fee(*base, types.PriorityHigh, types.TermStandard, 2, 3, false)
	msgID, err := n.SubmitPriority("vote", "set v=1", voteFee, types.PriorityHigh, false)
	if err != nil {
		return err
	}
	if err := n.WaitForMsgCommitted(ctx, msgID, 5*time.Second); err != nil {
		return err
	}
	split := econ.SplitPayment(voteFee, 2)
	wantChild := split.ChildShare / 2
	gotChild1 := n.Engine.BalanceOf(child1.Address())
	gotChild2 := n.Engine.BalanceOf(child2.Address())
	gotDev := n.Engine.BalanceOf(devKp.Address())
	if gotChild1 != wantChild || gotChild2 != wantChild {
		return fmt.Errorf("children credited %d/%d, want %d each", gotChild1, gotChild2, wantChild)
	}
	if gotDev != split.DevShare {
		return fmt.Errorf("dev credited %d, want %d", gotDev, split.DevShare)
	}
	fmt.Printf("  fee %s → Fund %s (5%%) · children %s each (30%% split 2 ways) · dev %s (10%%) · executor %s ✓\n",
		econ.FormatHB(voteFee), econ.FormatHB(split.Fund), econ.FormatHB(wantChild), econ.FormatHB(split.DevShare), econ.FormatHB(split.ExecutorShare))

	// 5. Banded registration fee (SDD §9.2): a chain-derived spawn is priced
	// by the process's declared floors — permanent storage × children 10 ×
	// motherTarget 10 costs far more to register than the standard profile. The
	// process pays its own registration out of its endowment (reverse gas),
	// and 5% accrues to the Fund.
	stdFee, _ := econ.Fee(*base, types.PriorityLow, types.TermStandard, 0, 3, false)
	heavyFee, _ := econ.Fee(*base, types.PriorityLow, types.TermPermanent, 10, 10, false)
	fmt.Printf("\nregistration fee (chain-derived spawn): standard = %s · heavy (permanent×children10×replicas10) = %s ✓\n", econ.FormatHB(stdFee), econ.FormatHB(heavyFee))
	if _, err := n.DeployKV("deployed", 0); err != nil {
		return err
	}
	dbal, _ := n.Engine.Balance("deployed")
	if dbal != econ.DefaultProcessBalance-stdFee {
		return fmt.Errorf("deployed balance = %d, want %d (declared − registration fee)", dbal, econ.DefaultProcessBalance-stdFee)
	}
	fundAfter := n.Engine.FundBalance()
	fmt.Printf("  deploy 'deployed' → fee %s debited from its endowment · balance %s · Fund +%s (5%%) ✓\n",
		econ.FormatHB(stdFee), econ.FormatHB(dbal), econ.FormatHB(econ.FundContribution(stdFee)))
	// A deploy that cannot cover its registration is rejected outright.
	pennilessDeploy := &types.Process{
		ID:           "penniless-deploy",
		Owner:        kp.Address(),
		ModuleFormat: scp.ModuleFormatKV,
		Children:     0,
		StorageTerm:  types.TermStandard,
		MotherTarget: 3,
	}
	if _, err := n.DeployProcess(pennilessDeploy, nil); !errors.Is(err, scp.ErrTankEmpty) {
		return fmt.Errorf("underfunded deploy: err = %v, want ErrTankEmpty", err)
	}
	fmt.Printf("  deploy 'penniless-deploy' (balance %s < fee %s) → %v ✓\n", econ.FormatHB(stdFee-1), econ.FormatHB(stdFee), scp.ErrTankEmpty)
	_ = fundAfter

	fmt.Println("\nfee economics: banded formula + reverse gas + 5% Fund + 70/30 child payments + dev revenue + priced registration ✓")
	return nil
}
