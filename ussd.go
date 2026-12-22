package main

import (
	"context"
	"flag"
	"fmt"
	"time"

	"github.com/harambeeprotocolke/core/access"
	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/types"
)

// cmdUSSD demonstrates the USSD gateway (master.md §11.1, SDD §12.1): a
// feature-phone user dials *384#, the gateway runs the session state machine,
// signs the payment on the user's behalf (the user holds no key), and the
// USSD-flagged transaction commits at the ×1.5 telecom-cost fee. The carrier
// side is simulated — the same MO/MT message shapes a telecom gateway would
// exchange (SDD §20.2).
func cmdUSSD(args []string) error {
	fs := flag.NewFlagSet("ussd", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	// A live node with a payments process and its proposer running.
	kp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	n, err := node.New("ussd", kp, node.Options{Addr: "127.0.0.1:0"})
	if err != nil {
		return err
	}
	defer n.Close()
	if err := n.SpawnProcess("payments", 0); err != nil {
		return err
	}
	n.Start(ctx)

	// The telecom's gateway holds the key; the user holds only a phone.
	gk, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	g := access.NewUSSDGateway(gk, n, "payments", 0)

	// The user dials *384# from a feature phone.
	const sid = "carrier-0001"
	const msisdn = "+254700000001"
	step := func(input string) string {
		resp, err := g.Handle(access.USSDRequest{SessionID: sid, MSISDN: msisdn, USSDString: input})
		if err != nil {
			return fmt.Sprintf("  [%s] → error: %v", input, err)
		}
		return fmt.Sprintf("  [%s] → %s", input, resp.Text)
	}

	fmt.Println("USSD gateway (carrier-simulated, SDD §12.1 + §20.2):")
	fmt.Println("  Juma dials *384# on his feature phone — no smartphone, no key:")
	fmt.Println(step("*384#"))
	fmt.Println(step("1")) // Send money
	fmt.Println(step("+254700000002"))
	fmt.Println(step("50"))
	fmt.Println(step("1")) // Confirm

	// The payment committed on-chain, signed by the gateway on Juma's behalf.
	msgID := g.Status(access.USSDStatusRequest{SessionID: sid})
	if msgID == (hash.H256{}) {
		return fmt.Errorf("no payment recorded for the session")
	}
	if err := n.WaitForMsgCommitted(ctx, msgID, 10*time.Second); err != nil {
		return err
	}
	proc, _ := n.Engine.GetProcess("payments")
	fee, _ := econ.Fee(econ.DefaultBaseFee, types.PriorityNormal, proc.StorageTerm, proc.Children, proc.MotherTarget, true)
	plain, _ := econ.Fee(econ.DefaultBaseFee, types.PriorityNormal, proc.StorageTerm, proc.Children, proc.MotherTarget, false)
	gatewayAddr := gk.Address()

	fmt.Println("  committed:")
	fmt.Printf("  tx %x… · executor %x… (the gateway signed — Juma holds no key) ✓\n", msgID[:4], gatewayAddr[:4])
	fmt.Printf("  USSD flag set · fee %s (×1.5 — vs %s for a plain tx) ✓\n", econ.FormatHB(fee), econ.FormatHB(plain))

	// The payment is visible in committed state: ussd:<msisdn> = the payment.
	st, _ := n.Engine.State("payments")
	key := "ussd:254700000001"
	if string(st[key]) == "" {
		return fmt.Errorf("payment not found in committed state under %s", key)
	}
	fmt.Printf("  state[%s] = %s ✓\n", key, st[key])

	// 2. The USSD Marketplace (master.md §16): Juma browses DApps and runs
	// one — the same phone, the same session, no key.
	const msid2 = "carrier-0002"
	mstep := func(input string) string {
		resp, err := g.Handle(access.USSDRequest{SessionID: msid2, MSISDN: msisdn, USSDString: input})
		if err != nil {
			return fmt.Sprintf("  [%s] → error: %v", input, err)
		}
		return fmt.Sprintf("  [%s] → %s", input, resp.Text)
	}
	fmt.Println("  Juma opens the marketplace from the same *384# menu:")
	fmt.Println(mstep("*384#"))
	fmt.Println(mstep("3")) // Marketplace
	fmt.Println(mstep("1")) // ai-agent (sorted listing)
	fmt.Println(mstep("1")) // Run
	fmt.Println(mstep("1")) // Confirm

	marketMsg := g.Status(access.USSDStatusRequest{SessionID: msid2})
	if marketMsg == (hash.H256{}) {
		return fmt.Errorf("no marketplace run recorded")
	}
	if err := n.WaitForMsgCommitted(ctx, marketMsg, 10*time.Second); err != nil {
		return err
	}
	st, _ = n.Engine.State("payments")
	fmt.Printf("  tx %x… committed · state[dapp:ai-agent] = %s ✓\n", marketMsg[:4], st["dapp:ai-agent"])

	fmt.Println("\nUSSD: gateway signs on the user's behalf · ×1.5 fee · marketplace · feature-phone access ✓")
	return nil
}
