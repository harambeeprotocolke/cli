// Command hb-cli demonstrates the Harambee vertical slice end-to-end: it
// generates an ML-DSA-44 keypair, spawns a native KV process, executes a
// message through the SCP pipeline (Execute → Log → Verify → Commit), and
// prints the published log and the continuous state root.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/datalayer/backend"
	"github.com/harambeeprotocolke/core/datalayer/ledger"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/types"
)

func main() {
	// Subcommands: build, init, node, testnet, fees, wallets, consensus,
	// access, holders, heal, ussd, ring, lite, genesis, ipc, urls, deploy,
	// deploy-hub, app, hns.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "build":
			if err := cmdBuild(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		case "init":
			if err := cmdInit(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		case "node":
			if err := cmdNode(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		case "testnet":
			if err := cmdTestnet(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "fees":
			if err := cmdFees(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "wallets":
			if err := cmdWallets(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "consensus":
			if err := cmdConsensus(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "access":
			if err := cmdAccess(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "holders":
			if err := cmdHolders(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "heal":
			if err := cmdHeal(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "ussd":
			if err := cmdUSSD(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "ring":
			if err := cmdRing(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "lite":
			if err := cmdLite(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "genesis":
			if err := cmdGenesis(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		case "ipc":
			if err := cmdIPC(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "urls":
			if err := cmdURLs(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "deploy":
			if err := cmdDeploy(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "deploy-hub":
			if err := cmdDeployHub(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return
		case "app":
			if err := cmdApp(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		case "appstore":
			if err := cmdAppStore(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		case "hns":
			if err := cmdHNS(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		case "gateway":
			if err := cmdGateway(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		case "wallet":
			if err := cmdWallet(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		case "shutdown":
			if err := cmdShutdown(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		case "tx-status":
			if err := cmdTxStatus(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		case "submit-tx":
			if err := cmdSubmitTx(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		case "sign-submit":
			if err := cmdSignSubmit(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				os.Exit(1)
			}
			return

		}
	}

	dbDir := flag.String("db", "", "optional BadgerDB directory (default: in-memory)")
	flag.Parse()

	if err := run(*dbDir); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(dbDir string) error {
	ctx := context.Background()

	// 1. Identity: ML-DSA-44 keypair for the executor (mother node).
	kp, err := keys.Generate(nil)
	if err != nil {
		return fmt.Errorf("generate keys: %w", err)
	}
	addr := kp.Address()
	fmt.Printf("executor address: hb1…%x\n", addr[16:])

	// 2. Storage: backend + Submit/Publish ledgers.
	var store backend.Store
	if dbDir != "" {
		store, err = backend.NewBadger(dbDir)
		if err != nil {
			return fmt.Errorf("open badger: %w", err)
		}
		defer store.Close()
		fmt.Printf("backend: badgerdb (%s)\n", dbDir)
	} else {
		store = backend.NewMemory()
		fmt.Println("backend: in-memory")
	}

	engine := scp.New(ledger.New(ledger.KindSubmit, store), ledger.New(ledger.KindPublish, store))
	engine.RegisterVM(scp.ModuleFormatKV, scp.NewKVProcess())

	// 3. Spawn a process: children 0 (log-only, replayable) per the dial,
	// with a reverse-gas balance so the process auto-pays commit fees.
	proc := &types.Process{
		ID:           "payments",
		Owner:        kp.Address(),
		ModuleFormat: scp.ModuleFormatKV,
		Children:     0,
		StorageTerm:  types.TermStandard,
		MotherTarget: 3,
	}
	if err := engine.SpawnProcess(proc, nil); err != nil {
		return fmt.Errorf("spawn: %w", err)
	}
	fmt.Printf("spawned process: %s (children=%d, storage=%s)\n", proc.ID, proc.Children, proc.StorageTerm)

	// 4. Execute a message.
	msg := types.Message{
		ProcessID: "payments",
		From:      kp.Address(),
		Action:    "set",
		Data:      []byte("set greeting=Harambee"),
		Nonce:     1,
		Timestamp: types.Now(),
	}
	msg.ID = types.NewMessageID(msg.ProcessID, msg.Action, msg.Data, msg.Nonce)

	log, err := engine.SendMessage(ctx, msg, kp)
	if err != nil {
		return fmt.Errorf("send message: %w", err)
	}

	// 5. Report.
	fmt.Printf("\npublished log:\n")
	fmt.Printf("  tx id:        %x\n", log.TxID)
	fmt.Printf("  process:      %s\n", log.ProcessID)
	fmt.Printf("  conflict hash:%x\n", log.ConflictHash)
	fmt.Printf("  state diff:   %s\n", log.StateDiff)
	fmt.Printf("  status:       %s\n", log.Status)
	fmt.Printf("  signature:    %d bytes (ML-DSA-44)\n", len(log.Signature))

	// 6. Verify the signature independently.
	if !kp.Verify(log.BodyBytes(), log.Signature) {
		return fmt.Errorf("signature verification failed")
	}
	fmt.Printf("signature verified: OK\n")

	st, _ := engine.State("payments")
	root := scp.StateRoot(st)
	fmt.Printf("continuous state root: %x\n", root)
	fmt.Printf("state:                %v\n", st)

	fmt.Println("\nvertical slice complete: Execute → Log → Verify(0) → Commit ✓")
	return nil
}
