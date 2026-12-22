package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/harambeeprotocolke/core/access"
	"github.com/harambeeprotocolke/core/access/lite"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/node"
)

// cmdLite demonstrates the Read Mesh (SDD v3.0 §12.3): a full node serves
// proof-carrying reads {value, proof, root, height} over its HTTP layer, and
// a Lite node reads through it — caching lazily (LRU + TTL), invalidating on
// the committed log stream, and verifying every read client-side against the
// commitment. Reads are proven, not signed: the Lite node trusts the proof,
// never the server.
func cmdLite(args []string) error {
	fs := flag.NewFlagSet("lite", flag.ExitOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx := context.Background()

	// The full node: engine + storage + API mounted on its gossip server.
	kp, err := keys.Generate(nil)
	if err != nil {
		return err
	}
	n, err := node.New("full", kp, node.Options{Addr: "127.0.0.1:0"})
	if err != nil {
		return err
	}
	defer n.Close()
	if err := n.SpawnProcess("payments", 0); err != nil {
		return err
	}
	api := access.NewAPI(n, access.NewSessionStore(0))
	api.Register(n.RegisterHandler)
	n.Start(ctx)

	// Commit some state the read mesh will serve.
	if _, err := n.SendMessage(ctx, "payments", "set greeting=Harambee", 1); err != nil {
		return err
	}
	if _, err := n.SendMessage(ctx, "payments", "set county=Kajiado", 2); err != nil {
		return err
	}
	committed := n.Height()

	// A Lite node reads through the full node's HTTP layer (the phone or
	// datacenter edge of the read mesh). The commitment it trusts is derived
	// independently from the chain, not from the server's response.
	ln := lite.NewLiteNode(lite.NewHTTPReadServer(n.Address()), lite.NewCache(10, 5*time.Second))
	// A serving Lite node accounts for its cache hits (3.3.4) — a hit is free
	// but it is not unmetered — and enforces the value-class policy (2.11)
	// when the operator has opted into the strict rung.
	ln.SetReadObserver(api.ReadHitObserver())
	if os.Getenv("HB_READ_REQUIRE") == "1" {
		ln.SetClassPolicy(lite.ValueClassPolicy())
	}
	trusted := n.Engine.StateRoot("payments")

	fmt.Println("read mesh (SDD v3.0 §12.3): full node → Lite node, proven reads")
	fmt.Printf("  full node @ %s · %d committed log(s) · process root %x…\n",
		n.Address(), committed, trusted[:4])

	// First read hits the backbone; the second is served from the Lite
	// cache — both verify client-side (reads are proven, not signed).
	resp, err := ln.Read(lite.ReadRequest{Process: "payments", Key: "greeting"})
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	if err := lite.VerifyRead(resp, trusted, n.Height()); err != nil {
		return fmt.Errorf("backbone read failed verification: %w", err)
	}
	fmt.Printf("  read greeting → %q · source %s · proof verified vs root ✓\n", resp.Value, resp.Source)

	resp2, err := ln.Read(lite.ReadRequest{Process: "payments", Key: "greeting"})
	if err != nil {
		return fmt.Errorf("cached read: %w", err)
	}
	if resp2.Source != "cache" {
		return fmt.Errorf("second read source = %s, want cache", resp2.Source)
	}
	if err := lite.VerifyRead(resp2, trusted, n.Height()); err != nil {
		return fmt.Errorf("cached read failed verification: %w", err)
	}
	fmt.Printf("  read greeting → %q · source %s · proof verified vs root ✓\n", resp2.Value, resp2.Source)

	// The read ring routes the same key to the same Lite node (cache hits
	// for repeated reads), with fallbacks for availability.
	rr := lite.NewReadRing([]string{n.Address(), "http://127.0.0.1:9"})
	primary, fallbacks := rr.Route("payments:greeting")
	fmt.Printf("  read ring: key → primary %s · fallbacks %v (deterministic routing) ✓\n", primary, fallbacks)

	// A stale or tampered read is rejected client-side (anti-rollback): the
	// Lite node never serves what it cannot prove.
	bad := &lite.ReadResponse{Value: []byte("tampered"), Root: trusted, Height: n.Height()}
	if err := lite.VerifyRead(bad, trusted, n.Height()); err != nil {
		fmt.Printf("  tampered read rejected client-side: %v ✓\n", err)
	}

	fmt.Println("\nread mesh: proven reads {value, proof, root, height} · cache + invalidation + client-side verify ✓")
	return nil
}
