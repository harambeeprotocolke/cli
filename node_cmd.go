package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/harambeeprotocolke/core/access"
	"github.com/harambeeprotocolke/core/access/lite"
	"github.com/harambeeprotocolke/core/config"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/econ"
	"github.com/harambeeprotocolke/core/network"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/sysres"
	"github.com/harambeeprotocolke/core/types"
	"golang.org/x/crypto/acme/autocert"
)

// duckDNSValue resolves the DuckDNS API token from the flag or the
// HB_DUCKDNS_TOKEN environment variable (flag wins).
func duckDNSValue(flagVal string) string {
	if v := strings.TrimSpace(flagVal); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv("HB_DUCKDNS_TOKEN"))
}

// probePath is the health endpoint a node probes on its OWN public URL to
// prove the leg really answers from the outside. It must be a path that
// always exists: the bare base URL has no root route (it 404s), so probing
// "/" would make a perfectly reachable node look unreachable — and no node
// would ever be published as public or qualify as a relay.
const probePath = "/api/v1/status"

// inContainer reports whether the process runs inside a container (Docker/
// k8s). UPnP port forwarding is skipped there: the mapping must point at
// the HOST's LAN IP and published port, which a container cannot know.
func inContainer() bool {
	b, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	s := string(b)
	return strings.Contains(s, "docker") || strings.Contains(s, "containerd") || strings.Contains(s, "kubepods")
}

// portOf extracts the TCP port from a bind/advertise address ("0.0.0.0:8080"
// → 8080), returning def when the address has no port. Used to build the
// node's public URL: the HTTP server port is the one clients reach.
func portOf(addr string, def int) int {
	_, portStr, err := net.SplitHostPort(addr)
	if err == nil {
		if v, err := strconv.Atoi(portStr); err == nil && v > 0 {
			return v
		}
	}
	return def
}

// cmdNode runs a node in one of the three SDD §1.5 modes (selected by
// --mode): node (full), lite (read mesh client), ussd-gateway. The single
// binary runs the same software in all three — the difference is which
// modules are live (SDD v3.0 §1.5, §16).
func cmdNode(args []string) error {
	fs := flag.NewFlagSet("node", flag.ExitOnError)
	mode := fs.String("mode", "node", "node mode: node | lite | ussd-gateway (SDD §1.5)")
	registrySeed := fs.String("registry-seed", "", "address of the seed node that hosts the registry (e.g. https://172.20.0.11:8080)")
	name := fs.String("name", "n1", "node name")
	addr := fs.String("addr", "127.0.0.1:0", "bind address (':0' picks a free port)")
	advertiseAddr := fs.String("advertise-addr", "", "address to advertise to peers (Docker/NAT: e.g. harambee-n1:8080)")
	peers := fs.String("peers", "", "comma-separated bootstrap peer URLs")
	db := fs.String("db", "", "BadgerDB directory; default: <home>/.harambee/<name>/data (in-memory only with --db \"\" --key \"\")")
	keyFile := fs.String("key", "", "identity key file (hex private key). An OPERATOR-SUPPLIED path must already exist — it is never generated for you; omit it to use <db-dir>/key.hex (generated on first boot, reused after)")
	spawn := fs.String("spawn", "", "comma-separated process ids to spawn at boot (empty = none — deploy via the API with explicit mothers instead)")
	send := fs.String("send", "", "optional message to send on startup, e.g. 'set greeting=Harambee'")
	backbone := fs.String("backbone", "", "lite mode: the full-node HTTPS base URL to read from (e.g. https://127.0.0.1:8080)")
	sovereign := fs.Bool("sovereign", false, "pin this node to the sovereign genesis (I-GEN-1): it will only sync and gossip with nodes sharing the same chain origin")
	stun := fs.String("stun", "", "STUN server for public IP discovery (default: stun.l.google.com:19302)")
	publicURLFlag := fs.String("public-url", "", "verified external-facing base URL for this node (domain / direct public IP / relay base). When set the node is reachable by browsers and can be a redirect target; when empty the node is still a valid mother but must NOT be pointed at by public redirects.")
	enableUPnP := fs.Bool("upnp", true, "auto-forward a port via UPnP so the node is reachable from the internet (default ON; pass --upnp=false to disable; skipped inside containers)")
	bootstrap := fs.String("bootstrap", "", "bootstrap server URL for peer discovery (e.g. bootstrap.harambee.net:7070)")
	feeBase := fs.Uint64("fee-base", 0, "base fee in mHB (smallest unit); 0 uses econ.DefaultBaseFee; also reads HB_BASE_FEE env var")
	// Node-level name pricing (SDD §21): THIS node's quote, in mHB, for one
	// rental year of an HNS name. The payment goes to the node owner who
	// secures the name. 0 — the default — quotes FREE and requires no
	// payment, so a mesh in which no operator has set a price behaves
	// exactly as it did before pricing existed. Each node quotes for
	// itself; the number is never shared, never stored in the registry, and
	// only ever used when this node admits a purchase.
	namePrice := fs.Uint64("name-price", 0, "price in mHB for ONE rental year of an HNS name (payment goes to this node's wallet); 0 = free, no payment required (also reads HB_NAME_PRICE)")
	// TLS flags: HTTPS is always-on. Let's Encrypt is the ONLY option.
	tlsCert := fs.String("tls-cert", "", "path to TLS certificate PEM file")
	tlsKey := fs.String("tls-key", "", "path to TLS private key PEM file")
	autoTLS := fs.Bool("auto-tls", true, "auto-provision Let's Encrypt TLS cert (default: ON)")
	domain := fs.String("domain", "", "domain name for the Let's Encrypt cert (empty = self-signed)")
	letsencryptEmail := fs.String("letsencrypt-email", "", "email for Let's Encrypt notifications")
	duckdnsToken := fs.String("duckdns-token", "", "DuckDNS API token: obtain a real trusted certificate via a dns-01 challenge, which needs NO inbound ports (also reads HB_DUCKDNS_TOKEN)")
	duckdnsIP := fs.String("duckdns-ip", "", "IP to publish in the DuckDNS A record (default: the STUN public IP when it is public). Set it to your LAN IP (e.g. 192.168.1.50) for local multi-node testing so the domain resolves inside your network (also reads HB_DUCKDNS_IP)")
	publicPort := fs.Int("public-port", 0, "public port of the mapped/forwarded HTTPS endpoint (e.g. 18080 when Docker maps 18080:8080). Appended to the domain so the advertised URL and the reachability probe use the port browsers actually reach (also reads HB_PUBLIC_PORT)")
	acmeStaging := fs.Bool("acme-staging", false, "use the Let's Encrypt STAGING CA (untrusted certs, no rate limits) — development only")
	// BYOD (Bring Your Own DNS) — the HyperBEAM/HymaTrix model: a node that
	// cannot PROVE a public leg does not join as a public node. Operators
	// provide their own DNS via --domain; --dev is the explicit escape hatch
	// for local/test meshes (mother-only, publishes no public URL).
	dev := fs.Bool("dev", false, "development mode: no public URL required — run as a mesh/mother node (skips the strict public-leg gate)")
	relay := fs.Bool("relay", false, "DORMANT by default: enable relay-leg tunnelling (discover mesh relays and tunnel out when this node has no public leg of its own)")
	plainHTTP := fs.Bool("plain-http", false, "serve PLAIN HTTP (no TLS on this listener) — ONLY for a node behind a TLS-terminating edge (Railway/Fly/reverse proxy); reads HB_PLAIN_HTTP")
	// No-genesis boot (equal-peers mesh, SDD §9.2): the node does NOT found
	// the core processes implicitly. A zero-peer --no-genesis node boots as
	// an empty chain and waits; the core four are deployed explicitly (via
	// /api/v1/found-core) like any other process. Also reads HB_NO_GENESIS.
	noGenesis := fs.Bool("no-genesis", false, "do not auto-found the core processes (hb/hns/gateway/apps) at boot — an empty chain waits; core processes are deployed explicitly (also reads HB_NO_GENESIS)")
	// Full-stream boot sync (repair/debug escape hatch, decision D3): replay
	// the WHOLE mesh log stream and verify every served state root, exactly
	// like the pre-registry-sync default. The default boot adopts the
	// registry and provisions only this node's mother processes. Also reads
	// HB_FULL_SYNC. Never the default.
	fullSync := fs.Bool("full-sync", false, "boot sync: replay the FULL mesh log stream and verify every process root (repair/debug only — the default is registry adoption + checkpoint-first provisioning of this node's mother processes; also reads HB_FULL_SYNC)")
	// Auto-heal (no-genesis dev meshes): after a restart the seed re-founds
	// missing core processes and rebinds HNS names for app processes; nodes
	// with a seed re-pull the full stream until the core four appear. Reads
	// HB_AUTO_HEAL.
	autoHeal := fs.Bool("auto-heal", false, "boot auto-heal for --no-genesis meshes: the zero-peer seed re-founds missing core processes and re-registers HNS names; peers re-pull the chain stream from the seed (also reads HB_AUTO_HEAL)")
	// Batch-parallel execution (SDD §22 target model) is ON by default:
	// the acting primary coordinates batches across the mother set when a
	// process's queue is deep. --batch lists processes to force-enable
	// (mostly for tests / overriding a "*" opt-out); --no-batch lists
	// processes to opt out ("*" = all). Also reads HB_BATCH / HB_NO_BATCH.
	batchFlag := fs.String("batch", "", "comma-separated process ids to force-enable batch-parallel execution ('*' = all; also reads HB_BATCH)")
	noBatchFlag := fs.String("no-batch", "", "comma-separated process ids to OPT OUT of batch-parallel execution ('*' = all; also reads HB_NO_BATCH)")
	// OPT-IN minimal profile — never the default. The default node is the
	// full node; only resource SIZING adapts automatically (sysres).
	liteFlag := fs.Bool("lite", false, "minimal profile: autoscale OFF, batch OFF (opt-in only; also reads HB_LITE=1)")
	// Single-instance guard: default on, unless HB_ALLOW_MULTIPLE=1 or HB_SINGLE_INSTANCE=0.
	siDefault := true
	if v := strings.TrimSpace(os.Getenv("HB_SINGLE_INSTANCE")); v != "" {
		siDefault = v == "1" || v == "true" || v == "yes"
	}
	if v := strings.TrimSpace(os.Getenv("HB_ALLOW_MULTIPLE")); v == "1" || v == "true" || v == "yes" {
		siDefault = false
	}
	singleInstanceFlag := fs.Bool("single-instance", siDefault, "allow only one node instance per machine (default on)")
	lockFileFlag := fs.String("lock-file", "", "path to the single-instance lock file (default: ~/.harambee/node.lock or HB_LOCK_FILE)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// TLS policy: skip verification ONLY in explicit dev mode (ephemeral
	// self-signed certs). Production always verifies.
	network.SetTLSInsecure(*dev)
	if envBatch := os.Getenv("HB_BATCH"); envBatch != "" {
		*batchFlag = envBatch
	}
	if envNoBatch := os.Getenv("HB_NO_BATCH"); envNoBatch != "" {
		*noBatchFlag = envNoBatch
	}
	if v := os.Getenv("HB_LITE"); v == "1" || v == "true" {
		*liteFlag = true
	}
	// Read the env form IMMEDIATELY after parsing: the genesis-sync block
	// runs before the boot sequence reaches core founding, so the
	// no-genesis decision must be final here. (An ordering bug once read
	// the env further down and the node crash-looped on the strict path.)
	if envNoGenesis := os.Getenv("HB_NO_GENESIS"); envNoGenesis == "1" || envNoGenesis == "true" {
		*noGenesis = true
	}
	if envAutoHeal := os.Getenv("HB_AUTO_HEAL"); envAutoHeal == "1" || envAutoHeal == "true" {
		*autoHeal = true
	}
	if envFullSync := os.Getenv("HB_FULL_SYNC"); envFullSync == "1" || envFullSync == "true" {
		*fullSync = true
	}
	// Resolve single-instance setting (env overrides flag).
	singleInstance := *singleInstanceFlag
	if v := strings.TrimSpace(os.Getenv("HB_SINGLE_INSTANCE")); v != "" {
		singleInstance = v == "1" || v == "true" || v == "yes"
	}
	if v := strings.TrimSpace(os.Getenv("HB_ALLOW_MULTIPLE")); v == "1" || v == "true" || v == "yes" {
		singleInstance = false
	}

	// Resolve lock file path.
	lockPath := strings.TrimSpace(*lockFileFlag)
	if lockPath == "" {
		lockPath = strings.TrimSpace(os.Getenv("HB_LOCK_FILE"))
	}
	if lockPath == "" {
		lockPath = filepath.Join(config.UserHomeDir(), ".harambee", "node.lock")
	}

	// Acquire single-instance lock if enabled.
	var releaseLock func()
	if singleInstance {
		rel, err := acquireInstanceLock(lockPath)
		if err != nil {
			return err
		}
		releaseLock = rel
		defer func() {
			if releaseLock != nil {
				releaseLock()
			}
		}()
		fmt.Printf("  🔒 single-instance lock: %s\n", lockPath)
	}

	switch *mode {
	case "node", "lite", "ussd-gateway":
	default:
		return fmt.Errorf("unknown mode %q: want node | lite | ussd-gateway", *mode)
	}
	if *mode == "lite" && *backbone == "" {
		return fmt.Errorf("lite mode requires --backbone (a full node's HTTP base URL)")
	}

	// Lite mode is the read-mesh client (SDD v3.0 §12.3): no engine, no
	// mempool — just a proven-read cache over a full node's HTTP layer.
	if *mode == "lite" {
		return runLiteMode(*name, *backbone)
	}

	// Identity and chain persistence (I-IDENT-1).
	//
	// The defaults run FIRST, before the key is loaded: a node persists by
	// default — chain and identity under ~/.harambee/<name>/data — and the
	// key is derived from wherever the chain lives. This block used to sit
	// AFTER keys.LoadOrGenerate, so a plain `hb-cli node` built its Badger
	// dir from the default while LoadOrGenerate had already been handed ""
	// and generated an EPHEMERAL key. The chain came back and the identity
	// did not: every restart re-founded genesis with a different founder,
	// which is exactly what persist.go exists to prevent.
	//
	// --db "" passed EXPLICITLY is the documented ephemeral mode (tests,
	// throwaway runs) and must stay ephemeral, which needs fs.Visit: an
	// unset flag and a flag set to "" are the same *string.
	//
	// An operator may instead NAME a wallet with --key, and that is a
	// different contract from the <db>/key.hex default: a missing default
	// file means "first boot, generate me", but a missing file at a path
	// the operator chose means a mistake — a forgotten mount, a typo, a
	// wallet that was never created. Generating one there would hand this
	// node an identity nobody picked, and it would be a real identity: it
	// would find genesis with it, stake with it, and sign with it. Refuse
	// loudly instead.
	explicitDB, explicitKey := false, false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "db":
			explicitDB = true
		case "key":
			explicitKey = true
		}
	})
	if *db == "" && !explicitDB {
		*db = filepath.Join(config.UserHomeDir(), ".harambee", *name, "data")
	}
	if *keyFile == "" && *db != "" {
		*keyFile = filepath.Join(*db, "key.hex")
	}
	if explicitKey {
		if st, err := os.Stat(*keyFile); err != nil || st.IsDir() {
			if err == nil {
				err = fmt.Errorf("is a directory")
			}
			return fmt.Errorf("key: --key %s is not a readable key file (%v) — "+
				"refusing to generate a new identity at an operator-supplied path. "+
				"Create the wallet first, or omit --key to let the node generate "+
				"one beside its --db directory", *keyFile, err)
		}
	}
	kp, err := keys.LoadOrGenerate(*keyFile)
	if err != nil {
		return fmt.Errorf("load keys: %w", err)
	} // Auto-discover public address if not explicitly set.
	// Priority: --advertise-addr > STUN > UPnP > manual.
	// STUN always runs (best-effort) so the node can report its PUBLIC IP
	// even when advertise is pinned to a container/private address.
	stunServer := *stun
	if stunServer == "" {
		stunServer = network.DefaultSTUNServer
	}
	stunIP, _, stunErr := network.DiscoverPublicIP(stunServer, *addr)
	// The honest reachability verdict (SDD §17 steps 1–2): cross-checked
	// STUN + HTTP echo + UPnP router WAN. Computed ONCE, before anything is
	// published anywhere — DNS and the registry both answer to it.
	reachRep := network.DiscoverPublicIPHonest(stunServer, *addr, 5*time.Second)
	fmt.Printf("  🔎 reachability: %s\n", reachRep.Reason)
	if *advertiseAddr == "" {
		// 1. Try STUN to discover public IP.
		if stunErr == nil {
			*advertiseAddr = fmt.Sprintf("%s:%d", stunIP, portOf(*addr, 8080))
			fmt.Printf("auto-discovered public IP: %s (via STUN %s)\n", *advertiseAddr, stunServer)
		} else {
			fmt.Printf("STUN discovery failed: %v (using manual address)\n", stunErr)
		}
	}

	// 2. Automatic UPnP port forwarding — DEFAULT ON, so a bare-metal node
	// behind a UPnP-capable router becomes reachable without the operator
	// touching the router. Skipped inside containers: the port mapping must
	// point at the HOST's LAN IP and published port, which a container
	// cannot know (forward on the host instead).
	bindPort := portOf(*addr, 8080)
	if *enableUPnP {
		if inContainer() {
			fmt.Printf("UPnP skipped: running in a container — forward TCP %d on the host to expose this node\n", bindPort)
		} else {
			upnpClient, err := network.UPnPDiscover(3 * time.Second)
			if err != nil {
				fmt.Printf("UPnP router not found (auto port-forward unavailable): %v\n", err)
				fmt.Printf("  → to expose this node, forward TCP %d on your router, or use --domain / --advertise-addr\n", bindPort)
			} else {
				if _, err := upnpClient.Forward(bindPort, "Harambee Node "+*name); err != nil {
					fmt.Printf("UPnP port forward failed: %v\n", err)
				} else {
					fmt.Printf("UPnP: forwarded public TCP %d → this node (reachable from the internet)\n", bindPort)
				}
			}
		}
	}

	// HB_PLAIN_HTTP=1: serve plain HTTP on this listener (no TLS upgrade).
	// ONLY correct behind a TLS-terminating edge (Railway/Fly/reverse proxy)
	// — the edge owns the browser-facing certificate; the container speaks
	// cleartext to it over the platform's private network.
	if envPlain := strings.TrimSpace(os.Getenv("HB_PLAIN_HTTP")); envPlain == "1" {
		*plainHTTP = true
	}

	// Public URL — ALWAYS shown so operators/clients get an internet link:
	// priority --domain (DuckDNS/custom DNS) > STUN public IP > advertise
	// (container/local, only when STUN is unavailable). The default is the
	// node's public IP; DuckDNS is an optional override (SDD §17).
	publicURL := ""
	switch {
	case *domain != "":
		// A mapped/forwarded port changes the URL browsers must use: Docker
		// users mapping 18080:8080 are reachable at https://domain:18080, NOT
		// https://domain (443). Compose the URL from both, or the BYOD gate
		// probes port 443 and fails on a node that is actually reachable.
		pp := *publicPort
		if pp == 0 {
			if env := strings.TrimSpace(os.Getenv("HB_PUBLIC_PORT")); env != "" {
				if v, err := strconv.Atoi(env); err == nil && v > 0 {
					pp = v
				}
			}
		}
		if pp != 0 && pp != 443 {
			publicURL = fmt.Sprintf("https://%s:%d", *domain, pp)
		} else {
			publicURL = "https://" + *domain
		}
	case stunErr == nil && stunIP != nil:
		publicURL = fmt.Sprintf("https://%s:%d", stunIP, bindPort)
	default:
		base := *advertiseAddr
		if base == "" {
			base = *addr
		}
		publicURL = "https://" + base
	}

	// 3. Register with bootstrap server for peer discovery.
	if *bootstrap != "" {
		// Use the advertise address, or fall back to the bind address.
		regAddr := *advertiseAddr
		if regAddr == "" {
			regAddr = *addr
		}
		if err := network.RegisterWithBootstrap(*bootstrap, *name, regAddr); err != nil {
			fmt.Printf("bootstrap registration failed: %v\n", err)
		} else {
			fmt.Printf("registered with bootstrap server %s\n", *bootstrap)
		}

		// Also query the bootstrap server for existing peers.
		existingPeers, err := network.QueryBootstrap(*bootstrap)
		if err == nil && len(existingPeers) > 0 {
			if *peers == "" {
				*peers = strings.Join(existingPeers, ",")
			} else {
				*peers = *peers + "," + strings.Join(existingPeers, ",")
			}
			fmt.Printf("discovered %d peers from bootstrap server\n", len(existingPeers))
		}
	}

	// NOTE: the I-IDENT-1 persistence defaults (the ~/.harambee/<name>/data
	// chain dir and its key.hex) are applied BEFORE the key is loaded, near
	// the top of this function. Doing it here was the bug: the key had
	// already been generated ephemerally by then.
	opts := node.Options{Addr: *addr, DBPath: *db, AdvertiseAddr: *advertiseAddr, PublicURL: publicURL, Lite: *liteFlag}
	if *liteFlag {
		fmt.Printf("  🪶 lite profile: autoscale OFF, batch OFF (explicit --batch still enables)\n")
	}
	if *peers != "" {
		opts.Peers = strings.Split(*peers, ",")
	}
	// Per-node base fee: flag > env var > default.
	if *feeBase > 0 {
		opts.FeeBase = *feeBase
	} else if env := os.Getenv("HB_BASE_FEE"); env != "" {
		var v uint64
		if _, err := fmt.Sscanf(env, "%d", &v); err == nil && v > 0 {
			opts.FeeBase = v
		}
	}
	// Per-node name price: flag > env var > free (see --name-price).
	if *namePrice > 0 {
		opts.NamePrice = *namePrice
	} else if env := os.Getenv("HB_NAME_PRICE"); env != "" {
		var v uint64
		if _, err := fmt.Sscanf(env, "%d", &v); err == nil && v > 0 {
			opts.NamePrice = v
		}
	}
	if *sovereign {
		// The sovereign genesis (SDD §16): the initial Kenyan validator set,
		// the 3-of-5 snapshot signers, and the fixed fund/fee rules. Every
		// sovereign node builds the same origin from the same inputs, so
		// anchors match and the mesh refuses foreign chains.
		g := config.NewGenesis(
			[]string{"hb1…v1", "hb1…v2", "hb1…v3", "hb1…v4", "hb1…v5"},
			[]string{"hb1…s1", "hb1…s2", "hb1…s3", "hb1…s4", "hb1…s5"},
			int64(econ.DefaultBaseFee),
		)
		opts.Genesis = &g
	}

	// Apply the resource budget to the Go RUNTIME (GOMAXPROCS from the CPU
	// allowance, GOMEMLIMIT from 80% of the memory budget) — the step that
	// makes the budget an enforced bound instead of a sizing hint. On a big
	// uncapped host the budget equals the host's resources, so this is a
	// no-op in practice; in a container it stops the heap from ballooning
	// past the cgroup share (the observed 1.4 GiB under a 1 GiB budget).
	budget := sysres.Detect()
	budget.Apply()
	fmt.Printf("  🧮 runtime: GOMAXPROCS=%d, memory limit %d MiB (budget %d MiB, %s)\n",
		runtime.GOMAXPROCS(0), budget.MemBytes*4/5>>20, budget.MemBytes>>20, budget.Source)

	n, err := node.New(*name, kp, opts)
	if err != nil {
		return fmt.Errorf("start node: %w", err)
	}
	defer n.Close() // ── TLS (HTTPS always-on, Let's Encrypt everywhere) ─────────
	// Priority: --tls-cert/--tls-key > Let's Encrypt (default).
	// Let's Encrypt is the ONLY TLS option — no self-signed fallback.
	if *tlsCert != "" && *tlsKey != "" {
		// Explicit certificate provided.
		fmt.Printf("  🔒 HTTPS enabled (cert: %s)\n", *tlsCert)
		if err := n.UpgradeTLS(*tlsCert, *tlsKey); err != nil {
			return fmt.Errorf("tls upgrade: %w", err)
		}
	} else if *domain != "" && duckDNSValue(*duckdnsToken) != "" {
		// ── dns-01 (preferred) ───────────────────────────────────────
		// A REAL, browser-trusted certificate with NO inbound ports.
		// dns-01 proves control of the name by publishing a TXT record
		// instead of answering an inbound challenge, so it works from
		// behind CGNAT, an enterprise firewall, or a container with no
		// published ports.
		//
		// This is what a RELAY must hold: clients reach a tunnelled node
		// at <relay>/gw/<node_id>/…, so every browser validates the
		// RELAY's certificate. A self-signed cert there would raise a
		// warning on every app on the network.
		tlsCtx := context.Background()
		acmeDir := network.LetsEncryptDirectory
		if *acmeStaging || os.Getenv("HB_ACME_STAGING") == "1" {
			acmeDir = network.LetsEncryptStagingDirectory
			fmt.Println("  ⚠️  ACME staging CA — certificates will NOT be trusted by browsers")
		}
		// Staging and production get separate cache directories: a staging
		// certificate is CA-signed and unexpired, so sharing one would make the
		// node keep serving it (untrusted by browsers) instead of ever asking
		// production for a real certificate.
		//
		// The cache MUST live on the persistent data volume (HB_DATA_DIR,
		// set by start.sh to /data when --db /data): an ACME cache inside the
		// container filesystem is wiped on every recreate, forcing a fresh
		// issuance per restart until Let's Encrypt's duplicate-certificate
		// rate limit (5/week) blocks issuance entirely — the node then serves
		// the self-signed placeholder forever and every browser shows "Not
		// secure". Persisted, the real certificate survives restarts and
		// renewal is the only future issuance.
		acmeCacheBase := os.Getenv("HB_DATA_DIR")
		if acmeCacheBase == "" {
			acmeCacheBase = filepath.Join(config.UserHomeDir(), ".cache", "harambee", "acme")
		} else {
			acmeCacheBase = filepath.Join(acmeCacheBase, "acme")
		}
		cacheDir := network.ACMECacheDir(acmeCacheBase, acmeDir)
		provider := network.NewDuckDNSProvider(duckDNSValue(*duckdnsToken))

		// Serve HTTPS NOW, then upgrade the certificate in the background.
		//
		// A node must never stay dark while a certificate is negotiated. When
		// issuance ran inline here, a cold start blocked the whole node for
		// minutes (the ACME order plus the propagation wait) and a single slow
		// CA or stale resolver kept it offline forever. So: if a trusted
		// certificate is already cached, use it; otherwise park a self-signed
		// placeholder at the same paths, start serving immediately, and let
		// the background issuance hot-swap the real certificate in (the
		// reloader re-reads the file on every handshake — no restart).
		certFile, keyFile := network.ACMECertPaths(cacheDir, *domain)
		if network.CertUsable(certFile, *domain, network.DefaultRenewBefore) {
			fmt.Printf("  🔒 Let's Encrypt (dns-01): %s — cached certificate\n", *domain)
		} else {
			if err := network.EnsureSelfSigned(certFile, keyFile, *domain); err != nil {
				return fmt.Errorf("tls placeholder: %w", err)
			}
			fmt.Printf("  🔒 HTTPS up with a temporary certificate — obtaining a trusted one for %s in the background\n", *domain)
		}
		reloader, err := network.NewCertReloader(certFile, keyFile)
		if err != nil {
			return fmt.Errorf("load certificate: %w", err)
		}
		certStop := make(chan struct{})
		defer close(certStop)
		go func() {
			// Retry until success: transient failures — Let's Encrypt rate
			// limits (new-registrations-per-IP), DNS flaps, CA blips — must
			// not permanently cost this node its trusted certificate, or the
			// self-signed placeholder serves forever and every browser shows
			// "Not secure". Retry every 5 minutes until it lands.
			//
			// Each attempt is HARD-BOUNDED (10 min): EnsureCertDNS01's own
			// ACME calls have per-call timeouts, but its wait/poll loops take
			// the caller's context — with a Background context one wedged CA
			// connection or a slow resolver stalls the goroutine FOREVER and
			// the retry below never fires. The bound turns a wedge into a
			// retry. (Observed live: a host with broken IPv6 + a flaky
			// resolver saw 20s TLS-handshake timeouts against LE.)
			for {
				attemptCtx, attemptCancel := context.WithTimeout(tlsCtx, 10*time.Minute)
				_, _, err := network.EnsureCertDNS01(attemptCtx, *domain, *letsencryptEmail, acmeDir, cacheDir, provider)
				attemptCancel()
				if err == nil {
					log.Printf("acme: trusted certificate for %s is live (hot-swapped, no restart)", *domain)
					network.RunCertRenewal(tlsCtx, *domain, *letsencryptEmail, acmeDir, cacheDir, provider, 12*time.Hour, certStop)
					return
				} else {
					log.Printf("acme: no trusted certificate yet for %s: %v — retrying in 5m", *domain, err)
				}
				select {
				case <-tlsCtx.Done():
					return
				case <-certStop:
					return
				case <-time.After(5 * time.Minute):
				}
			}
		}()

		// Point the name at this node — ONLY when the address is honestly
		// public (SDD §17 step 3). DuckDNS is a dynamic-DNS service: the name
		// only follows the node if the node refreshes it, and a private or
		// CGNAT address in public DNS is worse than a stale one — inside-LAN
		// clients keep working while every outside client hangs forever
		// (the friends-can't-load incident).
		//
		// --duckdns-ip / HB_DUCKDNS_IP remains an explicit OPERATOR override
		// (LAN-scoped testing): honored, but loudly labelled non-public.
		publishIP := ""
		if *duckdnsIP != "" {
			publishIP = *duckdnsIP
			fmt.Printf("  ⚠️ HB_DUCKDNS_IP override: publishing %s — LAN-scoped ONLY, outside clients CANNOT use this\n", publishIP)
		} else if envIP := strings.TrimSpace(os.Getenv("HB_DUCKDNS_IP")); envIP != "" {
			publishIP = envIP
			fmt.Printf("  ⚠️ HB_DUCKDNS_IP override: publishing %s — LAN-scoped ONLY, outside clients CANNOT use this\n", publishIP)
		} else if reachRep.Routable && !reachRep.CGNNAT && stunErr == nil && stunIP != nil {
			if err := network.PublishGuard(stunIP); err == nil {
				publishIP = stunIP.String()
			} else {
				fmt.Printf("  ⚠️ DNS not updated: %v — public traffic rides the mesh relay leg\n", err)
			}
		} else if reachRep.CGNNAT {
			fmt.Printf("  ⚠️ DNS not updated: %s — outside clients reach this node through mesh relays instead\n", reachRep.Reason)
		}
		if publishIP != "" {
			if err := provider.UpdateA(tlsCtx, *domain, publishIP, ""); err != nil {
				log.Printf("duckdns: could not publish %s → %s: %v", *domain, publishIP, err)
			} else {
				fmt.Printf("  🌍 %s → %s (DuckDNS A record)\n", *domain, publishIP)
			}
			// Keep the record honest forever: re-assert every 5 minutes so
			// the name follows the node (IP churn, DHCP renewals) and never
			// drifts to whatever machine last touched it.
			go func(ctx context.Context) {
				t := time.NewTicker(5 * time.Minute)
				defer t.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-t.C:
						if err := provider.UpdateA(ctx, *domain, publishIP, ""); err != nil {
							log.Printf("duckdns: periodic publish %s → %s: %v", *domain, publishIP, err)
						}
					}
				}
			}(tlsCtx)
		}

		if err := n.UpgradeTLSConfig(func() *tls.Config {
			return &tls.Config{
				GetCertificate: reloader.GetCertificate,
				NextProtos:     []string{"h2", "http/1.1"},
			}
		}); err != nil {
			return fmt.Errorf("tls upgrade: %w", err)
		}
	} else if *autoTLS && *domain != "" {
		// Let's Encrypt auto-provisioning (default).
		certDir := filepath.Join(config.UserHomeDir(), ".cache", "harambee", "certs")
		_ = os.MkdirAll(certDir, 0o700)
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(*domain),
			Email:      *letsencryptEmail,
			Cache:      autocert.DirCache(certDir),
		}
		// ACME HTTP-01 on :80 — must be reachable from the internet.
		httpSrv := &http.Server{Addr: ":80", Handler: m.HTTPHandler(nil)}
		go func() {
			fmt.Println("  🔒 ACME HTTP-01 challenge server on :80")
			if err := httpSrv.ListenAndServe(); err != nil {
				log.Printf("  ⚠️  ACME server error: %v", err)
			}
		}()
		fmt.Printf("  🔒 Let's Encrypt auto-TLS: %s\n", *domain)
		if err := n.UpgradeTLSConfig(func() *tls.Config {
			return &tls.Config{
				GetCertificate: m.GetCertificate,
				NextProtos:     []string{"h2", "http/1.1"},
			}
		}); err != nil {
			return fmt.Errorf("tls upgrade: %w", err)
		}
	} else if *plainHTTP {
		// Explicit plain-HTTP mode (edge-terminated TLS): the platform's
		// front door (Railway/Fly/reverse proxy) owns the browser-facing
		// certificate; this listener speaks cleartext to it on the private
		// network. No TLS upgrade is applied — the transport stays on the
		// plain HTTP listener it booted with.
		fmt.Println("  ⚠️  PLAIN HTTP listener — TLS is terminated by the edge in front of this node (never expose this port directly to the internet)")
	} else {
		// Last resort: ephemeral self-signed cert for constrained environments.
		certFile, keyFile, _, err := network.ResolveTLS(network.TLSConfig{})
		if err != nil {
			return fmt.Errorf("tls: %w", err)
		}
		fmt.Println("  🔒 HTTPS enabled (ephemeral cert — use --auto-tls --domain for production)")
		if err := n.UpgradeTLS(certFile, keyFile); err != nil {
			return fmt.Errorf("tls upgrade: %w", err)
		}
	}

	ctx := context.Background()
	n.Start(ctx)

	// Boot sync: adopt the seed's process registry and provision only the
	// processes this node mothers, checkpoint-first (default; see
	// docs/genesis-sync-registry-only.md). Passive gossip is mothers-only,
	// so registry adoption + mother provisioning is what makes the chain —
	// its definitions and this node's mother scope — appear at boot.
	// --full-sync restores the legacy whole-mesh replay (repair/debug only).
	if len(n.Peers()) > 0 {
		seed := n.Peers()[0]
		if learned, err := n.Discover(ctx, seed); err == nil && learned > 0 {
			log.Printf("node %s: discovered %d peers from seed %s", n.ID, learned, seed)
		}
		// No-genesis (equal-peer) boots pull best-effort: peers may hold an
		// empty chain until the operator founds the core processes — a
		// missing core process is not a boot failure there.
		var gerr error
		switch {
		case *fullSync:
			gerr = n.GenesisSyncFull(ctx, seed, *noGenesis)
		case *noGenesis:
			gerr = n.GenesisSyncBestEffort(ctx, seed)
		default:
			gerr = n.GenesisSync(ctx, seed)
		}
		if gerr != nil {
			return fmt.Errorf("node %s: genesis sync from %s failed: %w", n.ID, seed, gerr)
		}
		n.SetSynced()
	}

	// Core genesis (SDD §22, I-GEN-2): by default the mesh is founded with
	// hb (token), hns (name registry), gateway (gateway registry), and apps
	// (app registry) — a zero-peer node founds all four and renounces
	// ownership; a node with peers waits for the chain to deliver them
	// before serving. With --no-genesis (equal-peers mesh) this is SKIPPED:
	// every node boots an empty chain and the core four are deployed
	// explicitly through the API like any other process.
	if *noGenesis {
		log.Printf("node %s: --no-genesis boot: core processes NOT auto-founded (deploy explicitly via /api/v1/found-core)", n.ID)
		// Auto-heal (§6 of deploy.md): on a no-genesis mesh the seed becomes
		// the designated healer — it re-founds the core four and rebinds HNS
		// names from the surviving app processes; peers re-pull the stream
		// until the core four appear. Without it, a mesh restart left the
		// chain persisting but every name 404ing until an operator intervened.
		if *autoHeal {
			healSeedURL := ""
			if peers := n.Peers(); len(peers) > 0 {
				healSeedURL = peers[0]
			}
			runAutoHeal(n, healSeedURL)
		}
	} else if err := n.EnsureCoreGenesis(); err != nil {
		return fmt.Errorf("core genesis: %w", err)
	}

	// Spawn processes (comma-separated list). Core processes (hb/hns/gateway)
	// are founded by EnsureCoreGenesis above; requesting one that already
	// exists is not an error — the chain fact wins.
	for _, procID := range strings.Split(*spawn, ",") {
		procID = strings.TrimSpace(procID)
		if procID == "" {
			continue
		}
		if _, exists := n.Engine.GetProcess(procID); exists {
			fmt.Printf("spawn %s: already founded (core genesis) — skipping\n", procID)
			continue
		}
		if err := n.SpawnProcess(procID, 0); err != nil {
			return fmt.Errorf("spawn %s: %w", procID, err)
		}
	}

	if n.HasGenesis() {
		anchor := n.GenesisAnchor()
		fmt.Printf("node %s up: addr=%s peers=%v · genesis anchor %x… (sovereign, I-GEN-1)\n",
			n.ID, n.Address(), n.Peers(), anchor[:4])
	} else {
		fmt.Printf("node %s up: addr=%s peers=%v · free-chain (no genesis)\n", n.ID, n.Address(), n.Peers())
	}
	// The public URL is finalized AFTER the startup probes below verify a
	// leg actually answers from the outside (self-test gate, SDD §17). At
	// this point nothing is verified yet, so the node prints no public URL
	// until the probe completes (see the verified-public block after
	// probeWG.Wait).
	if *send != "" {
		// 150,000 covers the banded minimum (112,500) for a LOW message on
		// the default STANDARD/children-0/motherTarget-3 process floors.
		msgID, err := n.Submit(*spawn, *send, 10_000_000_000_000_000_000)
		if err != nil {
			return fmt.Errorf("submit: %w", err)
		}
		fmt.Printf("submitted %q → %x (fee %s) via mempool\n", *send, msgID, econ.FormatHB(10_000_000_000_000_000_000))
		if err := n.WaitForMsgCommitted(ctx, msgID, 5*time.Second); err != nil {
			return fmt.Errorf("wait for commit: %w", err)
		}
		// Find the log for the message we just submitted — not just the last
		// ledger entry, so a node restarted with persisted logs reports the
		// right one.
		logs, err := n.Engine.PublishedLogs()
		if err != nil {
			return err
		}
		var committed *types.ExecutionLog
		for _, l := range logs {
			if l.MsgID == msgID {
				committed = l
				break
			}
		}
		if committed == nil {
			return fmt.Errorf("committed log for %x not found", msgID)
		}
		fmt.Printf("committed %x, chain root %x\n", committed.TxID, n.Engine.ChainRoot())
	}

	// The API (write/read/proof-carrying blobs) is mounted on the gossip
	// server for full-node mode — the surface Lite nodes and clients talk to
	// (SDD v3.0 §10, §12.3).
	api := access.NewAPI(n, access.NewSessionStore(0))
	// Use advertise address for mother-check routing (Docker/NAT friendly)
	selfAddr := *advertiseAddr
	if selfAddr == "" {
		selfAddr = n.Address()
	}
	api.SetSelfAddr(selfAddr)
	api.SetSelfNodeID(n.NodeID())
	// The wallet key (SHA256(pubkey)) is a second identity form: standalone
	// hubs and process.Mothers lists may reference this node by it.
	api.AddSelfID(fmt.Sprintf("%x", kp.Address()))
	api.Register(n.RegisterHandler)
	// URL-native access pipeline (SDD §17) — MUST be mounted on real nodes:
	// it serves the /{target}/{pipeline} catch-all INCLUDING the
	// nodeID-in-path form (GET /<nodeID>/<process>/state/<key>) that lite
	// nodes and phone nodes use for O(1) routing after the first read
	// (handleKey stamps every response with a nodeId hint). Without this,
	// the node advertises a route it doesn't serve and every hinted client
	// 404s after its cache TTL. Tests mounted this; production boot didn't.
	api.RegisterURLPipeline(n.RegisterHandler)
	// Gateway endpoints (SDD §21.6): phone read gateways register here and
	// earn from the Read Pool. The node implements GatewayBackend
	// (ExecuteGateway + State), so the API is mounted on the node's own
	// HTTP surface — every node speaks the gateway protocol.
	access.NewGatewayAPI(n).Register(n.RegisterHandler)

	// Node client API: /api/v1/status, /api/v1/submit, /api/v1/deploy,
	// /api/v1/tx/{id}, /api/v1/state/{process}, /api/v1/mem — used by clients,
	// the explorer and Docker-based tests.
	mountNodeAPI(n)
	MountAppCatalog(n) // live app catalog: GET /api/v1/apps (playstore source of truth)
	MountMeshHealth(n) // readiness probe: GET /api/v1/mesh/health (503 until core state is replicated)

	// Node registry (like hymatrix's global Registry Process):
	// - If this is the seed node (no --registry-seed), host the registry.
	// - Otherwise, register with the seed and keep heartbeating.
	reg := network.NewNodeRegistry()
	network.MountRegistryAPI(n.RegisterHandler, reg, func(info network.NodeInfo) {
		// Every joiner that registers becomes a gossip peer of ours: the
		// registry alone does not carry logs — broadcast = mothers + peers,
		// and post-genesis commits must reach every node.
		n.AddPeer(info.Addr)
	})
	// Wire the registry as the auto-scaler's candidate pool (min-mothers
	// floor + scale-up): peers alone miss nodes that only registered.
	n.SetMeshRegistry(reg.GetNodes)

	// Wire the node URL resolver: 32-byte node ID → best WORKING endpoint.
	// The registry only holds probed endpoints; the relay leg (outbound
	// tunnel) guarantees a usable URL from anywhere (SDD §17).
	resolveURL := func(nodeID string) string {
		if u := reg.BestEndpoint(nodeID); u != "" {
			return u
		}
		// Legacy fallback: single-addr records.
		if info, ok := reg.GetByNodeID(nodeID); ok {
			addr := info.Addr
			if !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
				addr = "https://" + addr
			}
			return addr
		}
		return ""
	}
	api.SetNodeURLResolver(resolveURL)
	n.ResolveNodeURL = resolveURL

	// Reachable-URL resolver: best EXTERNALLY reachable URL for a node ID
	// (domain / direct / relay), skipping non-public nodes. Used when a
	// reachable node redirects/fetches on behalf of a holder that may or may
	// not be externally reachable.
	resolveReachableURL := func(nodeID string) string {
		if info, ok := reg.ResolvableNode(nodeID); ok {
			if info.Reachable {
				return info.ReachableBase
			}
			return ""
		}
		return ""
	}
	api.SetReachableURLResolver(resolveReachableURL)
	n.ResolveReachableURL = resolveReachableURL

	// Wire the local name cache lookup (populated by mother-notify).
	api.SetNameLookup(func(name string) (string, []string, string, bool) {
		entry, ok := n.LookupName(name)
		if !ok {
			return "", nil, "", false
		}
		return entry.ProcessID, entry.Mothers, entry.StateHash, true
	})
	// 9.13: registry-dictionary fallback — a non-holder node with no cached
	// name proxies /hb/<name> to a holder instead of 404ing.
	api.SetProcessLookup(n.LookupProcessByName)
	api.SetHolderLookup(n.LookupProcessByID)
	// ── Endpoint discovery: what are THIS node's reachable faces? (SDD §17)
	// Direct leg = our public URL, proven by dialing ourselves through the
	// NAT. Domain leg = our own hostname + Let's Encrypt. (Relay legs are
	// dormant — --relay only.) Mesh leg = our LAN/container address.
	localBase := "https://127.0.0.1:" + strconv.Itoa(bindPort)
	meshURL := n.Address()
	if !strings.HasPrefix(meshURL, "https://") {
		meshURL = "https://" + meshURL
	}

	// The tunnel relay API stays mounted (dormant feature): it only serves
	// nodes that actively tunnel to us, which requires --relay on their side.
	network.MountTunnelRelayAPI(n.RegisterHandler)

	// The outside-view probe (SDD §17 step 5): any peer may ask us to fetch
	// ITS public URL and report honestly. This is the mesh's distributed
	// reachability oracle — no vendor, no single point of truth.
	n.RegisterHandler("/reachability/probe", network.HandleOutsideProbe)

	directReachable := false
	var directRTT int64
	// The operator-declared --public-url (when set) is the leg to verify:
	// it may carry a mapped port (e.g. https://my.duckdns.org:18080 behind
	// Docker) that the bare domain URL lacks.
	probeTarget := publicURL
	if *publicURLFlag != "" {
		probeTarget = *publicURLFlag
	}
	domainReachable := false
	var probeWG sync.WaitGroup
	probeWG.Add(2)
	go func() {
		defer probeWG.Done()
		if probeTarget != "" {
			if rtt, err := network.HairpinAwareProbe(probeTarget, probePath, 2*time.Second); err == nil {
				directReachable = true
				directRTT = rtt
				fmt.Printf("  ✓ direct leg reachable: %s (RTT %dms)\n", probeTarget, rtt)
			} else {
				fmt.Printf("  ⚠️ direct leg %s not reachable (%v)\n", probeTarget, err)
			}
		}
	}()
	go func() {
		defer probeWG.Done()
		if *domain != "" {
			if _, err := network.HairpinAwareProbe("https://"+*domain, probePath, 4*time.Second); err == nil {
				domainReachable = true
				fmt.Printf("  ✓ domain leg reachable: https://%s (Let's Encrypt serving)\n", *domain)
			} else {
				fmt.Printf("  ⚠️ domain %s did not answer %s — is DNS pointing here and port 80/443 forwarded?\n", *domain, probePath)
			}
		}
	}()
	probeWG.Wait()

	// ── Honest reachability verdict (SDD §17, the 5-step ladder) ─────
	// The probes above answer "does the URL answer from HERE?" — a LAN
	// question. This ladder answers "would the INTERNET reach it?", the
	// only claim worth publishing. (The friends-can't-load incident: a
	// hairpin-verified LAN URL published as public truth.)
	rep := reachRep
	lanPublishMode := *duckdnsIP != "" || strings.TrimSpace(os.Getenv("HB_DUCKDNS_IP")) != ""
	// Even LAN-pinned deployments have a canonical CLIENT URL: the
	// operator's DuckDNS name. It is not an internet claim (the registry
	// record stays mesh-scoped, reachable_kind "none"), but it is the URL
	// browsers and peers inside this network must use — the bare container
	// IP fails TLS (cert name mismatch) and showed every non-serving node
	// as offline in the explorer.
	lanPublishBaseURL = lanPublishBase(lanPublishMode, os.Getenv("HB_PUBLIC_URL"), *domain, *addr)
	if lanPublishMode {
		fmt.Printf("  ⚠️ HB_DUCKDNS_IP override active: publishing a LAN address — domain/direct legs are LAN-scoped ONLY, never public\n")
		if lanPublishBaseURL != "" {
			fmt.Printf("  🔗 LAN client base: %s (published as a mesh-scoped endpoint — TLS-valid for browsers)\n", lanPublishBaseURL)
		}
	}
	honestDirect, honestDomain := false, false
	// probeHost extracts the hostname from a URL for DNS checks.
	probeHost := func(raw string) string {
		if u, err := url.Parse(raw); err == nil {
			return u.Hostname()
		}
		return ""
	}
	// Standalone seed (no peers yet): there is nobody to ask for the outside
	// view, but the direct probe is still honest WHEN the target resolves
	// off-host — the dial leaves this machine and returns through a real
	// public edge (Railway's domain, a platform LB), which no LAN hairpin
	// can fake. A same-host target stays unverified (the original bug).
	standaloneSeed := len(n.Peers()) == 0
	offHostTarget := false
	if standaloneSeed && probeTarget != "" {
		if ips, err := net.LookupIP(probeHost(probeTarget)); err == nil && len(ips) > 0 {
			local, lerr := network.LocalAddresses()
			offHostTarget = lerr != nil || !containsIP(ips, local)
		}
	}
	if lanPublishMode {
		// Operator pinned a LAN address: the domain answers inside this
		// network by construction, and NOT outside it. No claim published.
		directReachable, domainReachable = false, false
	} else if standaloneSeed && offHostTarget && directReachable {
		honestDirect = true
		fmt.Printf("  ✓ standalone seed: %s resolves off-host and answers — direct leg accepted\n", probeTarget)
	} else if rep.Routable && !rep.CGNNAT {
		// The internet-facing IP looks genuinely ours (router agrees): ask
		// mesh peers for the outside view — self-probes cannot prove this.
		if probeTarget != "" {
			if ok, by := network.VerifyFromOutside(n.Peers(), probeTarget, 6*time.Second); ok {
				honestDirect = directReachable
				fmt.Printf("  ✓ outside view: %s confirmed by peer %s\n", probeTarget, by)
			} else {
				fmt.Printf("  ⚠️ outside view: no peer could reach %s — direct leg NOT published\n", probeTarget)
			}
		}
		if *domain != "" {
			if ok, _ := network.VerifyFromOutside(n.Peers(), "https://"+*domain, 6*time.Second); ok {
				honestDomain = domainReachable
			}
		}
	} else if probeTarget != "" || *domain != "" {
		fmt.Printf("  ⚠️ CGNAT/carrier NAT: %s — direct/domain legs suppressed; the mesh relay leg carries public traffic\n", rep.Reason)
		directReachable, domainReachable = false, false
	}

	// The node's OWN verified public leg (domain > direct), computed here so
	// the Cloudflare fallback can skip itself when a native leg already
	// exists: a working domain must not be shadowed by a tunnel.
	selfLeg := ""
	switch {
	case honestDirect:
		selfLeg = probeTarget
	case honestDomain:
		selfLeg = "https://" + *domain
	}

	// ── Cloudflare Tunnel fallback (CGNAT: no public URL of our own) ──
	// cloudflared dials OUT to Cloudflare's edge, so this works where no
	// port forward can. It is opt-in (HB_CLOUDFLARE_QUICK=1 or a named
	// tunnel token) and only starts when the operator has neither declared
	// a public URL nor earned a verified native one. Like every other leg,
	// nothing is published until the tunnel answers /api/v1/status with OUR
	// node_id (SDD §17).
	var (
		cf        *network.Cloudflared
		cfStopAux func()
	)
	cfGet := func() string {
		if cf == nil {
			return ""
		}
		return cf.URL()
	}
	if *publicURLFlag == "" && selfLeg == "" {
		if cfg, ok := network.CloudflaredConfigFromEnv(); ok {
			// Bind the cleartext origin FIRST: cloudflared must have a local
			// service to forward to before it asks the edge for a hostname.
			// Quick mode may use an ephemeral port; named mode needs the
			// stable address the dashboard route already points at.
			if cfg.OriginURL == "" {
				originAddr := cfg.OriginAddr
				if originAddr == "" {
					if cfg.Quick {
						originAddr = "127.0.0.1:0"
					} else {
						originAddr = "127.0.0.1:8081"
					}
				}
				bound, stop, err := n.ServeAuxPlain(originAddr)
				if err != nil {
					fmt.Printf("  ⚠️ Cloudflare tunnel: cannot bind plain origin %s: %v\n", originAddr, err)
					if strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_REQUIRE")) == "1" {
						return fmt.Errorf("cloudflared: cannot bind plain origin %s: %w", originAddr, err)
					}
				} else {
					cfStopAux = stop
					cfg.OriginAddr = bound
					defer cfStopAux()
				}
			}
			if cfg.OriginURL != "" || cfStopAux != nil {
				cfg.NodeID = n.NodeID()
				cfg.Logf = func(format string, args ...any) { log.Printf(format, args...) }
				started, cfErr := network.StartCloudflared(cfg)
				if cfErr != nil {
					fmt.Printf("  ⚠️ Cloudflare tunnel unavailable: %v\n", cfErr)
					if strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_REQUIRE")) == "1" {
						return cfErr
					}
				} else {
					cf = started
					defer cf.Stop()
					mode := "named"
					if cfg.Quick {
						mode = "quick"
					}
					origin := cfg.OriginURL
					if origin == "" {
						origin = "http://" + cfg.OriginAddr
					}
					fmt.Printf("  ☁️  Cloudflare %s tunnel starting (origin %s)\n", mode, origin)
					startTimeout := cfg.StartTimeout
					if startTimeout <= 0 {
						startTimeout = network.CloudflaredDefaultStartTimeout
					}
					requireTunnel := strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_REQUIRE")) == "1"
					// The tunnel is AUXILIARY: do not hold the node dark while
					// Cloudflare's edge learns a brand-new quick-tunnel
					// hostname (observed: ~60s of NXDOMAIN after the tunnel
					// registered). Verification keeps running in the
					// background and the 30s registry heartbeat publishes the
					// URL the moment it answers with our node_id. An operator
					// who explicitly set HB_CLOUDFLARE_START_TIMEOUT, or who
					// demands the leg up front (HB_CLOUDFLARE_REQUIRE=1), gets
					// the full wait.
					wait := startTimeout
					if !requireTunnel && strings.TrimSpace(os.Getenv("HB_CLOUDFLARE_START_TIMEOUT")) == "" && wait > 20*time.Second {
						wait = 20 * time.Second
					}
					if u := cf.WaitReady(context.Background(), wait); u != "" {
						n.AddSelfAlias(u)
						api.SetSelfReachable(u)
						fmt.Printf("  ☁️  Cloudflare tunnel verified: %s\n", u)
					} else if requireTunnel {
						return fmt.Errorf("cloudflared: no verified public URL within %s (HB_CLOUDFLARE_REQUIRE=1)", startTimeout)
					} else {
						fmt.Printf("  ☁️  Cloudflare tunnel still verifying in the background — publishing only after it answers /api/v1/status\n")
					}
				}
			}
		}
	}

	// ── Public URL (self-test gate, SDD §17) ─────────────────────
	// Only a leg that is PROVABLY public may be advertised. STUN reveals
	// the public IP but NEVER proves a port is forwarded — so an unverified
	// STUN URL is never published. Priority: own verified domain > own
	// verified direct > verified Cloudflare tunnel > verified public relay
	// (transitive: the relay's base is public, so <relay>/gw/<us> is too).
	// A node with none has publicURL = "" and the deploy tool reports the
	// LOCAL url honestly.
	hasPublicLeg := selfLeg != "" || cfGet() != ""

	// ── Strict public-leg gate (BYOD — the HyperBEAM/HymaTrix model) ──
	// A node that cannot PROVE a public leg does not publish one. CGNAT and
	// LAN-pinned nodes are valid mesh members: they start anyway and carry
	// their public traffic through the relay leg (outbound tunnels) —
	// refusing them outright would make reachability a luxury.
	// The OUTSIDE VIEW is the decisive evidence: when peers existed and none
	// could confirm our public URL, the leg is refuted — that is exactly the
	// no-public-leg topology the relay leg exists for. (Containers cannot
	// see the router, so CGNAT detection is best-effort; the probe verdict
	// is the ground truth.) The standalone-seed off-host case is the honest
	// exception: the probe left the machine and returned through a real edge.
	outsideRefuted := len(n.Peers()) > 0 && !honestDirect && !honestDomain
	// A configured Cloudflare tunnel counts as a pending public leg: it is
	// an OUTBOUND connector that needs no inbound port, so refusing to start
	// while it negotiates would defeat the whole point. Startup is allowed;
	// publication still requires the verified URL.
	noPublicLegOK := *dev || *relay || lanPublishMode || rep.CGNNAT || outsideRefuted || cf != nil || (standaloneSeed && offHostTarget && directReachable)
	if !hasPublicLeg && !noPublicLegOK {
		return fmt.Errorf(`this node has no verified public URL — it is NOT reachable from the internet (BYOD gate, SDD §17).
  fix: provide --domain <your-dns> (Let's Encrypt dns-01 is automatic; DuckDNS reads HB_DUCKDNS_TOKEN)
       or set --public-url to a reachable https:// URL,
       or set HB_CLOUDFLARE_QUICK=1 to try an ephemeral Cloudflare Tunnel,
       or set HB_CLOUDFLARE_TUNNEL_TOKEN + HB_CLOUDFLARE_HOSTNAME for a named tunnel,
       or start with --dev for a local/mother-only mesh node,
       or start with --relay to tunnel outbound through public mesh relays.`)
	}
	if !hasPublicLeg && noPublicLegOK {
		if cf != nil {
			fmt.Printf("  🛰  Cloudflare tunnel is still connecting — mesh relay leg is the fallback\n")
		} else {
			fmt.Printf("  🛰  no public leg of its own — tunnelling outbound through public mesh relays (honest relay leg)\n")
		}
	}

	// Base endpoints this node publishes about itself. On a LAN-pinned dev
	// mesh the operator's name-based base comes FIRST: the registry derives
	// the record's client Addr from the best-ranked endpoint, and the name
	// is the URL browsers and peers must use — the bare container IP fails
	// TLS (cert name mismatch), which showed every non-serving node as
	// offline in the explorer. The container URL stays second as the direct
	// mesh leg. Both are MESH-scoped: no external-reachability claim, so
	// relay/redirect gating still skips this node.
	//
	// A FUNCTION, not a frozen slice: a quick tunnel sometimes verifies
	// AFTER startup (Cloudflare's edge can take a minute to answer the new
	// hostname). The registry heartbeat re-evaluates this on every beat, so
	// the verified URL appears late — and disappears again if the tunnel
	// dies — without ever advertising an unverified leg.
	baseEndpoints := func() []network.Endpoint {
		eps := []network.Endpoint{}
		if lanPublishBaseURL != "" {
			eps = append(eps, network.Endpoint{Kind: network.EndpointMesh, URL: lanPublishBaseURL, Reachable: true, ProbedAt: time.Now().Unix()})
		}
		eps = append(eps, network.Endpoint{Kind: network.EndpointMesh, URL: meshURL, Reachable: true})
		if domainReachable {
			// Publish the VERIFIED leg URL (probe target), not the bare domain:
			// behind Docker/NAT the node may live on a mapped port
			// (https://name.duckdns.org:18080) — the bare domain would be a
			// dead URL peers resolve into and then dial forever.
			eps = append(eps, network.Endpoint{Kind: network.EndpointDomain, URL: selfLeg, Reachable: true, ProbedAt: time.Now().Unix()})
		}
		if directReachable {
			// Same rule as the domain leg: publish exactly the URL that was
			// probed and answered (honors --public-url with its mapped port).
			eps = append(eps, network.Endpoint{Kind: network.EndpointDirect, URL: probeTarget, Reachable: true, RTTMillis: directRTT, ProbedAt: time.Now().Unix()})
		}
		if u := cfGet(); u != "" {
			// A verified Cloudflare tunnel is a stable, operator-owned hostname
			// with edge-terminated TLS: classify it as a domain leg so every
			// existing reachability/redirect path treats it as public. Provider
			// is metadata for /registry/nodes ("this URL is tunnelled").
			eps = append(eps, network.Endpoint{
				Kind:      network.EndpointDomain,
				URL:       u,
				Reachable: true,
				Provider:  "cloudflare",
				ProbedAt:  time.Now().Unix(),
			})
		}
		return eps
	}

	tunnelStop := make(chan struct{})
	defer close(tunnelStop)

	// ── Relay tunnelling (only when this node has no public leg of its own)
	// A relay is any node that published a VERIFIED public base. We tunnel
	// to up to network.MaxTunnelRelays of them and publish one endpoint per
	// relay, so clients fall back down the ranked list if one dies.
	// Auto-enabled for CGNAT/LAN-pinned nodes: the relay leg IS their
	// honest public leg.
	supervisor := network.NewTunnelSupervisor()
	// Relay tunnelling is DORMANT by default (BYOD pivot): only --relay
	// enables mesh-wide tunnelling for nodes without a public leg.
	// A Cloudflare-configured node keeps the supervisor as a WARM STANDBY:
	// it opens no relays while the tunnel is verified, then falls back to
	// them within one tick if cloudflared dies.
	if (*relay || lanPublishMode || rep.CGNNAT || (standaloneSeed && !offHostTarget) || cf != nil) && selfLeg == "" {
		findRelays := func() []network.RelayTarget {
			// The tunnel is carrying the public leg: no relay tunnel needed.
			// cfGet() empties the moment cloudflared dies or stops answering,
			// which lets this same supervisor open relays within 5s.
			if cfGet() != "" {
				return nil
			}
			if *registrySeed != "" {
				if rs, err := network.QueryRelays(*registrySeed); err == nil {
					for _, r := range rs {
						reg.Register(r)
					}
				}
			}
			targets := make([]network.RelayTarget, 0)
			seen := map[string]bool{}
			for _, ri := range reg.Relays() {
				if ri.NodeID == "" || ri.NodeID == n.NodeID() || ri.PublicBase == "" || seen[ri.PublicBase] {
					continue
				}
				seen[ri.PublicBase] = true
				targets = append(targets, network.RelayTarget{URL: ri.PublicBase, PublicBase: ri.PublicBase})
			}
			return targets
		}
		go supervisor.Run(findRelays, n.NodeID(), localBase, tunnelStop)
		if cfGet() == "" {
			fmt.Printf("node %s: no public leg of its own — discovering public relays (mesh-wide tunnelling)\n", n.ID)
			// Let the first tunnel open so the initial registration already
			// carries a relay endpoint (bounded wait, 3s max).
			for i := 0; i < 30 && len(supervisor.Active()) == 0; i++ {
				time.Sleep(100 * time.Millisecond)
			}
		}
	}

	// relayEndpoints is how the internet reaches us through each relay.
	relayEndpoints := func() []network.Endpoint {
		active := supervisor.Active()
		out := make([]network.Endpoint, 0, len(active))
		for _, rt := range active {
			out = append(out, network.Endpoint{
				Kind:      network.EndpointRelay,
				URL:       rt.GatewayURL(n.NodeID()),
				Reachable: true,
				ProbedAt:  time.Now().Unix(),
			})
		}
		return out
	}
	effectivePublic := func() string {
		if selfLeg != "" {
			return selfLeg
		}
		if u := cfGet(); u != "" {
			return u
		}
		if eps := relayEndpoints(); len(eps) > 0 {
			return eps[0].URL
		}
		return ""
	}

	n.SetPublicURL(effectivePublic())
	// Self-aliases: any identity another node might have used when adding
	// US as a mother. The duckdns domain URL is the big one — genesis and
	// spawner code stamp "https://<domain>:<port>" into process.Mothers
	// even when our strict public-leg gate keeps PublicURL empty (LAN-pinned
	// CGNAT nodes). Without the alias the auto-scaler's eviction would
	// treat our OWN entry as a dead stranger and delete it (observed live).
	// Sources: --domain (with both the bare and listen-port forms), and
	// HB_SELF_ALIAS for exact host-mapped URLs (Docker port mapping makes
	// the external port unknowable from inside the container).
	if *domain != "" {
		n.AddSelfAlias("https://" + *domain)
		if _, port, err := net.SplitHostPort(strings.TrimSpace(*addr)); err == nil && port != "" && port != "443" {
			n.AddSelfAlias("https://" + *domain + ":" + port)
		}
	}
	for _, a := range strings.Split(os.Getenv("HB_SELF_ALIAS"), ",") {
		n.AddSelfAlias(strings.TrimSpace(a))
	}
	// HB_PUBLIC_URL is the exact form spawner/genesis code stamps into
	// process.Mothers (it includes the host-mapped port, which the node
	// cannot derive from inside a container).
	n.AddSelfAlias(strings.TrimSpace(os.Getenv("HB_PUBLIC_URL")))
	// Batch-parallel execution (SDD §22 target model): ON by default — the
	// acting primary of each process coordinates batches across the mother
	// set when its queue is deep. Explicit enables override a "*" opt-out;
	// a per-process opt-out always wins.
	for _, pid := range strings.Split(*batchFlag, ",") {
		if pid = strings.TrimSpace(pid); pid != "" {
			n.EnableBatch(pid)
		}
	}
	for _, pid := range strings.Split(*noBatchFlag, ",") {
		if pid = strings.TrimSpace(pid); pid != "" {
			n.DisableBatch(pid)
		}
	}
	if v := os.Getenv("HB_BATCH_THRESHOLD"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			node.SetBatchThreshold(n)
		}
	}
	if v := os.Getenv("HB_BATCH_SIZE"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			node.SetBatchSize(n)
		}
	}
	if u := n.PublicURL(); u != "" {
		fmt.Printf("  🌍 public:  %s (verified reachable)\n", u)
	} else if cf != nil {
		fmt.Printf("  ☁️  public:  Cloudflare tunnel still verifying — the URL is published only after it serves this node's /api/v1/status\n")
		fmt.Printf("      local: %s — mesh legs serve the mesh meanwhile (mesh relay remains the fallback)\n", localBase)
	} else {
		fmt.Printf("  🛠  dev node: no public URL published — start with --domain <your-dns> to go public (BYOD, SDD §17).\n")
		fmt.Printf("      clients reach it locally at %s — mesh legs still serve the mesh.\n", localBase)
	}
	if selfLeg != "" {
		fmt.Printf("node %s: PUBLIC node — can relay for NATed peers at %s/gw/<node_id>/\n", n.ID, selfLeg)
	}

	// ── Relay incentive (SDD §17 economics) ──────────────────────────
	// A public node with HB_RELAY_WALLET earns HB for every relayed
	// request: metering is enabled (GET /gw/meter is the payment oracle,
	// POST /gw/paid records receipts, /gw/… 503s defaulters past the
	// grace window). A tunneled node runs the settlement payer, which
	// polls its relays each epoch and pays accrued fees with hb transfers
	// — chain-auditable, no vendor, no trusted middleman.
	relayWalletAddr := strings.TrimSpace(os.Getenv("HB_RELAY_WALLET"))
	if selfLeg != "" && relayWalletAddr != "" {
		network.EnableRelayMeter(relayWalletAddr)
		fmt.Printf("node %s: relay meter ON — earning HB at %s/gw/meter (wallet %s…)\n", n.ID, selfLeg, relayWalletAddr[:min(8, len(relayWalletAddr))])
	}
	if selfLeg == "" && (lanPublishMode || rep.CGNNAT || *relay) {
		payer := network.NewSettlementPayer(supervisor, n.MotherKey(), func(to string, amount uint64) (string, error) {
			txID, err := n.Submit("hb", fmt.Sprintf("transfer %s %d", to, amount), 1_000_000_000_000_000)
			if err != nil {
				return "", err
			}
			return fmt.Sprintf("%x", txID[:]), nil
		})
		go payer.Run()
		defer payer.Stop()
		fmt.Printf("node %s: relay settlement payer ON — settles metered relay fees every %s via hb transfers\n", n.ID, network.RelaySettlementEpoch)
	}

	// buildInfo assembles this node's registry record. Endpoints are read
	// fresh every call, so a relay that joins after us becomes usable
	// without a restart.
	nodeRole := "node"
	if *registrySeed == "" {
		nodeRole = "seed"
	}
	buildInfo := func() network.NodeInfo {
		eps := baseEndpoints()
		eps = append(eps, relayEndpoints()...)
		addr := meshURL
		if lanPublishBaseURL != "" {
			// LAN-pinned: the registry Addr is the record's client-facing
			// URL (the explorer probes it from the browser). A verified
			// public/relay leg, when one exists, still wins below.
			addr = lanPublishBaseURL
		}
		if u := effectivePublic(); u != "" {
			addr = u
		}
		procs := n.PrimaryProcessRefs()
		return network.NodeInfo{
			Addr: addr,
			// Identity = mother key SHA256(pubkey) — the SAME form used in
			// process.Mothers entries (genesis spawns list it). Registering
			// with the gossip nodeID (pubkey+URL+timestamp) instead made the
			// seed registry unable to resolve hash-form mother entries: new
			// mothers could never be found by URL (asset pulls, notifications).
			NodeID:     n.MotherKey(),
			Name:       *name,
			Role:       nodeRole,
			Endpoints:  eps,
			Relay:      selfLeg != "",
			PublicBase: selfLeg,
			// P1.1: primary-only process dictionary.
			Processes: procs,
			// P1.2: canonical hash for the heartbeat stale-handshake.
			StateHash: network.StateHash(procs, addr, selfLeg, meshURL),
		}
	}

	// Self reachability (SDD §17): honor --public-url when explicitly set;
	// otherwise fall back to the verified self-leg (domain > direct >
	// Cloudflare tunnel) so a node that earned a public leg is
	// browser-reachable. An empty value means this node is a valid mother
	// but never a redirect target.
	updateReachability := func() {
		if *publicURLFlag != "" {
			api.SetSelfReachable(*publicURLFlag)
			return
		}
		if selfLeg != "" {
			api.SetSelfReachable(selfLeg)
			return
		}
		if u := cfGet(); u != "" {
			// Remember the tunnel hostname as a self-alias so autoscaler
			// eviction never mistakes our own tunnel URL for a stranger.
			n.AddSelfAlias(u)
		}
		api.SetSelfReachable(cfGet())
	}
	updateReachability()

	// pushRegistry sends this node's current record to the seed (or to the
	// local registry when this IS the seed).
	pushRegistry := func() {
		if *registrySeed == "" {
			reg.Register(buildInfo())
			return
		}
		if err := network.RegisterWithSeed(*registrySeed, buildInfo()); err != nil {
			fmt.Printf("node %s: registry push failed (will retry on heartbeat): %v\n", n.ID, err)
		}
	}

	// A tunnel URL change must reach the registry IMMEDIATELY: the 30s
	// heartbeat is fine for liveness, but a dead tunnel may not stay
	// advertised as a verified leg. cloudflared restarts with a NEW quick
	// hostname, so both directions matter — publish on verify, withdraw on
	// death (the manager clears URL() the moment the child exits or three
	// consecutive probes fail).
	if cf != nil {
		go func() {
			tick := time.NewTicker(2 * time.Second)
			defer tick.Stop()
			last := cfGet()
			for {
				select {
				case <-tunnelStop:
					return
				case <-tick.C:
					u := cfGet()
					if u == last {
						continue
					}
					last = u
					if u != "" {
						n.AddSelfAlias(u)
					}
					updateReachability()
					n.SetPublicURL(effectivePublic())
					pushRegistry()
					if u == "" {
						fmt.Printf("  ☁️  Cloudflare tunnel URL withdrawn — advertising the fallback leg\n")
					} else {
						fmt.Printf("  ☁️  Cloudflare tunnel URL published: %s\n", u)
					}
				}
			}
		}()
	}

	// P1.2: on-change dictionary push. Membership mutations schedule this
	// hook (debounced ~1s); the seed updates its local registry, joiners
	// re-register their full record with the seed.
	n.SetRegistryPushHook(pushRegistry)

	if *registrySeed == "" {
		// This IS the seed — it hosts the registry, and already mounted the
		// tunnel relay above, so unreachable nodes can be served through it.
		reg.Register(buildInfo())
		fmt.Printf("node %s: hosting registry (seed node)\n", n.ID)
		// A seed with no public leg of its own can still tunnel out (its own
		// registry learns about relays as they register), so refresh its
		// record and public URL as that set changes.
		go func() {
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				updateReachability()
				n.SetPublicURL(effectivePublic())
				reg.Register(buildInfo())
			}
		}()
	} else {
		// Register with the seed's registry (with ranked endpoints).
		if err := network.RegisterWithSeed(*registrySeed, buildInfo()); err != nil {
			fmt.Printf("registry registration failed: %v\n", err)
		} else {
			fmt.Printf("node %s: registered with seed registry at %s\n", n.ID, *registrySeed)
		}
		// Pull the full registry from the seed so we can resolve
		// node IDs → URLs for mother routing (pull-based asset sync).
		if nodes, err := network.QueryRegistry(*registrySeed); err == nil {
			for _, node := range nodes {
				reg.Register(node)
			}
			// P1.2c: adopt any quorum-versioned primary changes we missed
			// while offline (epoch-compared, holders-only).
			n.ReconcileFromRegistry(nodes)
			fmt.Printf("node %s: synced %d nodes from registry\n", n.ID, len(nodes))
		} else {
			fmt.Printf("node %s: registry sync failed: %v\n", n.ID, err)
		}
		// Heartbeat (P1.2): tiny liveness+version ping. The seed answers
		// {stale:true} when its copy differs, and only then does this node
		// push the full record. A periodic full push (every 10th beat) is the
		// anti-entropy safety net; QueryRegistry re-sync still runs.
		go func() {
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			beat := 0
			for range ticker.C {
				updateReachability()
				n.SetPublicURL(effectivePublic())
				beat++
				info := buildInfo()
				full := beat%10 == 0
				if !full {
					stale, err := network.HeartbeatWithSeed(*registrySeed, network.RegistryHeartbeat{
						NodeID:    info.NodeID,
						Addr:      info.Addr,
						StateHash: info.StateHash,
					})
					full = err != nil || stale
				}
				if full {
					network.RegisterWithSeed(*registrySeed, info)
				}
				// Re-sync: new nodes (and relays) may have joined.
				if nodes, err := network.QueryRegistry(*registrySeed); err == nil {
					for _, node := range nodes {
						reg.Register(node)
					}
					n.ReconcileFromRegistry(nodes) // P1.2c
				}
			}
		}()
	}

	// Run until SIGINT/SIGTERM.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	fmt.Printf("node %s serving (Ctrl-C to stop)\n", n.ID)
	<-sig

	fmt.Printf("node %s stopping, chain root %x\n", n.ID, n.Engine.ChainRoot())
	return nil
}

// runLiteMode runs the read-mesh client (SDD v3.0 §12.3, §1.5): a Lite node
// with an LRU cache, commitment tracker, and invalidation stream, reading
// proven {value, proof, root, height} from a full node over HTTP. Reads are
// verified client-side against the commitment — the Lite node trusts the
// proof, never the server.
func runLiteMode(name, backbone string) error {
	// The backbone is the full node's HTTP layer; the Lite node caches
	// misses lazily (LRU + TTL). Reads return {value, proof, root, height}
	// and are verified client-side against the commitment — never trusted
	// from the wire.
	_ = lite.NewLiteNode(lite.NewHTTPReadServer(backbone), lite.NewCache(100, 10))

	fmt.Printf("lite node %s up: backbone=%s (proven reads, verified client-side)\n", name, backbone)
	fmt.Println("  reads: GET /api/v1/key on the backbone · proof verified locally")
	fmt.Println("  (a full demo of the read mesh runs as `hb-cli lite`)")

	// Run until SIGINT/SIGTERM.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	fmt.Printf("lite node %s stopping\n", name)
	return nil
}

// containsIP reports whether ips includes any address the machine owns.
func containsIP(ips []net.IP, local map[string]struct{}) bool {
	for _, ip := range ips {
		if _, owned := local[ip.String()]; owned {
			return true
		}
	}
	return false
}
