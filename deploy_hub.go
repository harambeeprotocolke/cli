// Command hb deploy deploys a Next.js/Vite app to harambee (HarambeeHub).
// It builds the app, bundles static assets, deploys them to the Data Layer,
// registers the SSR renderer process, and sets up HNS.
//
// Usage:
//
//	hb deploy ./my-next-app --name myapp
//	hb deploy ./my-vite-app --name myapp --port 8080
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/harambeeprotocolke/core/access"
	"github.com/harambeeprotocolke/core/config"
	"github.com/harambeeprotocolke/core/crypto/hash"
	"github.com/harambeeprotocolke/core/crypto/keys"
	"github.com/harambeeprotocolke/core/network"
	"github.com/harambeeprotocolke/core/node"
	"github.com/harambeeprotocolke/core/scp"
	"github.com/harambeeprotocolke/core/types"
)

// cmdDeploy deploys a Next.js/Vite app to harambee as a serverless application
// with full SSR support. The flow:
//
//  1. Detect project type (Next.js, Vite, or static)
//  2. Build the project (if needed)
//  3. Bundle static assets to Data Layer
//  4. Register SSR renderer process with compiled JS
//  5. Deploy app manifest into the app's own process (manifest key)
//  6. Register HNS name via "hns" registry
func cmdDeployHub(args []string) error {
	fs := flag.NewFlagSet("deploy", flag.ExitOnError)
	name := fs.String("name", "", "app name (used for HNS domain: <name>.hb)")
	nodeURL := fs.String("node", "", "existing mesh node URL to deploy to (e.g. https://127.0.0.1:18080)")
	host := fs.String("host", "0.0.0.0", "bind address")
	peers := fs.String("peers", "", "comma-separated bootstrap peer URLs for mesh joining (e.g. https://127.0.0.1:40100,https://127.0.0.1:40101)")
	domain := fs.String("domain", "", "gateway domain for wildcard DNS (e.g. harambeenet.duckdns.org)")
	// BYOD pivot: standalone hubs are LOCAL dev tools. Public nodes run
	// `hb node --domain <dns>` (strict gate) and apps deploy with --node.
	dev := fs.Bool("dev", false, "required for standalone mode: run a local dev hub (no public URL — standalone hubs are local tools; use `hb node --domain ...` + `hb deploy --node` for public deploys)")
	_ = fs.String("public-url", "", "override public URL for gateway registration")
	fee := fs.Uint64("fee", 5_000_000_000_000_000, "fee per transaction in mHB (default: base fee = 0.005 HB)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// TLS policy: skip verification ONLY in explicit dev mode.
	network.SetTLSInsecure(*dev)

	if *name == "" {
		return fmt.Errorf("--name is required (the app name, e.g. --name myapp)")
	}

	// Strict BYOD rule (matches `hb node`): a standalone hub spawns its own
	// node with a self-signed cert and no public leg — a local dev tool.
	// Public deployments run `hb node --domain <dns>` and deploy with --node.
	if *nodeURL == "" && !*dev {
		return fmt.Errorf(`standalone mode starts a LOCAL dev hub (no public URL) — pass --dev to confirm.
  for public deploys: hb node --name n1 --domain <your-dns>   (BYOD, Let's Encrypt automatic)
                      hb deploy --name myapp --node https://<node>/`)
	}

	// The app directory is the remaining non-flag argument
	appDir := fs.Arg(0)
	if appDir == "" {
		appDir = "."
	}

	// Resolve absolute path
	absDir, err := filepath.Abs(appDir)
	if err != nil {
		return fmt.Errorf("resolving app directory: %w", err)
	}

	fmt.Printf("HarambeeHub — Deploying %q\n", *name)
	fmt.Printf("  source:   %s\n", absDir)

	// Ensure the HNS name carries the .hb suffix so the gateway serves it
	// at /hb/<name>.hb/ (SDD §21). Names without the suffix are normalized
	// by appending .hb; names that already have it are left as-is.
	hnsName := *name
	if !strings.HasSuffix(hnsName, ".hb") {
		hnsName += ".hb"
	}

	// Step 1: Detect project type
	projectType, err := detectProjectType(absDir)
	if err != nil {
		return fmt.Errorf("detecting project type: %w", err)
	}
	fmt.Printf("  type:     %s\n", projectType)

	// Step 2: Build the project
	buildDir, err := buildProject(absDir, projectType)
	if err != nil {
		return fmt.Errorf("building project: %w", err)
	}
	fmt.Printf("  build:    %s\n", buildDir)

	// Step 3: Bundle assets and SSR code
	assets, assetHashes, ssrComponents, err := bundleApp(buildDir, projectType)
	if err != nil {
		return fmt.Errorf("bundling app: %w", err)
	}
	fmt.Printf("  assets:   %d files\n", len(assets))

	// Step 4: Deploy
	if *nodeURL != "" {
		// Deploy to an existing mesh node via HTTP
		return deployToNode(*nodeURL, *name, *domain, *fee, assets, assetHashes, ssrComponents)
	}

	// Standalone mode: start a new node and deploy
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	kp, err := keys.Generate(nil)
	if err != nil {
		return err
	}

	opts := node.Options{Addr: *host + ":0"}
	if *peers != "" {
		opts.Peers = strings.Split(*peers, ",")
		for i, p := range opts.Peers {
			opts.Peers[i] = strings.TrimSpace(p)
		}
	}
	n, err := node.New("deployer", kp, opts)
	if err != nil {
		return err
	}
	defer n.Close()

	// Register VMs. The name registry is NOT registered here: it runs as an
	// embedded wasm artifact that node.New already serves, and its genesis
	// spawn names the artifact's hash.
	n.Engine.RegisterVM(types.ModuleFormatKV, scp.NewKVProcess())
	n.Engine.RegisterVM(types.ModuleFormatRegistry, scp.NewRegistryProcess())

	// The app process's mother is this node. The node's cryptographic ID
	// for mother-matching is SHA256(pubkey), which differs from n.NodeID()
	// (that includes URL + timestamp for gossip routing). We must set the
	// API's self-nodeID to the mother key so serveName recognizes us as
	// a mother for our deployed processes.
	standaloneNodeID := fmt.Sprintf("%x", kp.Address())

	api := access.NewAPI(n, access.NewSessionStore(0))
	api.Register(n.RegisterHandler)

	// Mount the gateway/HNS handler and configure reachability so
	// /hb/<name>.hb/ URLs resolve and serve app processes.
	access.NewGatewayAPI(n).Register(n.RegisterHandler)
	mountNodeAPI(n) // explorer needs /api/v1/stats, /api/v1/status, etc.
	MountAppCatalog(n)    // live app catalog: GET /api/v1/apps (playstore source of truth)
	MountMeshHealth(n)    // readiness probe: GET /api/v1/mesh/health (503 until core state is replicated)

	// Node registry (same as node_cmd): standalone hubs expose
	// /registry/nodes so peers, the explorer, and HNS routing can see this
	// node's identity (nodeID) and its public URL. Without this mount,
	// /registry/nodes 404s and mesh peers can't discover us.
	reg := network.NewNodeRegistry()
	network.MountRegistryAPI(n.RegisterHandler, reg, func(info network.NodeInfo) {
		// Joiners that register become gossip peers of ours (same wiring as
		// the node command): post-genesis commits must reach every node.
		n.AddPeer(info.Addr)
	})
	n.SetMeshRegistry(reg.GetNodes) // auto-scaler candidate pool

	// Node URL resolver: node ID → best WORKING endpoint (mesh legs OK).
	resolveURL := func(nodeID string) string {
		if u := reg.BestEndpoint(nodeID); u != "" {
			return u
		}
		if info, ok := reg.GetByNodeID(nodeID); ok {
			addr := info.Addr
			if addr != "" && !strings.HasPrefix(addr, "http://") && !strings.HasPrefix(addr, "https://") {
				addr = "https://" + addr
			}
			return addr
		}
		return ""
	}
	api.SetNodeURLResolver(resolveURL)
	n.ResolveNodeURL = resolveURL

	// Reachable-URL resolver: node ID → best EXTERNALLY reachable endpoint,
	// skipping non-public nodes (browser redirect targets only).
	resolveReachableURL := func(nodeID string) string {
		if info, ok := reg.ResolvableNode(nodeID); ok {
			if info.Reachable {
				return info.ReachableBase
			}
		}
		return ""
	}
	api.SetReachableURLResolver(resolveReachableURL)
	n.ResolveReachableURL = resolveReachableURL

	api.SetSelfNodeID(standaloneNodeID)
	// The gossip nodeID (pubkey+URL+timestamp) is a second identity form:
	// remote deploys (deployToNode) reference this node by the status
	// endpoint's nodeID, so mother-matching must accept both.
	api.AddSelfID(n.NodeID())
	api.SetSelfAddr(n.Address())
	api.SetSelfReachable(n.Address()) // standalone node is its own reachable holder (Address already carries the scheme)
	api.SetNameLookup(func(name string) (string, []string, string, bool) {
		entry, ok := n.LookupName(name)
		if !ok {
			return "", nil, "", false
		}
		return entry.ProcessID, entry.Mothers, entry.StateHash, true
	})

	// peerMotherIDs collects the mother keys (registry NodeIDs) of mesh
	// peers, so app deploys can list EVERY hub as a mother (motherTarget).
	var peerMotherIDs []string

	// Core infrastructure (hns, gateway, hb token) is a GENESIS fact now
	// (I-GEN-2): every node's chain carries the spawn logs, so a hub never
	// spawns them locally — it syncs or rebuilds them from the ledger like
	// any other node.
	if len(opts.Peers) == 0 {
		// Standalone hub: core processes exist via node boot (EnsureCoreGenesis).
	} else {
		fmt.Println("  mesh:     connecting to peers for shared HNS + payments")

		// ── Join-sync (master.md §8.3): a joining hub pulls the seed's full
		// committed chain BEFORE deploying anything, so hns/payments and all
		// previously deployed app processes become mothers here too.
		fmt.Println("  sync:     pulling peer chain (processes become mothers here)")
		syncedAny := false
		for _, peer := range opts.Peers {
			peerURL := peer
			if peerURL != "" && !strings.HasPrefix(peerURL, "http://") && !strings.HasPrefix(peerURL, "https://") {
				peerURL = "https://" + peerURL
			}
			if err := n.SyncFrom(ctx, peerURL); err != nil {
				fmt.Printf("  ⚠️ sync from %s: %v\n", peerURL, err)
				continue
			}
			syncedAny = true
			fmt.Printf("  ✓ synced:  chain imported from %s\n", peerURL)
			break
		}
		if !syncedAny {
			fmt.Println("  ⚠️ could not sync from any peer — deploying on a divergent chain!")
		}

		// After syncing, core processes come from the chain (I-GEN-2). If a
		// peer chain predates core genesis and lacks them, fall back to a
		// local spawn so routing still works (ErrSpawnConflict tolerated).
		for _, id := range []string{"hns", "gateway"} {
			if _, exists := n.Engine.GetProcess(id); !exists {
				if err := n.SpawnProcess(id, 0); err != nil {
					fmt.Printf("  ⚠️ spawn %s after sync: %v\n", id, err)
				}
			}
		}

		// ── Registry exchange: import every peer registry entry so node-ID
		// → URL resolution works mesh-wide and /registry/nodes shows all
		// hubs (nodeID + public URL).
		for _, peer := range opts.Peers {
			peerURL := peer
			if peerURL != "" && !strings.HasPrefix(peerURL, "http://") && !strings.HasPrefix(peerURL, "https://") {
				peerURL = "https://" + peerURL
			}
			if nodes, err := network.QueryRegistry(peerURL); err == nil {
				for _, ni := range nodes {
					reg.Register(ni)
					if ni.NodeID != "" && ni.Addr != "" {
						n.StoreNodeIDMapping(ni.NodeID, ni.Addr)
						peerMotherIDs = append(peerMotherIDs, ni.NodeID)
					}
				}
				fmt.Printf("  ✓ registry: imported %d node(s) from %s\n", len(nodes), peerURL)
			}
		}
	}

	// The app process is spawned AFTER registry registration
	// (see below) so mesh peers can resolve this hub's mother ID when the
	// spawn notify lands.
	n.Start(ctx)

	// Enable HTTPS (TLS always-on, matching node command behavior).
	// Standalone mode uses a short-lived self-signed cert.
	certDir := filepath.Join(config.UserHomeDir(), ".cache", "harambee", "certs")
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		fmt.Printf("  ⚠️ TLS cert dir: %v\n", err)
	}
	certFile := filepath.Join(certDir, "gateway.crt")
	keyFile := filepath.Join(certDir, "gateway.key")
	if err := generateGatewayCert(certFile, keyFile); err != nil {
		fmt.Printf("  ⚠️ TLS cert: %v\n", err)
	}
	if err := n.UpgradeTLS(certFile, keyFile); err != nil {
		fmt.Printf("  ⚠️ TLS upgrade: %v\n", err)
	}

	// Standalone hubs are local dev tools (BYOD): no tunnel, no public leg.
	// The registry records the hub as mesh-only so it is never a browser
	// redirect target.
	// Register self in the registry: identity = standaloneNodeID (the
	// mother key used in process.Mothers — stable across restarts, unlike
	// the gossip nodeID which mixes in a timestamp).
	hubInfo := network.NodeInfo{
		Addr:          n.Address(),
		NodeID:        standaloneNodeID,
		Name:          *name + "-hub",
		Role:          "seed",
		Online:        true,
		Reachable:     false,
		ReachableBase: "",
		ReachableKind: "none",
	}
	reg.Register(hubInfo)
	// Register the GOSSIP nodeID as a second registry entry pointing at the
	// same node: remote deploys (deployToNode) write the status endpoint's
	// gossip nodeID into process.Mothers, so peers resolving a mother by its
	// gossip ID must find this node's URL. Without this, pull-based asset
	// sync fails with "no peer held asset".
	gossipInfo := hubInfo
	gossipInfo.NodeID = n.NodeID()
	reg.Register(gossipInfo)
	n.StoreNodeIDMapping(n.NodeID(), n.Address())
	n.StoreNodeIDMapping(standaloneNodeID, n.Address())
	if gossipID := n.NodeID(); gossipID != standaloneNodeID {
		n.StoreNodeIDMapping(gossipID, n.Address())
	}
	// Joining peers announce themselves to the seed's registry so the mesh
	// can see every node's ID and public URL (peer discovery).
	for _, peer := range opts.Peers {
		peerURL := peer
		if peerURL != "" && !strings.HasPrefix(peerURL, "http://") && !strings.HasPrefix(peerURL, "https://") {
			peerURL = "https://" + peerURL
		}
		if err := network.RegisterWithSeed(peerURL, hubInfo); err != nil {
			fmt.Printf("  ⚠️ registry announce to %s: %v\n", peerURL, err)
		}
	}

	// ── Spawn the app as its own SCP process (app-as-process model) ──
	// Process ID = SHA256(name + nodeID + owner_address): three inputs
	// guarantee globally unique 32-byte IDs (no collisions, ever).
	// Mothers: this hub FIRST (primary), then every mesh peer — so the
	// process is replicated across all hubs. MotherTarget = number of mothers,
	// min 3 per protocol floors.
	ownerAddr := fmt.Sprintf("%x", kp.Address())
	h2 := sha256.Sum256([]byte(*name + standaloneNodeID + ownerAddr))
	appProcessID := hex.EncodeToString(h2[:])

	// Check if process already exists (same name + same node + same owner).
	if _, exists := n.Engine.GetProcess(appProcessID); exists {
		return fmt.Errorf("process ID %s already exists\n\tThis means '%s' was already deployed by this owner.\n\tChoose a different name or use a different wallet.", appProcessID[:16], *name)
	}

	mothers := []string{standaloneNodeID}
	for _, pm := range peerMotherIDs {
		if pm != standaloneNodeID {
			mothers = append(mothers, pm)
		}
	}
	motherTarget := uint8(len(mothers))
	if motherTarget < 3 {
		motherTarget = 3
	}

	appProc := &types.Process{
		ID:           appProcessID,
		Name:         *name,
		ModuleFormat: types.ModuleFormatAppProcess,
		Owner:        kp.Address(),
		Mothers:      mothers, // every hub in the mesh is a mother (motherTarget)
		Children:     0,
		StorageTerm:  types.TermStandard,
		MotherTarget: motherTarget,
	}
	fmt.Printf("  mothers:  %d hub(s)\n", len(mothers))
	if _, err := n.DeployProcess(appProc, nil); err != nil {
		return err
	}

	nonce := uint64(100)

	// Step 5: Upload assets to Data Layer, then store hash refs in process state
	fmt.Println("\n  Uploading assets to Data Layer...")
	for path, data := range assets {
		// Store in Data Layer
		h, err := n.StoreAsset(data)
		if err != nil {
			return fmt.Errorf("store asset %s: %w", path, err)
		}
		hexHash := fmt.Sprintf("%x", h)

		// Determine content type
		ct := "application/octet-stream"
		switch {
		case strings.HasSuffix(path, ".html"):
			ct = "text/html"
		case strings.HasSuffix(path, ".js"):
			ct = "application/javascript"
		case strings.HasSuffix(path, ".css"):
			ct = "text/css"
		}

		// Store hash reference in process state
		msg := types.Message{
			ProcessID:    appProcessID,
			From:         kp.Address(),
			Action:       "appprocess",
			Data:         []byte("upload-asset " + path + " " + hexHash + " " + ct),
			Nonce:        nonce,
			Timestamp:    types.Now(),
			SenderPubKey: kp.PublicKeyBytes(),
			DeclaredKeys: []string{"asset:" + path},
		}
		msg.ID = types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
		sig, err := kp.Sign(msg.MessageBodyBytes())
		if err != nil {
			return err
		}
		msg.Signature = sig
		if ok, err := n.SubmitMessage(msg, *fee); err != nil || !ok {
			return fmt.Errorf("upload asset %s: %v", path, err)
		}
		nonce++
		fmt.Printf("    ✓ %s (hash: %s)\n", path, hexHash[:16])
	}

	// Register SSR components
	fmt.Println("\n  Registering SSR components...")
	for path, jsCode := range ssrComponents {
		msg := types.Message{
			ProcessID:    "ssr-" + *name,
			From:         kp.Address(),
			Action:       "ssr",
			Data:         []byte("set-component " + path + " " + jsCode),
			Nonce:        nonce,
			Timestamp:    types.Now(),
			SenderPubKey: kp.PublicKeyBytes(),
			DeclaredKeys: []string{"component:" + path},
		}
		msg.ID = types.NewMessageIDFull(msg.From, msg.ProcessID, msg.Action, msg.Data, msg.Nonce, msg.Priority, msg.USSD, nil, msg.DeclaredKeys, msg.Children)
		sig, err := kp.Sign(msg.MessageBodyBytes())
		if err != nil {
			return err
		}
		msg.Signature = sig
		if ok, err := n.SubmitMessage(msg, *fee); err != nil || !ok {
			return fmt.Errorf("registering component %s: %v", path, err)
		}
		nonce++
		fmt.Printf("    ✓ %s\n", path)
	}

	// Step 6: Deploy app manifest as app process state
	fmt.Println("\n  Deploying app manifest...")
	manifest := buildManifest(*name, assets, assetHashes, ssrComponents)
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		return err
	}

	appMsg := types.Message{
		ProcessID:    appProcessID,
		From:         kp.Address(),
		Action:       "appprocess",
		Data:         []byte("deploy-manifest " + string(manifestRaw)),
		Nonce:        nonce,
		Timestamp:    types.Now(),
		SenderPubKey: kp.PublicKeyBytes(),
		DeclaredKeys: []string{"manifest"},
	}
	appMsg.ID = types.NewMessageIDFull(appMsg.From, appMsg.ProcessID, appMsg.Action, appMsg.Data, appMsg.Nonce, appMsg.Priority, appMsg.USSD, nil, appMsg.DeclaredKeys, appMsg.Children)
	appSig, err := kp.Sign(appMsg.MessageBodyBytes())
	if err != nil {
		return err
	}
	appMsg.Signature = appSig
	if ok, err := n.SubmitMessage(appMsg, *fee); err != nil || !ok {
		return fmt.Errorf("deploying manifest: %v", err)
	}
	nonce++

	// Step 7: Register HNS name (hnsName already has .hb suffix from above)
	fmt.Printf("\n  Registering %s...\n", hnsName)
	hnsMsg := types.Message{
		ProcessID:    "hns",
		From:         kp.Address(),
		Action:       "hns",
		Data:         []byte("register " + hnsName),
		Nonce:        nonce,
		Priority:     types.PriorityLow,
		Timestamp:    types.Now(),
		SenderPubKey: kp.PublicKeyBytes(),
		DeclaredKeys: node.HNSDeclaredKeys("register " + hnsName),
	}
	hnsMsg.ID = types.NewMessageIDFull(hnsMsg.From, hnsMsg.ProcessID, hnsMsg.Action, hnsMsg.Data, hnsMsg.Nonce, hnsMsg.Priority, hnsMsg.USSD, nil, hnsMsg.DeclaredKeys, hnsMsg.Children)
	hnsSig, err := kp.Sign(hnsMsg.MessageBodyBytes())
	if err != nil {
		return err
	}
	hnsMsg.Signature = hnsSig
	if ok, err := n.SubmitMessage(hnsMsg, *fee); err != nil || !ok {
		return fmt.Errorf("registering name: %v", err)
	}
	nonce++

	// Set name target → process:<app-process-id> (not the old "apps" registry)
	targetMsg := types.Message{
		ProcessID:    "hns",
		From:         kp.Address(),
		Action:       "hns",
		Data:         []byte("settarget " + hnsName + " process:" + appProcessID),
		Nonce:        nonce,
		Priority:     types.PriorityLow,
		Timestamp:    types.Now(),
		SenderPubKey: kp.PublicKeyBytes(),
		DeclaredKeys: node.HNSDeclaredKeys("settarget " + hnsName + " process:" + appProcessID),
	}
	targetMsg.ID = types.NewMessageIDFull(targetMsg.From, targetMsg.ProcessID, targetMsg.Action, targetMsg.Data, targetMsg.Nonce, targetMsg.Priority, targetMsg.USSD, nil, targetMsg.DeclaredKeys, targetMsg.Children)
	targetSig, err := kp.Sign(targetMsg.MessageBodyBytes())
	if err != nil {
		return err
	}
	targetMsg.Signature = targetSig
	if ok, err := n.SubmitMessage(targetMsg, *fee); err != nil || !ok {
		return fmt.Errorf("setting name target: %v", err)
	}

	// Wait for the HNS register + settarget commits (the SCP round-trips
	// are async; poll the HNS state for the name → target binding).
	hnsNameLower := strings.ToLower(hnsName)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := n.State("hns"); ok {
			if raw, exists := st["n:"+hnsNameLower]; exists {
				var rec types.NameRecord
				if json.Unmarshal(raw, &rec) == nil && rec.Target == "process:"+appProcessID {
					break
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Register this node as a HNS gateway so other nodes can route
	// /hb/<name>/ requests to us (decentralized gateway discovery).
	// Standalone hubs are local: advertise the local node address.
	gatewayURL := n.Address() // already includes https:// prefix
	gatewayMsg := types.Message{
		ProcessID:    "hns",
		From:         kp.Address(),
		Action:       "hns",
		Data:         []byte("register_gateway " + gatewayURL),
		Nonce:        nonce,
		Priority:     types.PriorityLow,
		Timestamp:    types.Now(),
		SenderPubKey: kp.PublicKeyBytes(),
		DeclaredKeys: []string{"g:" + gatewayURL},
	}
	gatewayMsg.ID = types.NewMessageIDFull(gatewayMsg.From, gatewayMsg.ProcessID, gatewayMsg.Action, gatewayMsg.Data, gatewayMsg.Nonce, gatewayMsg.Priority, gatewayMsg.USSD, nil, gatewayMsg.DeclaredKeys, gatewayMsg.Children)
	gwSig, err := kp.Sign(gatewayMsg.MessageBodyBytes())
	if err != nil {
		fmt.Printf("  ⚠️ Sign gateway registration: %v\n", err)
	} else {
		gatewayMsg.Signature = gwSig
		if ok, err := n.SubmitMessage(gatewayMsg, *fee); err != nil || !ok {
			fmt.Printf("  ⚠️ Submit gateway registration: %v\n", err)
		} else {
			// Wait for the gateway to be committed in HNS state.
			gwKey := "g:" + gatewayURL
			gwDeadline := time.Now().Add(10 * time.Second)
			for time.Now().Before(gwDeadline) {
				if st, ok := n.State("hns"); ok {
					if _, exists := st[gwKey]; exists {
						break
					}
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
	}
	nonce++
	fmt.Printf("\n✅ HarambeeHub deployed!\n")
	// Print the app's URL: the node reports its VERIFIED public URL
	// (only a leg that passed the startup self-test probe, SDD §17). When
	// the node has no verified public leg, stats.publicUrl is empty and we
	// honestly report the local URL used for the deploy instead — never a
	// broken STUN-guessed public one.
	// Print the app's URL: the node reports its VERIFIED public URL.
	publicBase := "https://" + n.ListenerAddr()
	statsClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	if resp, err := statsClient.Get(publicBase + "/api/v1/stats"); err == nil {
		var st struct {
			PublicURL string `json:"publicUrl"`
		}
		if json.NewDecoder(resp.Body).Decode(&st) == nil && st.PublicURL != "" {
			publicBase = st.PublicURL
		}
		resp.Body.Close()
	}
	// HNS names use the .hb suffix (SDD §21): served at /hb/<name>.hb/
	// Standalone hubs are local dev tools: report the local URL honestly.
	fmt.Printf("  app:     https://%s/hb/%s/   (local dev hub)\n", n.ListenerAddr(), hnsName)
	fmt.Printf("\nPress Ctrl+C to stop.\n")

	// Wait for context cancellation.
	<-ctx.Done()
	fmt.Println("\nStopped.")
	return nil
}

// detectProjectType identifies the project framework.
func detectProjectType(dir string) (string, error) {
	// Check for Next.js
	if _, err := os.Stat(filepath.Join(dir, "next.config.js")); err == nil {
		return "nextjs", nil
	}
	if _, err := os.Stat(filepath.Join(dir, "next.config.mjs")); err == nil {
		return "nextjs", nil
	}
	if _, err := os.Stat(filepath.Join(dir, "next.config.ts")); err == nil {
		return "nextjs", nil
	}

	// Check for Vite
	if _, err := os.Stat(filepath.Join(dir, "vite.config.js")); err == nil {
		return "vite", nil
	}
	if _, err := os.Stat(filepath.Join(dir, "vite.config.ts")); err == nil {
		return "vite", nil
	}

	// Check for package.json with build script
	if _, err := os.Stat(filepath.Join(dir, "package.json")); err == nil {
		return "node", nil
	}

	// Static site
	return "static", nil
}

// buildProject runs the build command for the detected framework.
func buildProject(dir, projectType string) (string, error) {
	buildDir := filepath.Join(dir, "dist")

	switch projectType {
	case "nextjs":
		// Next.js: use `next build` then `next export` or `output: 'export'`
		buildDir = filepath.Join(dir, "out")
		cmd := npmCommand("npx", "next", "build")
		cmd.Dir = dir
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("next build: %w", err)
		}
		// Next.js with output: 'export' puts files in 'out'

	case "vite":
		cmd := npmCommand("npm", "run", "build")
		cmd.Dir = dir
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("vite build: %w", err)
		}

	case "node":
		cmd := npmCommand("npm", "run", "build")
		cmd.Dir = dir
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("npm build: %w", err)
		}

	case "static":
		// No build needed — use the directory as-is
		return dir, nil
	}

	if _, err := os.Stat(buildDir); err != nil {
		return "", fmt.Errorf("build output not found at %s", buildDir)
	}

	return buildDir, nil
}

// bundleApp reads the build output and returns static assets and SSR components.
// Assets are keyed by path → data, and hashes are computed via BLAKE3.
func bundleApp(buildDir, projectType string) (assets map[string][]byte, hashes map[string]string, ssrComponents map[string]string, err error) {
	assets = make(map[string][]byte)
	hashes = make(map[string]string)
	ssrComponents = make(map[string]string)

	err = filepath.Walk(buildDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}

		relPath, err := filepath.Rel(buildDir, path)
		if err != nil {
			return err
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		// SSR components: JS files in server/ or ssr/ directories
		if strings.HasSuffix(relPath, ".js") && (strings.Contains(relPath, "server/") || strings.Contains(relPath, "ssr/")) {
			ssrComponents[relPath] = string(data)
		} else {
			// Static assets
			assets[relPath] = data
			hashes[relPath] = fmt.Sprintf("%x", hash.Sum256(data))
		}

		return nil
	})

	return assets, hashes, ssrComponents, err
}

// buildManifest creates the AppManifest for the deployed app with proper asset hashes.
func buildManifest(name string, assets map[string][]byte, assetHashes map[string]string, ssrComponents map[string]string) *types.AppManifest {
	var appAssets []types.AppAsset
	for path := range assets {
		ct := "application/octet-stream"
		switch {
		case strings.HasSuffix(path, ".html"):
			ct = "text/html"
		case strings.HasSuffix(path, ".js"):
			ct = "application/javascript"
		case strings.HasSuffix(path, ".css"):
			ct = "text/css"
		case strings.HasSuffix(path, ".json"):
			ct = "application/json"
		case strings.HasSuffix(path, ".png"):
			ct = "image/png"
		case strings.HasSuffix(path, ".jpg"), strings.HasSuffix(path, ".jpeg"):
			ct = "image/jpeg"
		case strings.HasSuffix(path, ".svg"):
			ct = "image/svg+xml"
		case strings.HasSuffix(path, ".ico"):
			ct = "image/x-icon"
		case strings.HasSuffix(path, ".woff"), strings.HasSuffix(path, ".woff2"):
			ct = "font/woff"
		}

		// Parse the hash from hex string to hash.H256
		var h hash.H256
		if hexHash, ok := assetHashes[path]; ok {
			if decoded, err := hex.DecodeString(hexHash); err == nil && len(decoded) == 32 {
				copy(h[:], decoded)
			}
		}

		appAssets = append(appAssets, types.AppAsset{
			Path:        path,
			Hash:        h,
			ContentType: ct,
		})
	}

	// Routes: static assets + SPA fallback
	routes := []types.AppRoute{}

	// Add asset routes
	for path := range assets {
		routes = append(routes, types.AppRoute{
			Path:   "/" + path,
			Target: "asset:" + path,
		})
	}

	// SPA fallback: serve index.html for unmatched routes
	routes = append(routes, types.AppRoute{
		Path:   "/",
		Target: "asset:index.html",
	})

	return &types.AppManifest{
		Name:    name,
		Version: "1",
		Routes:  routes,
		Processes: []types.AppProcess{
			{
				ID:           "ssr-" + name,
				ModuleFormat: types.ModuleFormatSSR,
				Children:     0,
				StorageTerm:  types.TermStandard,
				MotherTarget: 3,
			},
		},
		Assets: appAssets,
	}
}

// generateGatewayCert creates a short-lived self-signed TLS certificate
// for the gateway server (HTTPS always-on, matching node gossip behavior).
func generateGatewayCert(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{Organization: []string{"Harambee Gateway"}},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(1 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("0.0.0.0")},
		DNSNames:     []string{"localhost"},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	certFile, err := os.Create(certPath)
	if err != nil {
		return err
	}
	defer certFile.Close()
	if err := pem.Encode(certFile, &pem.Block{Type: "CERTIFICATE", Bytes: certDER}); err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	keyFile, err := os.Create(keyPath)
	if err != nil {
		return err
	}
	defer keyFile.Close()
	return pem.Encode(keyFile, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

// deployToNode deploys an app as an SCP process with mothers (SDD §20).
// The app is its own process — assets are stored as process state keys,
// and the mother set determines which nodes hold copies. Scaling = adding
// mothers. The gateway resolves HNS → app process → find mother → serve.
func deployToNode(nodeURL, name, domain string, fee uint64, assets map[string][]byte, assetHashes map[string]string, ssrComponents map[string]string) error {
	fmt.Printf("\nDeploying %q as app-process to %s\n", name, nodeURL)

	// requireOK verifies an HTTP response is 2xx and returns the body.
	// Eliminates silent errors (SDD §29 — no silent failures).
	requireOK := func(resp *http.Response, step string) error {
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 400 {
			return fmt.Errorf("%s: HTTP %d: %s", step, resp.StatusCode, string(body))
		}
		return nil
	}

	hc := &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}

	// Step 0: Fetch the node's 32-byte cryptographic ID (SHA256(pubkey)).
	// Process IDs use this for global uniqueness, and it's stored in the
	// HNS mother list for gateway routing.
	var nodeID string
	resp, err := hc.Get(nodeURL + "/api/v1/status")
	if err != nil {
		return fmt.Errorf("fetch node status: %w", err)
	}
	var statusResp struct {
		NodeID string `json:"node_id"`
		Owner  string `json:"owner"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&statusResp); err != nil {
		resp.Body.Close()
		return fmt.Errorf("decode status: %w", err)
	}
	resp.Body.Close()
	nodeID = statusResp.NodeID
	ownerAddr := statusResp.Owner
	if nodeID == "" {
		return fmt.Errorf("node does not report node_id (update required)")
	}
	if ownerAddr == "" {
		return fmt.Errorf("node does not report owner address (update required)")
	}
	fmt.Printf("  node ID:  %s\n", nodeID[:16])
	fmt.Printf("  owner:    %s\n", ownerAddr[:16])

	// Step 1: Generate the 32-byte process ID from STABLE identities only:
	// name + owner (the target node's key, which is also the process owner).
	// The gossip node_id is per-boot (SHA256(pubkey+URL+timestamp)) — including
	// it made every redeploy after a node restart mint a brand-new process and
	// orphan the previous one. (name, owner) stays collision-free (owner keys
	// are globally unique) and restart-stable, so a redeploy finds and updates
	// the SAME process.
	h := sha256.Sum256([]byte(name + ownerAddr))
	appProcessID := hex.EncodeToString(h[:])

	// Redeploy support (I-APP-3): the same (name, owner) pair maps to the
	// SAME deterministic process ID — that is by design. Re-running a deploy
	// is an UPDATE: skip the spawn and continue to the asset upload + manifest
	// flip below (one committed manifest atomically replaces the routes;
	// assets are content-addressed so unchanged files are no-ops).
	// A NAME collision from a DIFFERENT owner still errors — the spawn step
	// will refuse it (ErrSpawnConflict), preserving the "choose another name"
	// rule for scenario 3.
	checkResp, err := hc.Get(nodeURL + "/api/v1/status")
	processExists := false
	if err == nil {
		var statusCheck struct {
			Processes map[string]any `json:"processes"`
		}
		json.NewDecoder(checkResp.Body).Decode(&statusCheck)
		checkResp.Body.Close()
		if _, exists := statusCheck.Processes[appProcessID]; exists {
			processExists = true
			fmt.Printf("\n  App process %s exists — redeploying (manifest update)...\n", appProcessID[:16])
		}
	}

	if !processExists {
		fmt.Printf("\n  Spawning app process %s (SHA256(%s + %s))...\n", appProcessID[:16], name, ownerAddr[:16])
		spawnBody, _ := json.Marshal(map[string]any{
			"id":       appProcessID,
			"name":     name,
			"children": 0,
			// NO pinned mother set: an empty set makes DeployProcess stamp
			// PrimaryMother = the deploying node's canonical mother key
			// (SHA256 pubkey = its signing address). Pinning the status
			// endpoint's node_id here shipped a GOSSIP-form identity that no
			// node signs with — the process's primary never matched its
			// executor, so checkpoints were never captured.
			"module_format": types.ModuleFormatAppProcess,
			// Self-replication: mirror core-genesis autoscale (genesis.go
			// foundCoreProcess) so a fresh deploy grows itself to the
			// MinMothers floor (3) automatically instead of stranding on a
			// single mother until the operator runs add-mother by hand.
			"auto_scale":           true,
			"min_mothers":          types.DefaultMinMothers,
			"max_mothers":          32,
			"scale_up_threshold":   50,
			"scale_down_threshold": 5,
			"scale_cooldown_sec":   3,
			"scale_cost":           1_000_000_000_000_000, // 0.001 HB per scale event
		})
		resp, err = hc.Post(nodeURL+"/api/v1/deploy", "application/json", strings.NewReader(string(spawnBody)))
		if err != nil {
			return fmt.Errorf("spawn app process: %w", err)
		}
		if err := requireOK(resp, "spawn app process"); err != nil {
			return err
		}
		fmt.Println("    ✓ app process spawned")
	}

	// Set the app name in the process state (human-readable name → 32-byte ID)
	nameBody, _ := json.Marshal(map[string]any{
		"process": appProcessID,
		"data":    "set-name " + name,
		"fee":     fee,
	})
	resp, err = hc.Post(nodeURL+"/api/v1/submit", "application/json", strings.NewReader(string(nameBody)))
	if err != nil {
		return fmt.Errorf("set app name: %w", err)
	}
	if err := requireOK(resp, "set app name"); err != nil {
		return err
	}

	// Primary mother is already set in the deploy request (mothers: [nodeID]).
	// No need to call add-mother — the deploy API handles it.

	// Step 2: Upload each asset to the Data Layer (blob storage),
	// then store the content hash reference in process state.
	fmt.Println("\n  Uploading assets to Data Layer...")
	assetCount := 0
	for path, data := range assets {
		// Upload to Data Layer via POST /api/v1/asset
		resp, err := hc.Post(nodeURL+"/api/v1/asset", "application/octet-stream", strings.NewReader(string(data)))
		if err != nil {
			fmt.Printf("    ⚠ %s: %v\n", path, err)
			continue
		}
		var assetResp struct {
			Hash string `json:"hash"`
			OK   bool   `json:"ok"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&assetResp); err != nil {
			resp.Body.Close()
			fmt.Printf("    ⚠ %s: decode error: %v\n", path, err)
			continue
		}
		resp.Body.Close()
		if resp.StatusCode >= 400 || !assetResp.OK || assetResp.Hash == "" {
			fmt.Printf("    ⚠ %s: upload failed (HTTP %d)\n", path, resp.StatusCode)
			continue
		}

		// Determine content type
		ct := "application/octet-stream"
		switch {
		case strings.HasSuffix(path, ".html"):
			ct = "text/html"
		case strings.HasSuffix(path, ".js"):
			ct = "application/javascript"
		case strings.HasSuffix(path, ".css"):
			ct = "text/css"
		case strings.HasSuffix(path, ".json"):
			ct = "application/json"
		case strings.HasSuffix(path, ".png"):
			ct = "image/png"
		case strings.HasSuffix(path, ".jpg"), strings.HasSuffix(path, ".jpeg"):
			ct = "image/jpeg"
		case strings.HasSuffix(path, ".svg"):
			ct = "image/svg+xml"
		case strings.HasSuffix(path, ".ico"):
			ct = "image/x-icon"
		case strings.HasSuffix(path, ".woff"), strings.HasSuffix(path, ".woff2"):
			ct = "font/woff"
		}

		// Store hash reference in process state
		submitBody, _ := json.Marshal(map[string]any{
			"process": appProcessID,
			"data":    "upload-asset " + path + " " + assetResp.Hash + " " + ct,
			"fee":     fee,
		})
		resp2, err := hc.Post(nodeURL+"/api/v1/submit", "application/json", strings.NewReader(string(submitBody)))
		if err != nil {
			fmt.Printf("    ⚠ %s: store ref: %v\n", path, err)
			continue
		}
		if err := requireOK(resp2, "store asset ref "+path); err != nil {
			fmt.Printf("    ⚠ %s\n", err)
			continue
		}
		assetCount++
		fmt.Printf("    ✓ %s (hash: %s)\n", path, assetResp.Hash[:16])
	}
	fmt.Printf("    → %d assets uploaded\n", assetCount)

	// Step 3: Deploy the app manifest as a process state transaction.
	fmt.Println("\n  Deploying app manifest...")
	manifest := buildManifest(name, assets, assetHashes, ssrComponents)
	manifestRaw, _ := json.Marshal(manifest)
	manifestBody, _ := json.Marshal(map[string]any{
		"process": appProcessID,
		"data":    "deploy-manifest " + string(manifestRaw),
		"fee":     fee,
	})
	resp, err = hc.Post(nodeURL+"/api/v1/submit", "application/json", strings.NewReader(string(manifestBody)))
	if err != nil {
		return fmt.Errorf("deploy manifest: %w", err)
	}
	if err := requireOK(resp, "deploy manifest"); err != nil {
		return err
	}
	fmt.Println("    ✓ manifest deployed")

	// Step 4: Register HNS name → process:<app-process-id>. On a redeploy
	// the name is already registered (owned by the same deployer) — that is
	// fine: the settarget step below repoints it at the updated process.
	hnsName := name
	fmt.Printf("\n  Registering %s → process:%s...\n", hnsName, appProcessID)
	regBody, _ := json.Marshal(map[string]any{
		"process": "hns",
		"data":    "register " + hnsName,
		"fee":     fee,
	})
	resp, err = hc.Post(nodeURL+"/api/v1/submit", "application/json", strings.NewReader(string(regBody)))
	if err != nil {
		return fmt.Errorf("register name: %w", err)
	}
	if err := requireOK(resp, "register name"); err != nil {
		// Tolerate "already registered" on redeploys — the name is ours and
		// settarget (next step) updates where it points.
		if !strings.Contains(err.Error(), "already registered") {
			return err
		}
		fmt.Println("    • name already registered — updating target")
	}

	// Set name target to the app process (not the old "apps" registry)
	targetBody, _ := json.Marshal(map[string]any{
		"process": "hns",
		"data":    "settarget " + hnsName + " process:" + appProcessID,
		"fee":     fee,
	})
	resp, err = hc.Post(nodeURL+"/api/v1/submit", "application/json", strings.NewReader(string(targetBody)))
	if err != nil {
		return fmt.Errorf("set target: %w", err)
	}
	if err := requireOK(resp, "set target"); err != nil {
		return err
	}
	fmt.Println("    ✓ name registered → app process")

	// Store mother list in HNS record for routing.
	// Non-mother gateways use this to redirect to the correct mother.
	nodesJSON, _ := json.Marshal([]types.NodeRef{{ID: nodeID}})
	nodesBody, _ := json.Marshal(map[string]any{
		"process": "hns",
		"data":    "setnodes " + hnsName + " " + string(nodesJSON),
		"fee":     fee,
	})
	resp, err = hc.Post(nodeURL+"/api/v1/submit", "application/json", strings.NewReader(string(nodesBody)))
	if err != nil {
		return fmt.Errorf("set nodes: %w", err)
	}
	if err := requireOK(resp, "set nodes"); err != nil {
		return err
	}
	fmt.Println("    ✓ mother list stored in HNS")

	fmt.Printf("\n✅ App %q deployed as SCP process!\n", name)
	// Print the app's URL: the node reports its VERIFIED public URL
	// (only a leg that passed the startup self-test probe, SDD §17). When
	// the node has no verified public leg, stats.publicUrl is empty and we
	// honestly report the local URL used for the deploy instead — never a
	// broken STUN-guessed public one.
	publicBase := nodeURL
	if resp, err := hc.Get(nodeURL + "/api/v1/stats"); err == nil {
		var st struct {
			PublicURL string `json:"publicUrl"`
		}
		if json.NewDecoder(resp.Body).Decode(&st) == nil && st.PublicURL != "" {
			publicBase = st.PublicURL
		}
		resp.Body.Close()
	}
	if publicBase != nodeURL {
		fmt.Printf("  URL:    %s/hb/%s/   (public, verified)\n", publicBase, hnsName)
		fmt.Printf("  Local:  %s/hb/%s/\n", nodeURL, hnsName)
	} else {
		fmt.Printf("  URL:    %s/hb/%s/   (local — this node has no verified public URL yet)\n", nodeURL, hnsName)
	}
	fmt.Printf("  Process: %s\n", appProcessID)
	// The primary is the deploying node's canonical mother key — fetch what
	// the node actually designated instead of printing its per-boot gossip id.
	primary := nodeID
	if resp, err := hc.Get(nodeURL + "/primary?process=" + appProcessID); err == nil {
		var pr struct {
			Primary string `json:"primary"`
		}
		if json.NewDecoder(resp.Body).Decode(&pr) == nil && pr.Primary != "" {
			primary = pr.Primary
		}
		resp.Body.Close()
	}
	fmt.Printf("  Mother:  %s (primary)\n", primary[:16])
	fmt.Printf("\n  To add more mothers (use node's node_id from /api/v1/status):\n")
	fmt.Printf("    curl -k -X POST %s/api/v1/add-mother -d '{\"process\":\"%s\",\"mother\":\"<node_id>\"}'\n", nodeURL, appProcessID)

	return nil
}
