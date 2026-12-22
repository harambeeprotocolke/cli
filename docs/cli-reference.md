# `hb` CLI Reference

`hb` is the Harambee node and operator CLI. It is built from the
[`cli`](https://github.com/harambeeprotocolke/cli) repository and installed
from the [latest release](https://github.com/harambeeprotocolke/cli/releases).

```sh
curl -fsSL https://raw.githubusercontent.com/harambeeprotocolke/cli/main/install.sh | sh
```

Every command follows this form:

```text
hb <command> [subcommand] [flags] [arguments]
```

Run `hb <command> -h` to see the flags of a command. Commands with
subcommands (`appstore`, `gateway`, `wallet`) print their subcommand list when
you run them with no arguments.

Running `hb` with no command does not start a node. It runs a local
vertical-slice demo (execute, log, verify, commit) in memory.

## Commands at a glance

| Command | Kind | Purpose |
|---|---|---|
| `node` | Operator | Run a full node, a lite node, or a USSD gateway |
| `deploy-hub` | Operator | Build and deploy a site/app to a node and register its HNS name |
| `build` | Developer | Compile a process project, gate the artifact, and optionally store/deploy it |
| `init` | Developer | Create a process project from a template |
| `appstore` | Operator | Manage the app store: metadata, signatures, uploads, listing |
| `gateway` | Operator | Manage phone read gateways on a node |
| `wallet` | Operator | Create and inspect raw wallet key files |
| `shutdown` | Operator | Gracefully stop a running node |
| `tx-status` | Client | Check whether a transaction is committed |
| `submit-tx` | Client | Submit a plain KV transaction to a node |
| `sign-submit` | Client | Sign a message with a local key file and submit it |
| `testnet`, `fees`, `wallets`, `consensus`, `access`, `holders`, `heal`, `ussd`, `ring`, `lite`, `genesis`, `ipc`, `urls`, `deploy`, `app`, `hns` | Demo | Self-contained protocol demos; they run in memory and need no node |

---

## `hb node`

Runs a node. The mode is selected with `--mode`:

- `node` — full mesh node (default)
- `lite` — read-only lite node; reads from `--backbone`
- `ussd-gateway` — USSD gateway

```sh
# Local development node (no public URL)
hb node --name n1 --dev --addr 127.0.0.1:8080

# Public node with your own DNS name (DuckDNS + Let's Encrypt dns-01)
hb node --name n1 --domain mynode.duckdns.org \
  --duckdns-token "$HB_DUCKDNS_TOKEN" \
  --public-url https://mynode.duckdns.org

# Lite node reading from a full node
hb node --mode lite --name lite1 --backbone https://127.0.0.1:8080
```

Data and identity are stored under `~/.harambee/<name>/data` on first boot.
See [run-a-node.md](run-a-node.md) for the public-node setup.

Flags:

| Flag | Default | Meaning |
|---|---|---|
| `--mode` | `node` | Node mode: `node`, `lite`, or `ussd-gateway` |
| `--name` | `n1` | Node name; also the directory name under `~/.harambee/` |
| `--addr` | `127.0.0.1:0` | Bind address; `:0` picks a free port |
| `--advertise-addr` | — | Address advertised to peers (Docker/NAT: e.g. `harambee-n1:8080`) |
| `--peers` | — | Comma-separated bootstrap peer URLs |
| `--bootstrap` | — | Bootstrap server URL for peer discovery |
| `--registry-seed` | — | Seed node that hosts the registry |
| `--domain` | — | Domain name for the Let's Encrypt certificate (empty = self-signed) |
| `--duckdns-token` | — | DuckDNS API token; issues a trusted cert via dns-01 (no inbound ports) |
| `--duckdns-ip` | — | IP to publish in the DuckDNS A record (LAN IP for local multi-node tests) |
| `--public-url` | — | Verified external base URL to publish for this node |
| `--public-port` | `0` | Public port of a mapped HTTPS endpoint (e.g. `18080` for `-p 18080:8080`) |
| `--letsencrypt-email` | — | Email for Let's Encrypt notifications |
| `--acme-staging` | `false` | Use the Let's Encrypt staging CA (dev only) |
| `--auto-tls` | `true` | Auto-provision Let's Encrypt TLS; `--auto-tls=false` for self-signed |
| `--plain-http` | `false` | Serve plain HTTP (only behind a TLS-terminating proxy) |
| `--tls-cert` | — | Path to TLS certificate PEM file |
| `--tls-key` | — | Path to TLS private key PEM file |
| `--dev` | `false` | Development mode: no public URL required; skips the public-leg gate |
| `--sovereign` | `false` | Only sync and gossip with nodes on the same genesis |
| `--db` | `~/.harambee/<name>/data` | BadgerDB directory; in-memory only with `--db "" --key ""` |
| `--key` | `<db-dir>/key.hex` | Identity key file; an operator-supplied path must already exist |
| `--spawn` | — | Comma-separated process IDs to spawn at boot |
| `--send` | — | Send one message at startup (e.g. `"set greeting=Harambee"`) |
| `--no-genesis` | `false` | Do not auto-found core processes (`hb`, `hns`, `gateway`, `apps`) at boot |
| `--auto-heal` | `false` | Boot auto-heal for `--no-genesis` meshes |
| `--full-sync` | `false` | Replay the full mesh log stream and verify every process root (repair/debug) |
| `--fee-base` | `0` | Base fee in mHB; `0` uses the protocol default |
| `--name-price` | `0` | Price in mHB for one year of an HNS name; `0` = free |
| `--batch` | — | Process IDs to force-enable batch-parallel execution (`*` = all) |
| `--no-batch` | — | Process IDs to opt out of batch-parallel execution (`*` = all) |
| `--lite` | `false` | Minimal profile: auto-scale and batch off |
| `--backbone` | — | Lite mode: full-node HTTPS base URL to read from |
| `--relay` | `false` | Enable relay-leg tunnelling (dormant by default) |
| `--single-instance` | `true` | Allow only one node instance per machine |
| `--lock-file` | `~/.harambee/node.lock` | Single-instance lock file path |
| `--stun` | `stun.l.google.com:19302` | STUN server for public IP discovery |
| `--upnp` | `true` | Try UPnP port forwarding (skipped inside containers) |

## `hb deploy-hub`

Builds a Next.js, Vite, or static site/app, uploads its assets, registers the
SSR renderer if needed, deploys the app manifest, and registers the HNS name
`<name>.hb`.

```sh
# Deploy to a running node
hb deploy-hub --name myapp --node https://mynode.duckdns.org:8080 ./dist

# Standalone local dev hub (no public URL)
hb deploy-hub --name myapp --dev ./dist
```

```text
hb deploy-hub --name <app> (--node <url> | --dev) [flags] [dir]
```

| Flag | Default | Meaning |
|---|---|---|
| `--name` | required | App name; HNS domain becomes `<name>.hb` |
| `--node` | — | Existing mesh node URL to deploy to |
| `--dev` | `false` | Run a local dev hub with no public URL (required for standalone mode) |
| `--host` | `0.0.0.0` | Bind address for standalone mode |
| `--peers` | — | Comma-separated bootstrap peer URLs |
| `--domain` | — | Gateway domain for wildcard DNS |
| `--public-url` | — | Override public URL for gateway registration |
| `--fee` | `5000000000000000` | Fee per transaction in mHB |

The first non-flag argument is the app directory (default `.`).

## `hb build`

Compiles a process project (language comes from the project manifest:
`Cargo.toml`, `package.json`, or `go.mod`), runs it through the pack-time
gate (`GateArtifact` and `ABISmoke`), and prints one JSON object to stdout.
Progress goes to stderr.

```sh
# Build and gate the project in the current directory
hb build

# Build, store the module on a node, and deploy a process from it
hb build ./myproc --node https://127.0.0.1:8080 --deploy myproc \
  --state greeting=Hello
```

```text
hb build [dir] [flags]
```

| Flag | Default | Meaning |
|---|---|---|
| `-o` | — | Copy the gated artifact to this path |
| `--node` | — | Running node URL: store the gated artifact there (`POST /api/v1/module`) |
| `--deploy` | — | Process ID to deploy from the stored module (requires `--node`) |
| `--state` | — | Initial state for `--deploy`: comma-separated `k=v` pairs |

## `hb init`

Creates a process project from a reference template. The scaffold compiles
with `hb build` out of the box.

```text
hb init <rust|as|go> <dir>
```

Aliases: `rs` = `rust`, `asc` / `assemblyscript` = `as`, `tinygo` = `go`.
Each template prints the next setup step (for example `rustup target add
wasm32-unknown-unknown`).

## `hb appstore`

Manages the on-chain app store.

```text
hb appstore <command> [flags]
```

| Subcommand | Purpose |
|---|---|
| `set-entry` | Set rich metadata for an app in the store |
| `sign` | Sign an app's binary hash with your private key |
| `upload` | Upload a large binary (APK/IPA/EXE) with chunking |
| `list` | List all apps in the store |

Examples:

```sh
hb appstore set-entry --process <id> --name tiktok --category mobile \
  --platform android --version 2.1.0 --description "Short video platform"

hb appstore upload --process <id> --file tiktok.apk --node https://127.0.0.1:18080

hb appstore sign --process <id> --binary <64-char-hex> --key ./owner.key

hb appstore list --node https://127.0.0.1:18080
```

### `hb appstore set-entry`

| Flag | Default | Meaning |
|---|---|---|
| `--process` | required | App process ID (32-byte hex) |
| `--name` | — | App name |
| `--category` | `website` | `website`, `mobile`, or `desktop` |
| `--platform` | `web` | `android`, `ios`, `web`, `windows`, `macos`, or `linux` |
| `--version` | `1.0.0` | App version |
| `--reviews` | `0` | Number of reviews |
| `--rating` | `0` | Average rating (0.0–5.0) |
| `--description` | — | App description |
| `--logo` | — | Logo asset hash (64-char hex) |
| `--binary` | — | Binary asset hash (64-char hex) |
| `--binary-size` | — | Binary size in bytes |
| `--binary-url` | — | On-chain download URL |
| `--min-os` | — | Minimum OS version (e.g. `Android 8.0`) |
| `--node` | `https://127.0.0.1:18080` | Node URL |
| `--fee` | `500000000000000` | Fee in mHB |

### `hb appstore sign`

| Flag | Default | Meaning |
|---|---|---|
| `--process` | required | App process ID |
| `--key` | required | Private key file (PEM) |
| `--binary` | — | Binary hash to sign (64-char hex) |
| `--node` | `https://127.0.0.1:18080` | Node URL |
| `--fee` | `500000000000000` | Fee in mHB |

### `hb appstore upload`

| Flag | Default | Meaning |
|---|---|---|
| `--process` | required | App process ID |
| `--file` | required | Binary file to upload (APK/IPA/EXE) |
| `--node` | `https://127.0.0.1:18080` | Node URL |
| `--fee` | `500000000000000` | Fee in mHB |

### `hb appstore list`

| Flag | Default | Meaning |
|---|---|---|
| `--node` | `https://127.0.0.1:18080` | Node URL |
| `--category` | — | Filter by category (`website`, `mobile`, `desktop`) |

## `hb gateway`

Manages phone read gateways through a node's HTTP API.

```text
hb gateway <topup|list|status|register|heartbeat|claim|report-usage> [flags]
```

```sh
hb gateway topup --url https://127.0.0.1:8080 --amount 1000000
hb gateway register --url https://127.0.0.1:8080 --address gw1 \
  --gateway-url https://phone1.hb
hb gateway list --url https://127.0.0.1:8080
```

All subcommands accept `--url` (default `https://127.0.0.1:8080`).

| Subcommand | Flags | Purpose |
|---|---|---|
| `topup` | `--amount` (mHB) | Add tokens to the Read Pool |
| `list` | — | List all registered gateways with stats |
| `status` | `--address` | Get a gateway's registration record |
| `register` | `--address`, `--gateway-url` | Register a new phone read gateway |
| `heartbeat` | `--address` | Prove a gateway is online |
| `claim` | `--address` | Claim accumulated rewards |
| `report-usage` | `--address`, `--bytes`, `--requests` | Report data served by a gateway |

## `hb wallet`

Manages raw wallet key files (mode 0600). Keys live in
`~/.harambee/wallets/`.

```text
hb wallet <new|address|list> [--name <name>]
```

| Subcommand | Flags | Purpose |
|---|---|---|
| `new` | `--name` | Generate `~/.harambee/wallets/<name>.key` |
| `address` | `--name` | Print the wallet's address |
| `list` | — | List known wallets and addresses |

```sh
hb wallet new --name dex
hb wallet address --name dex
hb wallet list
```

## `hb shutdown`

Asks a running node to stop gracefully. The node moves its mempool to
secondaries before it stops.

| Flag | Default | Meaning |
|---|---|---|
| `--url` | `https://127.0.0.1:8080` | Node HTTPS address |

## `hb tx-status`

Checks whether a transaction is committed.

| Flag | Default | Meaning |
|---|---|---|
| `--id` | — | Transaction message ID (hex) |
| `--process` | — | Process ID (optional) |
| `--url` | `https://127.0.0.1:8080` | Node HTTPS address |

## `hb submit-tx`

Submits a plain KV transaction to a node.

| Flag | Default | Meaning |
|---|---|---|
| `--process` | required | Target process ID |
| `--data` | required | Message data (KV format: `set key=value`) |
| `--fee` | `1000000000000000` | Transaction fee in mHB |
| `--url` | `https://127.0.0.1:8080` | Node HTTPS address |

```sh
hb submit-tx --process hb --data "set greeting=Hello" \
  --url https://127.0.0.1:8080
```

## `hb sign-submit`

Signs a message with a local key file and submits it to a node.

| Flag | Default | Meaning |
|---|---|---|
| `--key` | required | Path to the signing key file |
| `--process` | required | Target process ID |
| `--data` | required | Message data |
| `--action` | `kv` | Message action |
| `--fee` | `1000000000000000` | Transaction fee in base units |
| `--nonce` | `0` | Message nonce; `0` = UnixNano; must be unique per message |
| `--priority` | `0` | Priority band (`0` = normal) |
| `--declared` | — | Comma-separated declared write keys (optional) |
| `--async` | `false` | Return after enqueue instead of waiting for commit |
| `--ussd` | `false` | Mark as USSD-originated |
| `--api-token` | — | Client API bearer token |
| `--url` | `https://127.0.0.1:8080` | Node HTTPS address |

## Protocol demos

These commands run a complete, self-contained demonstration in one process.
They do not connect to a node. They are useful to check that the protocol
works on your machine.

| Command | Flags | What it demonstrates |
|---|---|---|
| `testnet` | `--msgs` (default `3`) | A 3-node mesh in one process; fee-priority mempool drain and gossip convergence |
| `fees` | `--base` (default `5000000000000000`) | Banded fee formula, reverse gas, and the 5% Self-Reliance Fund |
| `wallets` | — | Public and identity wallets, IDP credentials, selective disclosure |
| `consensus` | — | Staked verifier registry, stake-weighted selection, payment, slashing |
| `access` | — | OAuth-derived wallets, HTTP API, session tokens |
| `holders` | — | Holder selection, retention pool, storage challenges with Merkle proofs |
| `heal` | `--passes` (default `1`), `--interval` (default `300ms`), `--failover` | Replication heal loop and primary failover |
| `ussd` | — | USSD session, gateway-signed payment, USSD fee |
| `ring` | `--nodes` (default `4`) | Consistent hash ring and deterministic role assignment |
| `lite` | — | Proof-carrying reads and client-side proof verification |
| `genesis` | — | Sovereign genesis anchor and cross-genesis refusal |
| `ipc` | — | Synchronous call tree, reentrancy reject, depth cap, atomicity, replay |
| `urls` | — | URL pipeline: read with GET, write with a signed POST |
| `deploy` | — | Package registry: publish, serve by URL, deploy, verify |
| `app` | — | Serverless app manifest, routing to processes and assets |
| `hns` | — | Buying a name, retargeting the alias, serving by name |

## Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `HB_API_TOKEN` | `node` | Bearer token required for mutating `/api/v1` routes |
| `HB_PEER_ALLOW` | `node` | Comma-separated allowed peer node IDs |
| `HB_BASE_FEE` | `node` | Base fee in mHB |
| `HB_NAME_PRICE` | `node` | Price in mHB for one year of an HNS name |
| `HB_BATCH`, `HB_NO_BATCH` | `node` | Enable/disable batch-parallel execution per process |
| `HB_LITE` | `node` | Minimal profile (auto-scale and batch off) |
| `HB_FULL_SYNC` | `node` | Replay and verify the full mesh log stream at boot |
| `HB_NO_GENESIS` | `node` | Do not auto-found core processes at boot |
| `HB_AUTO_HEAL` | `node` | Boot auto-heal for `--no-genesis` meshes |
| `HB_PLAIN_HTTP` | `node` | Serve plain HTTP behind a TLS proxy |
| `HB_PUBLIC_PORT`, `HB_PUBLIC_URL` | `node` | Public port and public base URL |
| `HB_RELAY_WALLET`, `HB_READ_REQUIRE`, `HB_SELF_ALIAS` | `node` | Read-mesh and alias settings |
| `HB_DUCKDNS_TOKEN`, `HB_DUCKDNS_IP` | `node` | DuckDNS token and A-record IP |
| `HB_CLOUDFLARE_QUICK`, `HB_CLOUDFLARE_TUNNEL_TOKEN`, `HB_CLOUDFLARE_HOSTNAME`, `HB_CLOUDFLARE_START_TIMEOUT`, `HB_CLOUDFLARE_REQUIRE` | `node` | Cloudflare Tunnel options |
| `HB_DATA_DIR`, `HB_WALLET_DIR` | `node`, `wallet` | Data directory and wallet key directory |
| `HB_SINGLE_INSTANCE`, `HB_LOCK_FILE`, `HB_ALLOW_MULTIPLE` | `node` | Single-instance lock controls |
| `HB_CORE_WASM_DIR` | tests | Path to the core WASM sources for tests |

## Node HTTP API

A running node serves its client API on `https://<addr>/api/v1/*`, including
`/api/v1/status`, `/api/v1/submit`, `/api/v1/deploy`, `/api/v1/tx/{id}`,
`/api/v1/state/{process}`, `/api/v1/apps`, and `/api/v1/mesh/health`.
See [run-a-node.md](run-a-node.md) for TLS, public URLs, and hardening.
