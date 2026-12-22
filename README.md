# Harambee Node — CLI

`hb-cli` (installed as `hb`) runs a Harambee node and manages processes, names,
wallets and gateways. The core protocol library lives in
[core](https://github.com/harambeeprotocolke/core).

## Install (one command)

```sh
curl -fsSL https://raw.githubusercontent.com/harambeeprotocolke/cli/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/harambeeprotocolke/cli/main/install.ps1 | iex
```

The installer:

1. Detects your OS and architecture.
2. Downloads the latest `hb-cli` release binary.
3. Verifies it against `SHA256SUMS`.
4. Installs it as `hb` in `~/.harambee/bin`.
5. Starts a local node on `https://127.0.0.1:8080`.

Options: `--name`, `--addr`, `--version`, `--no-start`, `--install-dir`.
Environment: `HB_INSTALL_DIR`, `HB_VERSION`, `HB_NAME`, `HB_ADDR`.

## Start a node

```bash
hb node --name n1 --dev --addr 127.0.0.1:8080
```

Check that it is up:

```bash
curl -k https://127.0.0.1:8080/api/v1/status
```

`--dev` runs a local node with no public URL. To run a public node with your
own DNS name (DuckDNS, Let's Encrypt, no inbound ports), see
[docs/run-a-node.md](docs/run-a-node.md).

New to a node? `hb node` stores its chain and key under
`~/.harambee/<name>/data` on first boot.

## Build from source

Requires Go 1.25+.

```bash
go build -o hb-cli .
```

The core module is fetched from the Go module proxy.

## Docker

```bash
docker build -f deploy/Dockerfile -t harambee-node:latest .
docker run -d --name harambee-node -p 8080:8080 \
  -e HB_DEV=1 -v harambee-data:/data harambee-node:latest
```

Or with compose:

```bash
cd deploy
docker compose up -d --build
```

For a public node, set `HB_DOMAIN`, `HB_DUCKDNS_TOKEN` and `HB_PUBLIC_URL`
and clear `HB_DEV`.

## Commands

See [docs/cli-reference.md](docs/cli-reference.md) for every command, flag, and
subcommand. The commands `testnet`, `fees`, `wallets`, `consensus`, `access`,
`holders`, `heal`, `ussd`, `ring`, `lite`, `genesis`, `ipc`, `urls`, `deploy`,
`app`, and `hns` are self-contained protocol demos; they do not need a node.

| Command | Purpose |
|---------|---------|
| `node` | Run a full mesh node |
| `lite` | Run a read-only lite node |
| `build` | Build a process from source |
| `init` | Create a project from a template |
| `deploy` | Deploy a process from a module |
| `deploy-hub` | Manage hub deployment |
| `app`, `appstore` | Serverless apps: upload assets and deploy |
| `hns` | Harambee Name System: buy a name, alias it, serve by name |
| `gateway` | Phone read-gateway: register, topup, claim, usage |
| `wallet`, `wallets` | Create and inspect wallets |
| `fees` | Quote fees for a process |
| `consensus`, `holders`, `access` | Inspect consensus and state |
| `genesis`, `heal`, `ring`, `urls`, `ipc` | Node inspection and recovery |
| `testnet`, `ussd` | Local testnet and USSD gateway |
| `shutdown`, `tx-status`, `submit-tx`, `sign-submit` | Node control and transaction tools |

## License

MIT — see [LICENSE](LICENSE).
