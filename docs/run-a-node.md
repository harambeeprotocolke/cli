# Run a Harambee Node — Bring Your Own DNS (BYOD)

> The HyperBEAM/Hymatrix model: **a node that cannot prove a public URL does not
> join as a public node.** You provide the DNS name; the node does everything
> else — Let's Encrypt certificate (dns-01, no open ports needed), self-test,
> registry publication.

## The one command

```bash
hb node --name n1 --domain yourname.duckdns.org --duckdns-token <token> \
            --public-url https://yourname.duckdns.org
```

What happens, in order:

1. **Let's Encrypt (dns-01)** — a real, browser-trusted certificate issued by
   publishing a TXT record. No inbound ports, no port forwarding, works behind
   CGNAT and in containers. Cached across restarts, auto-renewed, hot-swapped.
2. **Self-test gate (SDD §17)** — the node dials its own public URL. Pass → it
   publishes the verified URL to the registry. Fail → **it refuses to start**
   and tells you exactly what to fix.
3. **Join** — registry, peers, process spawning, serving.

## Getting a DNS name (free, 2 minutes)

Any DNS provider works. DuckDNS is the fastest:

1. Sign in at duckdns.org (GitHub/Google) — you get a token instantly.
2. Add a subdomain, e.g. `myharambee` → `myharambee.duckdns.org`.
3. Use the token from the account page.

```bash
export HB_DUCKDNS_TOKEN=<your-token>
hb node --name n1 --domain myharambee.duckdns.org \
            --public-url https://myharambee.duckdns.org
```

Multiple nodes? Add more subdomains (DuckDNS allows up to 5 per account; more
accounts if you need more). Every node gets **its own name** so the registry,
gateway redirects, and explorer aggregation all speak the truth.

## Locking down a public node

Two settings gate a node that answers on the public internet:

- **`HB_API_TOKEN`** — required for every mutating `/api/v1` route (submit,
  spawn, found-core, upload). Without it those routes sign with the node's own
  key and are open. Read-only GETs stay public.
- **`HB_PEER_ALLOW`** — a comma-separated list of peer node identities (the
  64-hex `nodeID` from each peer's `/api/v1/status`). Every mutating mesh route
  already requires a peer signature, but a node that has not learned a peer yet
  accepts any signed identity (bootstrap). Setting the list replaces that
  allowance with exactly these identities from the first request. Leave it
  unset only behind a firewall or VPN.

```bash
export HB_API_TOKEN=$(openssl rand -hex 32)
export HB_PEER_ALLOW=<nodeID-n2>,<nodeID-n3>,<nodeID-n4>
```

Mesh dials verify TLS certificates unless the node was started with `--dev`;
the public read routes (`/logs`, `/stateproof`, `/registry`, `/metrics`) are
intentionally open — they serve chain data, not operator authority.

## Local multi-node testing (CGNAT-safe)

The dns-01 certificate works locally, but behind CGNAT the public IP does not
hairpin — the self-test would fail even though everything is fine. Publish your
**LAN IP** into the A record instead:

```bash
export HB_DUCKDNS_IP=192.168.1.50        # ip route get 1.1.1.1 → your LAN IP
```

Now `https://myharambee.duckdns.org:18080` resolves **inside your network**:
the strict gate passes on the real production path, and your phone / other
laptop on the same WiFi can open every node in a browser — trusted certs, no
warnings. Production (Railway/VPS): repoint the same names at the real public
IPs by clearing `HB_DUCKDNS_IP`.

## Dev-only: no DNS at all

```bash
hb node --name n1 --dev
```

`--dev` skips the public-leg gate: the node syncs, executes, and stores like
any node — it just publishes no public URL and is never a browser redirect
target. For local experiments and CI. (The docker-compose files set `HB_DEV=1`
for the same reason — flip it off to run strict.)

## Behind CGNAT: Cloudflare Tunnel (no inbound ports)

When no port forward is possible, the node can dial **out** to Cloudflare's
edge and serve its API there. No account or domain for a quick tunnel:

```bash
HB_CLOUDFLARE_QUICK=1 hb node --name n1 --addr 0.0.0.0:8080
# → ☁️  Cloudflare tunnel verified: https://brave-lion-falls.trycloudflare.com
```

Quick tunnels are ephemeral (the URL changes every restart) and are meant for
demos and dev. For production, use a **named tunnel** with a domain managed by
Cloudflare:

```bash
export HB_CLOUDFLARE_TUNNEL_TOKEN=<dashboard-token>
export HB_CLOUDFLARE_HOSTNAME=n1.example.com
hb node --name n1 --addr 0.0.0.0:8080
```

The dashboard route's service URL must point at the loopback aux listener
(`http://127.0.0.1:8081` by default). The node publishes the hostname only
after it answers `/api/v1/status` with this node's `node_id`; until then (or if
the tunnel dies) the mesh relay leg is the fallback. Docker images bundle a
pinned `cloudflared`.

The tunnel flags are listed in the table under Reference.

## Docker

The image builds `hb-cli` and runs one node per container:

```bash
docker build -f deploy/Dockerfile -t harambee-node:latest .
docker run -d --name harambee-node -p 8080:8080 \
  -e HB_DEV=1 -v harambee-data:/data harambee-node:latest
```

Or with compose (see `deploy/.env.example` for the available variables):

```bash
cd deploy
HB_DOMAIN=myharambee.duckdns.org \
HB_DUCKDNS_TOKEN=<token> \
HB_PUBLIC_URL=https://myharambee.duckdns.org \
HB_DEV= \
docker compose up -d --build
```

The data volume keeps identity, chain and certificates across restarts.

## Reference

| Flag | Meaning |
|---|---|
| `--domain` | your DNS name (BYOD) — Let's Encrypt dns-01 is automatic |
| `--duckdns-token` | DuckDNS token (or `HB_DUCKDNS_TOKEN` env) |
| `--duckdns-ip` | override the A record (LAN IP for local testing; `HB_DUCKDNS_IP`) |
| `--public-url` | the URL to verify and publish (e.g. with a mapped port) |
| `--dev` | skip the public gate — local/mother-only node |
| `--relay` | **dormant**: re-enable mesh-wide relay tunnelling |
| `HB_CLOUDFLARE_QUICK=1` | ephemeral Cloudflare quick tunnel (dev/demo; no account) |
| `HB_CLOUDFLARE_TUNNEL_TOKEN` + `HB_CLOUDFLARE_HOSTNAME` | named Cloudflare Tunnel (durable; needs a Cloudflare-managed domain) |
| `HB_CLOUDFLARE_START_TIMEOUT` | verified-URL startup wait (default `45s`) |
| `HB_CLOUDFLARE_REQUIRE=1` | fail boot when the tunnel never verifies |

## Appendix: the dormant relay system

An earlier design let nodes without a public leg tunnel out through public
mesh nodes (`<relay>/gw/<node_id>/`), making every reachable node a relay. It
is **fully implemented and tested but OFF by default** — the BYOD model is
simpler and mirrors HyperBEAM/Hymatrix exactly. Start a node with `--relay` to
re-enable discovery and tunnelling; the code lives in the core library
(`network/tunnel.go`).
