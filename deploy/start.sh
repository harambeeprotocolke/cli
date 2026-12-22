#!/bin/sh
# Harambee node entrypoint.
# Routes to the correct mode based on HB_MODE env var.
#
# Modes:
#   node  - Standard mesh node (hb-cli node)
#   lite  - Read-only lite node (hb-cli node --mode lite)

MODE="${HB_MODE:-node}"
NAME="${HB_NAME:-n1}"
ADDR="${HB_ADDR:-0.0.0.0:8080}"
PEERS="${HB_PEERS:-}"
# Default only when UNSET: core processes (hb/hns/gateway/apps) are founded by
# the node's core genesis (I-GEN-2) — boot spawns are for user processes
# only, so the default is NONE. Set HB_SPAWN explicitly to spawn extras.
SPAWN="${HB_SPAWN-}"

case "$MODE" in
  lite)
    echo "[$NAME] starting LITE mode"
    exec hb-cli node \
      --mode lite \
      --name "$NAME" \
      --backbone "${HB_BACKBONE:-https://harambee-n7:8080}"
    ;;
  node)
    # In Docker, advertise the static IP so other containers can
    # reach us reliably (e.g. 172.20.0.11:8080).
    ADVERTISE="${HB_ADVERTISE:-$(hostname -i 2>/dev/null || echo $ADDR)}:8080"
    REGISTRY_SEED="${HB_REGISTRY_SEED:-}"
    BASE_FEE="${HB_BASE_FEE:-}"
    # HB_DOMAIN: if set, use Let's Encrypt. Empty/unset = self-signed (for Docker).
    # HB_DUCKDNS_TOKEN: with a domain, issues a REAL trusted cert via a dns-01
    # challenge — no inbound ports needed, which is what a relay requires.
    # /data is the container's persistence volume: chain (Badger) and, by
    # default, the identity key (key.hex) both live there, so restarts keep
    # the same address, the same chain, and never re-found genesis.
    CMD="hb-cli node --name $NAME --addr $ADDR --advertise-addr $ADVERTISE --db /data"
    # HB_KEY: the OPERATOR supplies this node's identity instead of letting it
    # generate one. Point it at a mounted key file (see docker-compose's
    # ./keys read-only mount), e.g. HB_KEY=/identity/n2.key. The CLI REFUSES
    # a --key path that does not exist rather than generating one there: a
    # typo'd mount would otherwise hand the node an identity nobody chose,
    # and it would found genesis, stake and sign with it.
    if [ -n "${HB_KEY:-}" ]; then
      CMD="$CMD --key $HB_KEY"
    fi
    # HB_DATA_DIR: where durable state lives (chain, key, ACME cache). The
    # ACME cache MUST be on the volume — see the comment in node_cmd.go.
    HB_DATA_DIR=/data
    export HB_DATA_DIR
    # Append --spawn ONLY when non-empty: unquoted expansion of an empty
    # value would make --spawn swallow the next flag (e.g. --domain) as
    # its argument, silently dropping the node's domain configuration.
    if [ -n "$SPAWN" ]; then
      CMD="$CMD --spawn $SPAWN"
    fi
    # Only pass --domain when explicitly set; otherwise CLI uses self-signed.
    if [ -n "${HB_DOMAIN:-}" ]; then
      CMD="$CMD --domain $HB_DOMAIN"
    fi
    if [ -n "${HB_DUCKDNS_TOKEN:-}" ]; then
      CMD="$CMD --duckdns-token $HB_DUCKDNS_TOKEN"
    fi
    # HB_DUCKDNS_IP: override the DuckDNS A record (e.g. LAN IP for local
    # multi-node testing where CGNAT blocks the public IP).
    if [ -n "${HB_DUCKDNS_IP:-}" ]; then
      CMD="$CMD --duckdns-ip $HB_DUCKDNS_IP"
    fi
    # HB_DEV=1: run as a local/replica-only node (skips the strict public-leg
    # gate — for dev meshes without DNS; production leaves this unset).
    if [ "${HB_DEV:-}" = "1" ]; then
      CMD="$CMD --dev"
    fi
    [ -n "${HB_LETSENCRYPT_EMAIL:-}" ] && CMD="$CMD --letsencrypt-email $HB_LETSENCRYPT_EMAIL"
    [ "${HB_ACME_STAGING:-}" = "1" ] && CMD="$CMD --acme-staging"
    # Public URL: the verified external-facing base for this node (domain,
    # direct public IP, or relay base). When set, the gateway may serve as a
    # browser redirect target and report itself reachable; when empty, the
    # node is still a valid replica but must NOT be pointed at by public
    # redirects.
    [ -n "${HB_PUBLIC_URL:-}" ] && CMD="$CMD --public-url $HB_PUBLIC_URL"
    # ── Cloudflare Tunnel (CGNAT fallback) ──────────────────────────────
    # No flags are appended: the CLI reads these HB_CLOUDFLARE_* variables
    # directly. It starts cloudflared as a child and publishes the tunnel URL
    # only after /api/v1/status answers with THIS node's id.
    #   HB_CLOUDFLARE_QUICK=1               ephemeral trycloudflare.com (dev/demo)
    #   HB_CLOUDFLARE_TUNNEL_TOKEN=...      named tunnel token (durable)
    #   HB_CLOUDFLARE_HOSTNAME=n1.example.com
    #   HB_CLOUDFLARE_START_TIMEOUT=45s     how long start waits for a verified URL
    #   HB_CLOUDFLARE_REQUIRE=1             fail boot when no verified URL appears
    #   HB_CLOUDFLARE=0                     disable even if the others are set
    # Named mode forwards to 127.0.0.1:8081 by default; set the dashboard's
    # service URL to match, or pin HB_CLOUDFLARE_ORIGIN_ADDR.
    # Mapped-port awareness: Docker maps host:container (e.g. 18080:8080).
    # The public URL must carry the HOST port or the reachability gate probes
    # 443 and fails on a node that is actually reachable.
    [ -n "${HB_PUBLIC_PORT:-}" ] && CMD="$CMD --public-port $HB_PUBLIC_PORT"
    [ -n "$PEERS" ] && CMD="$CMD --peers $PEERS"
    [ -n "$REGISTRY_SEED" ] && CMD="$CMD --registry-seed $REGISTRY_SEED"
    [ -n "$BASE_FEE" ] && CMD="$CMD --fee-base $BASE_FEE"
    # HB_RELAY=1: offer relay service — carry browser traffic for NATed
    # peers (requires this node to have a verified public leg) and meter
    # usage for HB settlement (the relay incentive, SDD §17 economics).
    # HB_RELAY_WALLET: the hb address that receives relay settlement.
    [ "${HB_RELAY:-}" = "1" ] && CMD="$CMD --relay"
    [ -n "${HB_RELAY_WALLET:-}" ] && export HB_RELAY_WALLET
    echo "[$NAME] starting NODE mode (advertise: $ADVERTISE)"
    echo "[$NAME] identity: ${HB_KEY:-auto-generated at /data/key.hex}"
    echo "[$NAME] peers: ${PEERS:-none (seed)}"
    echo "[$NAME] registry-seed: ${REGISTRY_SEED:-none (is seed)}"
    exec $CMD
    ;;
  *)
    echo "[$NAME] unknown mode: $MODE (want node | lite)"
    exit 1
    ;;
esac
