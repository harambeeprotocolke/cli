# Harambee node image: builds hb-cli and runs one node in a slim runtime.
# One container runs one node. Configuration via environment variables:
#
#   HB_NAME       node name (default: n1)
#   HB_ADDR       bind address (default: 0.0.0.0:8080)
#   HB_PEERS      comma-separated peer URLs (empty for seed)
#   HB_SPAWN      process ids to spawn at boot (default: none)
#   HB_MODE       node | lite (default: node)
#   HB_DEV        set 1 for a local node with no public URL
#   HB_DOMAIN     your DNS name (BYOD, Let's Encrypt dns-01)
#   HB_DUCKDNS_TOKEN  DuckDNS token for the dns-01 challenge
#   HB_PUBLIC_URL verified public base URL (e.g. https://name.duckdns.org)
#   HB_API_TOKEN  token required for mutating /api/v1 routes
#   HB_BACKBONE   lite mode: full node URL to read from
#
# No inbound ports? The image bundles cloudflared:
#   HB_CLOUDFLARE_QUICK=1                              ephemeral quick tunnel
#   HB_CLOUDFLARE_TUNNEL_TOKEN + HB_CLOUDFLARE_HOSTNAME   named tunnel
FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/hb-cli .

# Official multi-arch connector image, pinned deliberately.
FROM cloudflare/cloudflared:2026.8.2 AS cloudflared

FROM alpine:3.20
RUN apk add --no-cache ca-certificates netcat-openbsd
COPY --from=cloudflared /usr/local/bin/cloudflared /usr/local/bin/cloudflared
COPY --from=build /out/hb-cli /usr/local/bin/hb-cli

ENV HB_NAME=n1
ENV HB_ADDR=0.0.0.0:8080
ENV HB_PEERS=
ENV HB_SPAWN=
ENV HB_MODE=node
ENV HB_BASE_FEE=5000000000000000

EXPOSE 8080

COPY deploy/seeddata/ /apps/seeddata/
COPY deploy/start.sh /start.sh
RUN chmod +x /start.sh
ENTRYPOINT ["/start.sh"]
