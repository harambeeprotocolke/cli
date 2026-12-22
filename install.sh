#!/bin/sh
# Harambee node — one-step installer and launcher.
#
#   curl -fsSL https://raw.githubusercontent.com/harambeeprotocolke/cli/main/install.sh | sh
#
# This downloads the latest hb-cli release binary, checks its SHA-256,
# installs it as `hb`, and starts a local dev node on 127.0.0.1:8080.
#
# Options (after `sh -s --`):
#   --name NAME       node name (default: n1)
#   --version TAG     release tag to install (default: latest)
#   --install-dir DIR where to put the binary (default: ~/.harambee/bin)
#   --no-start        install only; do not start the node
#   --addr ADDR       node bind address (default: 127.0.0.1:8080)
#
# Environment:
#   HB_REPO        GitHub repo that hosts the releases (default: harambeeprotocolke/cli)
#   HB_RELEASES_BASE  base URL for release assets (default: GitHub releases)

set -e

REPO="${HB_REPO:-harambeeprotocolke/cli}"
VERSION="${HB_VERSION:-latest}"
NAME="${HB_NAME:-n1}"
ADDR="${HB_ADDR:-127.0.0.1:8080}"
INSTALL_DIR="${HB_INSTALL_DIR:-$HOME/.harambee/bin}"
START=1

while [ $# -gt 0 ]; do
  case "$1" in
    --name) [ $# -ge 2 ] || { echo "missing value for --name" >&2; exit 2; }; NAME="$2"; shift 2 ;;
    --name=*) NAME="${1#*=}"; shift ;;
    --version) [ $# -ge 2 ] || { echo "missing value for --version" >&2; exit 2; }; VERSION="$2"; shift 2 ;;
    --version=*) VERSION="${1#*=}"; shift ;;
    --install-dir) [ $# -ge 2 ] || { echo "missing value for --install-dir" >&2; exit 2; }; INSTALL_DIR="$2"; shift 2 ;;
    --install-dir=*) INSTALL_DIR="${1#*=}"; shift ;;
    --addr) [ $# -ge 2 ] || { echo "missing value for --addr" >&2; exit 2; }; ADDR="$2"; shift 2 ;;
    --addr=*) ADDR="${1#*=}"; shift ;;
    --no-start) START=0; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

info()  { echo "[harambee] $*"; }
error() { echo "[harambee] error: $*" >&2; exit 1; }

# --- detect platform -------------------------------------------------------
case "$(uname -s)" in
  Linux)  OS=linux ;;
  Darwin) OS=darwin ;;
  *) error "unsupported OS: $(uname -s). Use install.ps1 on Windows." ;;
esac
case "$(uname -m)" in
  x86_64|amd64)  ARCH=amd64 ;;
  arm64|aarch64) ARCH=arm64 ;;
  *) error "unsupported architecture: $(uname -m)" ;;
esac
info "platform: ${OS}-${ARCH}"

# --- resolve version -------------------------------------------------------
command -v curl >/dev/null 2>&1 || error "curl is required"
command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || error "sha256sum or shasum is required"

if [ "$VERSION" = "latest" ]; then
  if [ -n "${HB_RELEASES_BASE:-}" ]; then
    VERSION="latest"
  else
    VERSION=$(curl -fsSL "https://api.github.com/repos/${REPO}/releases/latest" \
      | sed -nE 's/.*"tag_name"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p' | head -n 1)
    [ -n "$VERSION" ] || error "could not find the latest release of ${REPO}"
  fi
fi
info "version: ${VERSION}"

if [ -n "${HB_RELEASES_BASE:-}" ]; then
  BASE="${HB_RELEASES_BASE%/}"
else
  BASE="https://github.com/${REPO}/releases/download/${VERSION}"
fi

ASSET="hb-cli-${OS}-${ARCH}"

# --- download + verify -----------------------------------------------------
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

info "downloading ${ASSET}"
curl -fsSL "${BASE}/${ASSET}" -o "${TMP}/hb" || error "download failed: ${BASE}/${ASSET}"

if curl -fsSL "${BASE}/SHA256SUMS" -o "${TMP}/SHA256SUMS" 2>/dev/null; then
  EXPECTED=$(awk -v a="$ASSET" '$2 == a {print $1}' "${TMP}/SHA256SUMS" | head -n 1)
  if [ -n "$EXPECTED" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      ACTUAL=$(sha256sum "${TMP}/hb" | awk '{print $1}')
    else
      ACTUAL=$(shasum -a 256 "${TMP}/hb" | awk '{print $1}')
    fi
    [ "$ACTUAL" = "$EXPECTED" ] || error "checksum mismatch for ${ASSET}"
    info "checksum ok"
  else
    echo "[harambee] warning: ${ASSET} not listed in SHA256SUMS; skipping check" >&2
  fi
else
  echo "[harambee] warning: no SHA256SUMS in release; skipping check" >&2
fi

# --- install ---------------------------------------------------------------
mkdir -p "$INSTALL_DIR"
chmod +x "${TMP}/hb"
mv -f "${TMP}/hb" "${INSTALL_DIR}/hb"
info "installed: ${INSTALL_DIR}/hb"

case ":$PATH:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "  Add this line to your shell profile to use 'hb' in new shells:"
    echo "    export PATH=\"${INSTALL_DIR}:\$PATH\""
    echo ""
    ;;
esac

if [ "$START" = "0" ]; then
  echo "Start a node with:"
  echo "  ${INSTALL_DIR}/hb node --name ${NAME} --dev --addr ${ADDR} --upnp=false"
  exit 0
fi

info "starting node '${NAME}' on https://${ADDR}"
exec "${INSTALL_DIR}/hb" node --name "$NAME" --dev --addr "$ADDR" --upnp=false
