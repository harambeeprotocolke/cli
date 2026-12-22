#!/usr/bin/env bash
# Build release artifacts for hb-cli.
#
#   scripts/release.sh v0.1.0 [outdir]
#
# Every binary is built with -trimpath and CGO disabled, then hashed into
# SHA256SUMS. Nothing is uploaded here: publishing is done by the release
# workflow (or `gh release create`).
set -euo pipefail

VERSION="${1:-}"
OUT="${2:-dist}"
if [ -z "$VERSION" ]; then
  echo "usage: $0 <version, e.g. v0.1.0> [outdir]" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

TARGETS="linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64"

for target in $TARGETS; do
  os="${target%/*}"
  arch="${target#*/}"
  bin="$OUT/hb-cli-$os-$arch"
  if [ "$os" = "windows" ]; then
    bin="$bin.exe"
  fi
  echo "building $bin"
  ( cd "$ROOT" && CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" \
      go build -trimpath -buildvcs=false -o "$bin" . )
done

( cd "$OUT" && sha256sum hb-cli-* > SHA256SUMS )

echo
echo "artifacts in $OUT:"
ls -la "$OUT"
