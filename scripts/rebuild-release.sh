#!/usr/bin/env bash
# Builds a released binary again from the tag on GitHub, and compares it with the one in
# the archive. They have to be the same, byte for byte. Needs Git and Go.
# Usage: scripts/rebuild-release.sh v0.4.1 mcp-gateway_0.4.1_linux_amd64.tar.gz
set -Eeuo pipefail

version="${1:?usage: scripts/rebuild-release.sh <version> <archive>}"
archive="$(realpath "${2:?usage: scripts/rebuild-release.sh <version> <archive>}")"
name="$(basename "$archive" .tar.gz)"
IFS=_ read -r _ _ os arch <<<"$name"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tar -C "$work" -xzf "$archive"
git clone --quiet --depth 1 --branch "$version" \
  --config advice.detachedHead=false --config core.autocrlf=false \
  https://github.com/kpdagrt22/mcp-oauth21-security-gateway.git "$work/source"
cd "$work/source"
GOTOOLCHAIN="go$(sed -n 's/^go //p' go.mod)" CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
  -ldflags="-s -w -X main.version=$version" -o "$work/mcp-gateway" ./cmd/gateway

sha256sum "$work/mcp-gateway" "$work/$name/mcp-gateway" | sed "s|$work/||"
if ! cmp "$work/mcp-gateway" "$work/$name/mcp-gateway"; then
  echo "The released binary is not what the source code of $version gives."
  exit 1
fi
echo "The released binary is exactly what the source code of $version gives."
