#!/bin/sh
# Installs the pazz client from a GitHub release, verifying its SHA-256 checksum.
set -eu
REPO=stefanzvonar/pazz-cli
VERSION=${VERSION:-latest}
command -v pazz >/dev/null 2>&1 && { echo "pazz already installed"; exit 0; }
case $(uname -m) in
  x86_64 | amd64) target=x86_64-unknown-linux-musl ;;
  aarch64 | arm64) target=aarch64-unknown-linux-musl ;;
  *) echo "pazz: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
if [ "$VERSION" = latest ]; then base="https://github.com/$REPO/releases/latest/download"
else base="https://github.com/$REPO/releases/download/$VERSION"; fi
fetch() { if command -v curl >/dev/null 2>&1; then curl -fsSL "$1"; else wget -qO- "$1"; fi; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch "$base/pazz-$target.tar.gz" > "$tmp/pazz.tar.gz"
fetch "$base/pazz-$target.tar.gz.sha256" > "$tmp/sum"
want=$(cut -d' ' -f1 < "$tmp/sum")
have=$(sha256sum "$tmp/pazz.tar.gz" | cut -d' ' -f1)
[ "$want" = "$have" ] || { echo "pazz: checksum mismatch; not installing" >&2; exit 1; }
tar -xzf "$tmp/pazz.tar.gz" -C "$tmp"
install -m 0755 "$tmp/pazz" /usr/local/bin/pazz
echo "pazz $(pazz --version | cut -d' ' -f2) installed; secrets come from the host via \`pazz container\`"
