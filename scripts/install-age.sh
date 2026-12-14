#!/bin/bash
# The reference age tool for the interop tests, on Linux. Distribution packages are too old to read
# post-quantum keys (age 1.3+), so this installs a pinned release, checked against its sha256.
set -euo pipefail
VERSION=v1.4.0
case $(uname -m) in
  x86_64) arch=amd64 sum=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd ;;
  aarch64|arm64) arch=arm64 sum=2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436 ;;
  *) echo "no pinned age release for $(uname -m)"; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
f="age-$VERSION-linux-$arch.tar.gz"
curl -fsSL -o "$tmp/$f" "https://github.com/FiloSottile/age/releases/download/$VERSION/$f"
echo "$sum  $tmp/$f" | sha256sum -c - >/dev/null
tar -C "$tmp" -xzf "$tmp/$f"
install -m 0755 "$tmp/age/age" "$tmp/age/age-keygen" "${1:-/usr/local/bin}/"
