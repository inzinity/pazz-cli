#!/bin/sh
# Installs the pazz client from a GitHub release, verifying its SHA-256 checksum.
set -eu

# everything runs from main, called on the last line, so a download cut short runs nothing
main() {
  REPO=inzinity/pazz-cli
  VERSION=${VERSION:-latest}
  [ "$VERSION" = latest ] && command -v pazz >/dev/null 2>&1 && { echo "pazz already installed"; exit 0; }
  case $(uname -m) in
    x86_64 | amd64) target=x86_64-unknown-linux-musl ;;
    aarch64 | arm64) target=aarch64-unknown-linux-musl ;;
    *) echo "pazz: unsupported architecture $(uname -m)" >&2; exit 1 ;;
  esac
  fetch() { if command -v curl >/dev/null 2>&1; then curl --proto '=https' --tlsv1.2 -fsSL "$1"; else wget -qO- "$1"; fi; }
  # releases are pre-releases before 1.0, and GitHub's "latest" skips those
  if [ "$VERSION" = latest ]; then
    VERSION=$(fetch "https://api.github.com/repos/$REPO/releases?per_page=1" | grep -m1 '"tag_name"' | cut -d'"' -f4)
    [ -n "$VERSION" ] || { echo "pazz: no release found" >&2; exit 1; }
  fi
  base="https://github.com/$REPO/releases/download/$VERSION"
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
}

main "$@"
