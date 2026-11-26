#!/bin/sh
# Install pazz from a GitHub release, verifying its SHA-256 checksum.
#
#   curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/inzinity/pazz-cli/main/scripts/install.sh | sh
#
# PAZZ_VERSION=v0.1.0    a specific release (default: latest)
# PAZZ_INSTALL_DIR=DIR   where to put the binary (default: ~/.local/bin)
set -eu

# everything runs from main, called on the last line, so a download cut short runs nothing
main() {
  REPO=inzinity/pazz-cli
  VERSION=${PAZZ_VERSION:-latest}
  DEST=${PAZZ_INSTALL_DIR:-$HOME/.local/bin}

  case "$(uname -s)/$(uname -m)" in
    Darwin/arm64) target=aarch64-apple-darwin ;;
    Darwin/x86_64) target=x86_64-apple-darwin ;;
    Linux/x86_64 | Linux/amd64) target=x86_64-unknown-linux-musl ;;
    Linux/aarch64 | Linux/arm64) target=aarch64-unknown-linux-musl ;;
    *) echo "pazz: no build for $(uname -s)/$(uname -m). On Windows, install inside WSL2." >&2; exit 1 ;;
  esac
  fetch() { if command -v curl >/dev/null 2>&1; then curl --proto '=https' --tlsv1.2 -fsSL "$1"; else wget -qO- "$1"; fi; }
  # releases are pre-releases before 1.0, and GitHub's "latest" skips those
  if [ "$VERSION" = latest ]; then
    VERSION=$(fetch "https://api.github.com/repos/$REPO/releases?per_page=1" | tr ',' '\n' | grep -m1 '"tag_name"' | sed 's/.*"tag_name" *: *"\([^"]*\)".*/\1/')
    [ -n "$VERSION" ] || { echo "pazz: no release found" >&2; exit 1; }
  fi
  base="https://github.com/$REPO/releases/download/$VERSION"
  sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  file="pazz-$target.tar.gz"
  echo "downloading $file ($VERSION)"
  fetch "$base/$file" > "$tmp/$file"
  fetch "$base/$file.sha256" > "$tmp/$file.sha256"
  [ "$(cut -d' ' -f1 < "$tmp/$file.sha256")" = "$(sha256 "$tmp/$file")" ] || { echo "pazz: checksum mismatch; not installing" >&2; exit 1; }
  tar -xzf "$tmp/$file" -C "$tmp"
  mkdir -p "$DEST"
  install -m 0755 "$tmp/pazz" "$DEST/pazz"
  echo "installed $("$DEST/pazz" --version) to $DEST/pazz"
  case ":$PATH:" in *":$DEST:"*) ;; *) echo "add $DEST to your PATH" ;; esac
  echo "to check where a download came from, download $file from the release page and run: gh attestation verify $file -R $REPO (see docs/RELEASING.md)"
}

main "$@"
