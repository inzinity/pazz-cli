#!/bin/sh
# Prints a Homebrew formula for a published release, from its SHA256SUMS:
#   scripts/homebrew-formula.sh v0.1.0 > ../homebrew-tap/Formula/pazz.rb
set -eu
V=${1:?usage: scripts/homebrew-formula.sh vX.Y.Z}
REPO=inzinity/pazz-cli
SUMS=$(curl -fsSL "https://github.com/$REPO/releases/download/$V/SHA256SUMS")
sum() {
  s=$(echo "$SUMS" | grep " pazz-$1.tar.gz$" | cut -d' ' -f1)
  [ -n "$s" ] || { echo "no checksum for $1 in $V's SHA256SUMS" >&2; exit 1; }
  echo "$s"
}
url() { echo "https://github.com/$REPO/releases/download/$V/pazz-$1.tar.gz"; }
cat <<EOF
class Pazz < Formula
  desc "Directory-scoped, signed, age-encrypted secrets that AI coding agents can use without seeing"
  homepage "https://github.com/$REPO"
  version "${V#v}"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "$(url aarch64-apple-darwin)"
      sha256 "$(sum aarch64-apple-darwin)"
    end
    on_intel do
      url "$(url x86_64-apple-darwin)"
      sha256 "$(sum x86_64-apple-darwin)"
    end
  end
  on_linux do
    on_arm do
      url "$(url aarch64-unknown-linux-musl)"
      sha256 "$(sum aarch64-unknown-linux-musl)"
    end
    on_intel do
      url "$(url x86_64-unknown-linux-musl)"
      sha256 "$(sum x86_64-unknown-linux-musl)"
    end
  end

  depends_on "git"

  def install
    bin.install "pazz"
    generate_completions_from_executable(bin/"pazz", "completions")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/pazz --version")
  end
end
EOF
