#!/bin/sh
# Builds the prebuilt command line tool that https://secret-agent.dev/install.sh downloads.
# The output goes to downloads/, which `pnpm build` copies to /dl/ on the site:
#
#   secret-agent-<target>.tar.gz   the secret-agent binary and its LICENSE
#   SHA256SUMS                     install.sh checks each download against it
#   VERSION                        the version and the commit it was built from
#
# Run it on a Mac (the macOS builds need Apple's toolchain), with rustup and Docker
# (the Linux builds are static musl binaries made in the official Rust image).
# It builds the committed source, so the tree must be clean.
set -eu

cd "$(dirname "$0")"
root=$(cd .. && pwd)
out="$PWD/downloads"
rust_image=rust:1.96-alpine

[ "$(uname -s)" = Darwin ] || { echo "build-downloads: run this on a Mac" >&2; exit 1; }
if [ -n "$(git -C "$root" status --porcelain)" ]; then
  echo "build-downloads: commit your changes first; the downloads are built from the committed source" >&2
  exit 1
fi

export CARGO_PROFILE_RELEASE_STRIP=symbols
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
rm -rf "$out"
mkdir -p "$out"

pack() { # target, binary
  mkdir -p "$stage/$1"
  cp "$2" "$stage/$1/secret-agent"
  cp "$root/LICENSE" "$stage/$1/LICENSE"
  COPYFILE_DISABLE=1 tar --no-xattrs -czf "$out/secret-agent-$1.tar.gz" -C "$stage/$1" secret-agent LICENSE
}

for target in aarch64-apple-darwin x86_64-apple-darwin; do
  rustup target add "$target" >/dev/null
  cargo build --manifest-path "$root/Cargo.toml" --release --locked -p secret-agent --target "$target"
  pack "$target" "$root/target/$target/release/secret-agent"
done

# The Linux build cache is a Docker volume (secret-agent-build-<arch>), not a folder on the
# Mac: parallel rustc jobs can miss each other's output on a bind mount.
for platform in arm64:aarch64 amd64:x86_64; do
  arch=${platform%%:*}
  mkdir -p "$stage/linux-$arch"
  docker run --rm --platform "linux/$arch" \
    -v "$root":/src:ro -v "secret-agent-build-$arch":/cache -v "$stage/linux-$arch":/out -w /src \
    -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/cache/target -e CARGO_PROFILE_RELEASE_STRIP=symbols \
    "$rust_image" sh -c 'cargo build --release --locked -p secret-agent && cp /cache/target/release/secret-agent /out/'
  pack "${platform#*:}-unknown-linux-musl" "$stage/linux-$arch/secret-agent"
done

(cd "$out" && shasum -a 256 secret-agent-*.tar.gz > SHA256SUMS)
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -n 1)
printf '%s %s\n' "$version" "$(git -C "$root" rev-parse HEAD)" > "$out/VERSION"
ls -l "$out"
