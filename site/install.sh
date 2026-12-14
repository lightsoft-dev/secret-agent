#!/bin/sh
# Installs the Secret Agent command line tool (the computer side: daemon, CLI and MCP server).
#
#   curl -fsSL https://secret-agent.dev/install.sh | sh
#
# It downloads the prebuilt binary for this computer from secret-agent.dev, checks it
# against SHA256SUMS, and puts it in ~/.local/bin. It changes nothing else: no shell
# profile, no sudo. The binaries are built by hub-cf/build-downloads.sh.
#
# Settings:
#   SECRET_AGENT_INSTALL_DIR  where to put the binary (default: ~/.local/bin)
#   SECRET_AGENT_DOWNLOADS    where to download from (default: https://secret-agent.dev/dl)
set -eu

# Everything runs from main, called on the last line, so a download cut short runs nothing.
main() {
  base="${SECRET_AGENT_DOWNLOADS:-https://secret-agent.dev/dl}"
  dir="${SECRET_AGENT_INSTALL_DIR:-$HOME/.local/bin}"

  fail() {
    printf 'secret-agent install: %s\n' "$1" >&2
    exit 1
  }

  os=$(uname -s)
  arch=$(uname -m)
  # A shell running under Rosetta reports x86_64 on Apple silicon: install the native build.
  if [ "$os" = Darwin ] && [ "$arch" = x86_64 ] && [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
    arch=arm64
  fi
  case "$os/$arch" in
    Darwin/arm64) target=aarch64-apple-darwin ;;
    Darwin/x86_64) target=x86_64-apple-darwin ;;
    Linux/x86_64 | Linux/amd64) target=x86_64-unknown-linux-musl ;;
    Linux/aarch64 | Linux/arm64) target=aarch64-unknown-linux-musl ;;
    *) fail "there is no prebuilt binary for $os $arch yet. It builds from source: https://github.com/lightsoft-dev/secret-agent" ;;
  esac

  if command -v curl >/dev/null 2>&1; then
    fetch() { curl -fsSL -o "$2" "$1"; }
  elif command -v wget >/dev/null 2>&1; then
    fetch() { wget -q -O "$2" "$1"; }
  else
    fail "curl or wget is needed"
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    sha256() { sha256sum "$1" | cut -d ' ' -f 1; }
  elif command -v shasum >/dev/null 2>&1; then
    sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
  else
    fail "sha256sum or shasum is needed to check the download"
  fi

  tmp=$(mktemp -d 2>/dev/null || mktemp -d -t secret-agent)
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM

  file="secret-agent-$target.tar.gz"
  printf 'Downloading Secret Agent for %s %s\n' "$os" "$arch"
  fetch "$base/$file" "$tmp/$file" || fail "could not download $base/$file"
  fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || fail "could not download $base/SHA256SUMS"
  want=$(awk -v f="$file" '$2 == f { print $1 }' "$tmp/SHA256SUMS")
  [ -n "$want" ] || fail "$file is not listed in SHA256SUMS"
  [ "$(sha256 "$tmp/$file")" = "$want" ] || fail "$file does not match its checksum; nothing was installed"

  mkdir -p "$tmp/x"
  tar -xzf "$tmp/$file" -C "$tmp/x" || fail "could not unpack $file"
  [ -f "$tmp/x/secret-agent" ] || fail "$file has no secret-agent binary"
  mkdir -p "$dir" || fail "cannot create $dir"
  # Copy next to the target, then rename: a daemon still running the old binary keeps working.
  cp "$tmp/x/secret-agent" "$dir/.secret-agent.new" || fail "cannot write to $dir"
  chmod 755 "$dir/.secret-agent.new"
  mv -f "$dir/.secret-agent.new" "$dir/secret-agent"

  printf 'Installed %s\n' "$dir/secret-agent"
  case ":$PATH:" in
    *":$dir:"*) cmd=secret-agent ;;
    *)
      cmd="$dir/secret-agent"
      printf '\n%s is not on your PATH. To run it as `secret-agent`, add this line to your shell profile (~/.zshrc or ~/.bashrc) and open a new terminal:\n' "$dir"
      printf '  export PATH="%s:$PATH"\n' "$dir"
      ;;
  esac
  printf '\nNext:\n'
  printf '  1. On your phone, open https://secret-agent.dev/app/, add it to the home screen and create a vault.\n'
  printf '  2. Pair this computer: run `%s pair` and scan the code from the phone app (Device roster).\n' "$cmd"
}

main "$@"
