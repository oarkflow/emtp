#!/usr/bin/env bash
# Install the pinned, checksum-verified official toolchain without sudo.
set -euo pipefail
umask 077
version=go1.27.5
case "$(uname -s)/$(uname -m)" in
 Linux/x86_64) platform=linux-amd64; sum=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91;;
 Linux/aarch64|Linux/arm64) platform=linux-arm64; sum=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb;;
 Darwin/arm64) platform=darwin-arm64; sum=fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0;;
 Darwin/x86_64) platform=darwin-amd64; sum=830cfc7aa9cac957f03908131bee2a0e0e5d5b22f1596e2b5dcdd8740e1ee597;;
 *) echo 'Unsupported platform; install the official pinned release manually.' >&2; exit 1;;
esac
base=${EMTP_TOOLCHAIN_DIR:-"$HOME/.local/share/emtp/toolchains"}
mkdir -p "$base"
base=$(cd "$base" && pwd -P)
dest="$base/$version"
if [[ -e "$dest" ]]; then
 echo "Refusing to overwrite $dest; verify or remove it manually." >&2; exit 1
fi
work=$(mktemp -d "$base/.install.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
archive="$work/$version.$platform.tar.gz"
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fL --connect-timeout 15 --max-time 600 -o "$archive" "https://go.dev/dl/$version.$platform.tar.gz"
if command -v sha256sum >/dev/null; then
 actual=$(sha256sum "$archive" | awk '{print $1}')
else
 actual=$(shasum -a 256 "$archive" | awk '{print $1}')
fi
[[ "$actual" == "$sum" ]] || { echo 'Toolchain checksum mismatch' >&2; exit 1; }
tar -xzf "$archive" -C "$work"
[[ $(GOTOOLCHAIN=local "$work/go/bin/go" version) == "go version $version ${platform/-//}" ]] || { echo "Unexpected toolchain version" >&2; exit 1; }
[[ ! -e "$dest" ]] || exit 1
mv "$work/go" "$dest"
printf 'Installed: %s\nRun: export PATH=%q:$PATH\n' "$dest" "$dest/bin"
