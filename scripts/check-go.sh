#!/usr/bin/env bash
set -euo pipefail
# Prevent automatic toolchain selection from disguising an old host compiler.
version=$(GOTOOLCHAIN=local go version | awk '{print $3}')
if [[ "$version" != go1.27.5 ]]; then
 printf 'EMTP requires Go 1.27.5 exactly for this qualification snapshot; found %s. Run bash scripts/install-go.sh or install the pinned official toolchain.\n' "$version" >&2
 exit 1
fi
printf 'Pinned toolchain: %s\n' "$version"
