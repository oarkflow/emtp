#!/usr/bin/env bash
# Engineering qualification only. Run on a dedicated, approved test host.
# This never claims external audit, production approval, real Safari or mobile certification.
set -euo pipefail
cd "$(dirname "$0")/.."
export GOTOOLCHAIN=local
bash scripts/check-go.sh
go version
openssl version
command -v nginx >/dev/null
command -v apache2 >/dev/null
command -v node >/dev/null
python3 -c 'import playwright'
# Independent interop provider must support final ML-KEM, not merely accept a name.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
chmod 700 "$tmp"
openssl genpkey -algorithm ML-KEM-768 -out "$tmp/mlkem.pem"
make pq-assets
# Build tag exclusion otherwise produces a misleading "no tests to run" pass.
go test -run '^TestPQHandshake$' -count=1 -v . | tee "$tmp/pq.log"
grep -q '^--- PASS: TestPQHandshake' "$tmp/pq.log"
make verify witness-test pq-interop pq-wasm-interop pq-proxies
if [[ -z "${CHROMIUM:-}" ]]; then
  CHROMIUM=$(python3 -c 'from playwright.sync_api import sync_playwright; p=sync_playwright().start(); print(p.chromium.executable_path); p.stop()')
  export CHROMIUM
fi
for engine in chromium firefox webkit; do
  EMTP_BROWSER="$engine" python3 tests/browser.py
  EMTP_BROWSER="$engine" python3 tests/browser.py --pq
done
make load
printf '\nPASS engineering qualification only; external security and deployment gates remain mandatory.\n'
