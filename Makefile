.DEFAULT_GOAL := test
export GOTOOLCHAIN := local

.PHONY: check-go
check-go:
	bash scripts/check-go.sh

.PHONY: test build interop browser proxies
build: check-go pq-assets
	go build -trimpath -o emtp-server ./cmd/emtp
test: check-go
	go test -race ./...
	go vet ./...
interop: check-go
	python3 tests/webcrypto.py
browser: check-go
	python3 tests/browser.py
proxies: check-go
	python3 tests/proxies.py

.PHONY: pq-assets
pq-assets: check-go
	GOOS=js GOARCH=wasm go build -trimpath -o web/mlkem.wasm ./cmd/emtp-pq-wasm
	@root=$$(go env GOROOT); if [ -f "$$root/lib/wasm/wasm_exec.js" ]; then cp "$$root/lib/wasm/wasm_exec.js" web/wasm_exec.js; else cp "$$root/misc/wasm/wasm_exec.js" web/wasm_exec.js; fi

.PHONY: admin
admin: check-go
	go build -trimpath -o emtpctl ./cmd/emtpctl

.PHONY: pq-interop pq-browser verify
pq-interop: check-go
	python3 tests/webcrypto.py --pq
pq-browser: check-go pq-assets
	python3 tests/browser.py --pq
verify: test interop proxies js-test

.PHONY: witness witness-test load release-qualify
witness: check-go
	go build -trimpath -o emtp-witness ./cmd/emtp-witness
witness-test: check-go
	python3 tests/witness_cli.py
load: check-go
	python3 tests/proxies.py --load
# Run on an independently approved host with a patched supported Go and all
# installed browser engines. A pass is engineering qualification, not audit.
release-qualify: check-go
	bash tests/qualify.sh

.PHONY: js-test pq-wasm-interop pq-proxies
js-test:
	node tests/download.mjs
	node tests/combiner.mjs
pq-wasm-interop: check-go pq-assets
	python3 tests/webcrypto.py --pq --wasm
pq-proxies: check-go pq-assets
	python3 tests/proxies.py --pq
