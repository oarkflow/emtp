# Reproducible Go 1.27.5 engineering qualification

Official download listing: https://go.dev/dl/ (checked 2026-12-09). This snapshot intentionally rejects older compilers rather than producing a misleading legacy pass. The official toolchain installer verifies published SHA-256 checksums, installs to a user-local directory and does not replace an existing Go installation. Use a separately approved test host with outbound download access, current OS patches, OpenSSL 3.5+, Node 22+, Python 3, Nginx and Apache (Linux full proxy matrix), Python Playwright and Chromium/Firefox/WebKit. Do not use production secrets or proxy configurations. The full qualification workflow requires the actual pinned Go toolchain to be on PATH.

```sh
bash scripts/install-go.sh
export PATH="$HOME/.local/share/emtp/toolchains/go1.27.5/bin:$PATH"
make check-go
make js-test
make test
make build admin witness
make pq-interop
make pq-wasm-interop
make pq-proxies
make release-qualify
```

The pipeline includes the Go hybrid handshake, independent OpenSSL decapsulation interoperability, exact compiled Go WASM under Node, hybrid Nginx/Apache backend mTLS, non-PQ regression, independent checkpoint tests, real browser engine matrix and bounded load testing. `make js-test` is intentionally independent of the Go compiler. Node WASM does not test browser cookie, CSP or platform behavior; Playwright WebKit is not actual Safari/mobile certification. Record toolchain and OS versions and complete raw logs. The fixed combiner vector is a regression fixture, not a standardized FIPS-203 known-answer test or proof of robust hybrid composition.

Go 1.27.5 is now available in this environment. `make check-go`, `go build ./...`, the runnable example build, and `make pq-assets` pass. Race/vet, Go unit tests, independent interop, new proxy scenarios and real browser qualification remain open. See TEST_RESULTS.md. Do not override the check to manufacture a passing result. The exact patch pin must be updated together with installer checksums and CI when security releases are issued, followed by rerunning the full matrix.

Even a full engineering pass is not a security audit. The open gates in Tasks.md include independent AKE/ratchet review, side channels, standardized vectors, witness hardware/consensus and rollback-domain independence, real multi-host network partitions/fencing, automatic failover, backend business-effect reconciliation, independent recovery delivery, strict entropy provisioning, qualification of the new staged-upload integration, WebSocket, actual mobile browser matrix and sustained target deployment tests.
