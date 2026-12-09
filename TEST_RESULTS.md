# Actual validation report

## Runnable example follow-up (2026-12-09)

| Check | Actual result |
|---|---|
| `go version` with `GOTOOLCHAIN=local` | Go 1.27.5 darwin/arm64 |
| `make check-go` | PASS |
| `go build ./...` | PASS |
| `go build ./examples/hardenedapp/cmd/demo` | PASS |
| `make pq-assets` | PASS: Go ML-KEM WASM and matching `wasm_exec.js` built |
| Go tests, race/vet, browser execution, native/WASM interoperability | NOT RUN in this follow-up |

The browser build initially exposed that `toolchain go1.27.5` made Go 1.27.5
request a `go mod tidy` edit removing that redundant directive. The module
retains the exact `go 1.27.5` version and `scripts/check-go.sh` enforces the
exact compiler. The directive was removed so native and WASM builds work
without modifying `go.mod` during compilation.

## Initial Go 1.27.5 environment report (superseded where noted above)

| Check | Actual result |
|---|---|
| Official stable version lookup | Go 1.27.5 listed on https://go.dev/dl/; recorded SHA-256 checksums for Linux/macOS amd64 and arm64 |
| `scripts/install-go.sh` | BLOCKED at that time: curl (6), could not resolve host go.dev |
| `make test` | Correctly BLOCKED at exact-version preflight; no Go compilation was attempted on Go 1.23.2 |
| `node tests/download.mjs` | PASS: segmented read, demand-driven pulls, cancellation, session change, short chunk, revision conflict, abort, bad parameters, empty resource; mock transport |
| `node tests/combiner.mjs` | PASS: Python-generated independent framing/HMAC fixtures, actual WebCrypto helper functions, two chains, two confirmations, receipt and four mutated inputs |
| Shell, Python and JS syntax | PASS; Go formatting/parser completed, not type checking |
| OpenSSL 3.5.5 ML-KEM-768 encapsulate/decapsulate | PASS: 1088-byte ciphertext, matching 32-byte secrets, OpenSSL only |
| Go native ML-KEM, WASM, new Go unit tests, live proxy and browser tests | NOT RUN at that time: pinned toolchain unavailable |

The test scripts and release targets are authored for the exact current source. No prior Go coverage, load or proxy results are being attributed to this source candidate. The following sections preserve earlier checkpoint-release test history.

---

## Historical validation (previous source snapshots)

Environment: Linux amd64, Go 1.23.2, Node 22.16.0, OpenSSL 3.5.5, Nginx 1.26.3, Apache 2.4.68. No third-party Go runtime modules. All tests used ephemeral test-only certificates and secrets. Results apply to the earlier source snapshots, not to the current Go 1.27.5 candidate.

## Passed

| Test | Result |
|---|---|
| `go test -race -cover ./...` | Pass; core package 78.1%, isolated entropy 80.2%, rank 90.9% statements; internal journal exercised indirectly by core and entropy tests; package-local coverage reports 0% for journal/CLI without dedicated coverage instrumentation |
| `go vet ./...` | Pass |
| Direct Node WebCrypto + real Go HTTPS | 2/2 classical and PSK, multiple/Unicode records, replay, cookie attributes, wrong PSK; simulated Web Locks coordination |
| Nginx real reverse proxy | 5/5 PSK/classical/peer over HTTP, peer TLS, peer mTLS |
| Apache real reverse proxy | 5/5 same matrix |
| mTLS negative tests | Missing client cert and trusted-CA wrong DNS SAN rejected for both proxies; valid cert still needs proxy token |
| Durable registry | Restart/rotation/revocation, retired secret rejection, wrong key, encrypted data, lock exclusion, permissions, symlink and tamper/torn frame rejection |
| Durable operations | Concurrent duplicate admission (1/30), reconnect/restart cached outcome, digest conflict, authorization on cached result, uncertain 5xx, external reconciliation, process SIGKILL after durable pending commit |
| Entropy research channel | Fixed record, restart, replay, one-use forgery slot retirement, exhaustion, lock, known vector |
| CLI smoke | Build server and emtpctl; init, issue and revoke across processes |
| FuzzStrictPacket | 94,771 executions in short 10s requested run, pass |
| FuzzDecode | 147,147 executions in short 10s requested run, pass |
| JavaScript/Python syntax checks | Pass |

Fuzz total: 241,918. These are bounded local tests, not a comprehensive security audit.

## Crypto-only microbenchmarks

AMD EPYC 9V74; Go benchmark GOMAXPROCS 5, one-second bench runs. Seal+Open with one record (AAD/key/nonce derivation included). No network/JSON/application/journal cost; not full transport throughput.

| Payload | ns/op | Logical payload MB/s | allocations/op |
|---|---:|---:|---:|
| 4 KiB | 7,224 | 567.01 | 55 |
| 512 KiB | 559,205 | 937.56 | 55 |

## Blocked / untested

- Real Chromium `python3 tests/browser.py`: `net::ERR_BLOCKED_BY_ADMINISTRATOR` at loopback HTTPS. No browser/cookie enforcement certification. Node test checks attributes and SDK logic using a simulated cookie jar and Web Locks API, not browser enforcement.
- Earlier pinned Go download was blocked by DNS. This follow-up now compiles all native packages and the Go/WASM provider with Go 1.27.5, but `make pq-interop`, `make pq-wasm-interop`, and `make pq-browser` remain unrun. OpenSSL ML-KEM-768 test-provider primitives were separately checked (1184-byte public key, 1088-byte ciphertext, 32-byte matching secret); this is not Go/JS PQ interoperability.
- Other browsers/platforms, remote backend/network, target systemd, distributed HA, external anti-rollback, long-duration edge/load/DoS, formal proofs, side channels and external audit remain unqualified. Strict entropy channel is not connected to HTTP. Local journal cannot detect malicious restoration of a valid older state.

**Release verdict:** functional research candidate; production cryptographic release blocked. See Tasks.md for release gate ownership and precise outstanding requirements.

# Current checkpoint-release validation (2026-12-09)

The earlier sections above are historical results from the preceding repository. The following tests were rerun for the current checkpoint release. Go 1.23.2, Node 22.16.0, OpenSSL 3.5.5, Nginx 1.26.3 and Apache 2.4.68 were available. No external service or production data was used.

| Current test | Result |
|---|---|
| `go test -race ./...`, `go vet ./...` | PASS |
| Current package statement coverage (`go test -race -cover ./...`) | core 78.1%; entropy 80.3%; rank 90.9%; leakage 100%; witness 83.0%. Cross-package execution is not included in these per-package numbers. |
| Direct HTTPS Node WebCrypto SDK, classical and PSK | 2/2 PASS |
| Nginx/Apache live reverse proxy regression | 10/10 PASS (HTTP, verified TLS, mTLS, classical/PSK/peer as applicable) |
| Three malformed HTTP framing probes in each proxy scenario | 30/30 returned rejection (400/501); not comprehensive desync or smuggling certification |
| Independent checkpoint tests | PASS: exact head, stale snapshot, duplicate owner, remote mTLS SAN/stream ACL, loss of acknowledgement, network outage poisoning, stream substitution and no-anchor downgrade rejection |
| Live separate-process witness CLI and Go HTTPS server | PASS: anchored credential and operation init, SDK operations and conflicts, two-directory ownership handoff, process SIGKILL, explicit offline fencing, stale revoked-credential snapshot rejection |
| Concurrent checkpoint acquisition | exactly 1 of 30 contenders admitted |
| Anchored research entropy cursor restore | rejected |
| Finite model | 946 reachable states; 6,680 transitions, no invariant violation (two modeled hosts, three slots, trusted witness, explicit external fencing) |
| Nonlinear/adaptive finite leakage tests | PASS |
| Loopback metrics handler | PASS |

## Bounded live ingress load

`python3 tests/proxies.py --load` ran the exact browser SDK in eight independent Node workers against each live reverse proxy, using verified backend mTLS. Each performed 200 sequential echo operations with 1 KiB or 16 KiB payloads (one quarter 16 KiB), verified byte-for-byte; each had its own simulated cookie jar and Web Locks. The harness increased the loopback record quota to 12,000/min. The results do not include a remote checkpoint authority, operation journaling or real browsers and are **not** capacity certification. Rates include worker startup/handshake/close; percentiles are request roundtrip only.

| Proxy | Records | Seconds | Records/s | p50 | p95 | p99 | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Nginx | 1,600 | 3.77 | 424.40 | 13.39 ms | 37.05 ms | 59.08 ms | 0 |
| Apache | 1,600 | 3.36 | 476.05 | 10.31 ms | 35.25 ms | 55.01 ms | 0 |

## Still blocked/not qualified

- At the time of this earlier report, `make pq-assets` failed because Go 1.23.2 excluded the Go 1.24+ WASM build-tagged source. The follow-up above records successful Go 1.27.5 native/WASM builds; independent interop, standardized KAT and browser execution remain unrun. Use a supported patched Go toolchain and `make release-qualify` for the full qualification matrix.
- Chromium: real navigation retest returned `net::ERR_BLOCKED_BY_ADMINISTRATOR`. No policy change attempted. Firefox, Playwright WebKit, Safari, mobile and real cookie/Web Locks qualification remain open. Node WebCrypto is not a real browser.
- A Python/OpenSSL readiness probe for the witness initially failed with a TLS bad-record-MAC error. It was replaced with a bounded TCP readiness probe; the actual Go mTLS client and CLI successfully exercised the witness and independent mTLS unit tests passed. This does not certify arbitrary Python mTLS clients.
- The reference witness is not itself rollback-proof or HA. Its independent trust domain, actual host fencing, target-network chaos, load, and operational restoration must be qualified. Two directories/processes on one machine are not two independently administered hosts. No transparent WebSocket streaming, scalable adaptive leakage or independently reviewed new trapdoor is implemented.
- The new qualification workflow is authored but not executed in CI. Independent cryptanalysis, formal AKE/composition proof, side-channel evaluation, penetration tests, sustained load and operational approval remain mandatory. See Tasks.md.
