# EMTP/1 — receipt-bound browser transport

## Required Go 1.27.5 and current release status

The repository pins **Go 1.27.5**, the official stable download listed on 2026-12-09. The module, Makefile, and CI now require the pinned release. `make build` compiles the browser PQ assets before embedding them; the Go 1.23 fallback has been removed. Do not change `go.mod` to an older version to obtain a passing build. Official checksums: https://go.dev/dl/.

```sh
bash scripts/install-go.sh # Linux/macOS amd64 or arm64, non-root
export PATH="$HOME/.local/share/emtp/toolchains/go1.27.5/bin:$PATH"
make check-go
make js-test
make test
make build admin witness
make pq-interop pq-wasm-interop pq-proxies
make release-qualify
```

If a custom `EMTP_TOOLCHAIN_DIR` was used, follow the PATH printed by the installer. The exact patch pin is a reproducibility choice; update the pin, official checksums, CI and rerun qualification together when security updates are released.

**Current status:** Go 1.27.5 is available in this environment. The native packages and runnable hardened demo build, and `make pq-assets` compiles the Go/WASM ML-KEM provider. Race/vet, interop, live proxy and real browser qualification have not been rerun for this source. See [TEST_RESULTS.md](TEST_RESULTS.md).

New integration APIs:
- `NewHardened(Config)`: requires anchored durable peer credentials, mandatory request authorization and PQ; validates an anchored operation ledger when supplied. It does not certify the application, TLS listener or witness infrastructure.
- `CredentialStore.Recover`: independently authorized generation-CAS fresh-secret replacement, with a recovery reference in the journal. See [RECOVERY.md](docs/RECOVERY.md).
- `NewDownloadGateway` and `NewUploadGateway`, with `/download.js` and `/upload.js`: bounded authenticated pull downloads and staged uploads. The application supplies immutable readers and durable upload transactions; WebSocket multiplexing remains open. See [STREAMING.md](docs/STREAMING.md).
- [Hardened application example](examples/hardenedapp/README.md): includes a runnable local HTTPS browser demo (`go run ./examples/hardenedapp/cmd/demo`) and the production integration pattern for app-owned account/MFA policy, audit, business idempotency and secret delivery. The local demo is not a production identity provider or independent witness.
- `make pq-wasm-interop` exercises the compiled Go WASM via Node; `make pq-proxies` qualifies the hybrid profile via Nginx/Apache mTLS. Both require the pinned compiler.


## Independent checkpoint deployment (current release)

This repository now includes `emtp-witness`, an independently hosted mTLS checkpoint authority, and anchored credential, operation and experimental entropy journals. The new EMTPJ02 format prevents removing the checkpoint silently; old EMTPJ01 files cannot be upgraded in place. It implements durable head comparison and exclusive ownership, with operator-fenced active-passive handoff, not active-active clustering or autonomous failover. The witness must itself be outside the protected rollback domain.

- **[Checkpoint and recovery runbook](docs/CHECKPOINT.md)**: initialization, trust model, exact commands, handoff, incident response and recovery limitations.
- `make build admin witness`, `make witness-test`, `make load`, and `make release-qualify` (dedicated supported host; requires final ML-KEM tooling and real browser engines).
- `-require-checkpoint` and `-checkpoint-*` on the server; `emtpctl` supports anchored credential init/issue/revoke and `init-operations`. `-operation-journal`, `-operation-key-file`, and `-operation-checkpoint-stream` enable the durable echo demonstration. `-metrics-addr 127.0.0.1:9108` exposes aggregate counters only.
- Public Go APIs: `OpenCredentialStoreAnchored`, `OpenOperationLedgerAnchored`, and `research/entropy.OpenAnchored`. Unanchored APIs remain for legacy deployments only.
- `research/leakage` now measures exact finite nonlinear/adaptive transcript leakage; `research/model` contains a bounded control-flow model. These are not new validated ciphers.

**Production security approval remains blocked**: modern Go/PQ and real browsers are not qualified in this environment, witness independence must be operationally proven, and independent crypto/side-channel audit, actual cross-host failover and deployment tests remain open. See `Tasks.md` and `TEST_RESULTS.md`. The following original setup sections describe the base/legacy configurations; for new anchored deployments follow the checkpoint runbook.

A standalone Go deployment research candidate with a browser-native WebCrypto client, cookie-bound sessions, authenticated encrypted application records, and a receipt-linked two-direction ratchet. No third-party Go runtime modules or CGO. The optional experimental ML-KEM browser profile uses Go WASM, built from source. This is a functioning **security research release**, not an independently audited production cryptosystem. Do not use it to replace TLS or to protect real high-value data until the release gates in Tasks.md pass.

## Run locally

Requirements: pinned Go 1.27.5, OpenSSL, a browser. Node 22+ and Python 3 for interoperability tests. Python Playwright and Chromium for optional real browser tests.

```sh
# In the repository root; local development certificate only
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes -days 7 -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' \
  -keyout key.pem -out cert.pem
# Generate an independent 32-byte random secret; keep it out of logs and source control.
export EMTP_PSK="$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')"
go run ./cmd/emtp -cert cert.pem -key key.pem
```

Trust the local development certificate only in a dedicated test environment, then open `https://localhost:8443/`. Enter the provisioned secret (retrieve it from the environment via a trusted local workflow), select Connect, send messages, and Close. Do not distribute the PSK through the same potentially compromised channel you are trying to protect. Do not use the development certificate in production.

For a classical-only local test, unset `EMTP_PSK`, run with `-allow-classical`, and explicitly tick the classical checkbox. There is no automatic downgrade. Without a PSK or explicit classical opt-in the server refuses to start. Shared PSK mode uses one PSK per server instance; use only for a controlled peer group. The new exclusive peer mode uses separately provisioned per-device credentials, principal binding, rotation and revocation. Do not share a server-wide PSK with public website visitors.

## Browser SDK

Serve `web/client.js` from the same HTTPS origin (the demo embeds assets). Example in an external module permitted by the CSP:

```js
import {EMTPClient, utf8} from '/client.js';
const transport = new EMTPClient();
await transport.connect({secret: provisionedSecret});
const result = await transport.request('echo', utf8.encode('Hello'));
console.log(result.status, utf8.decode(result.body));
await transport.close();
```

`request` accepts bytes or a UTF-8 string. Only one request may be in flight per client. Routes and app status are inside the authenticated ciphertext. For per-device mode use `await transport.connect({credentialID: "device-01", secret: provisionedSecret})`. No keys in localStorage, sessionStorage, cookies, URLs, or service workers. Cookie is `__Host-emtp`, HttpOnly, Secure, SameSite=Strict, Path=/, host-only. Cookie lifetime is 15 minutes by default. A page reload loses memory-only chain state; reconnect. The SDK now holds a Web Locks exclusive origin-scoped lock for the session lifetime; a cooperating second tab receives an explicit error. Use a dedicated hostname (cookies are not port-scoped). Browsers without Web Locks fail closed. Reload loses the chain and releases the lock; use `disconnect()` to abandon local state without a network call. Never automatically retry a business operation after uncertain delivery. Configured peer routes can use the durable operation ledger below.

## Go integration

```go
s, err := emtp.New(emtp.Config{
    Origin: "https://secure.example.com",
    PSK: provisioned32ByteSecret,
    Handler: func(ctx context.Context, route string, body []byte) (int, []byte) {
        session, ok := emtp.SessionFromContext(ctx)
        if !ok { return 401, nil }
        // Application must separately authenticate the user and authorize each route.
        _ = session
        switch route {
        case "echo": return 200, body
        default: return 404, []byte("unknown route")
        }
    },
})
if err != nil { return err }
// Mount at /emtp/ on a direct TLS net/http server. Run janitor with app context.
// Call Close during shutdown after stopping incoming requests.
```

`SessionInfo` supplies session ID, suite, sequence and (only in peer mode) the provisioned credential ID, principal and generation. A principal is not account-level authorization. The demo exposes only echo/health. Never expose sensitive operations without account authentication, authorization and audit. The handler runs under the session lock; it must honor context, terminate promptly, and not re-enter the same session. Configure strict timeouts, request quotas and an ingress rate limiter. Explicit proxy mode supports Nginx and Apache TLS termination with an independently authenticated ingress hop, exact public Host/Origin, and loopback-only plaintext backend binding in the CLI; verified TLS and mutual TLS backends are also supported. See [deployment guide](docs/DEPLOYMENT.md). Browser TLS remains mandatory even in PSK mode. Terminating TLS does not itself make the JS delivery trustworthy against a compromised origin.

## Test and build

```sh
go test -race ./...
go vet ./...
go test -cover ./...
go test -run '^$' -fuzz FuzzDecode -fuzztime=10s
python3 tests/webcrypto.py
python3 tests/proxies.py  # real Nginx/Apache on Linux
# Optional real browser test, only where browser policies permit loopback:
python3 tests/browser.py
go build -trimpath -o emtp-server ./cmd/emtp
```

See `docs/PROTOCOL.md`, `docs/SECURITY.md`, `Tasks.md`, and `TEST_RESULTS.md`. `research/rank` is a separate exact GF(2) leakage-analysis experiment; it is not used as encryption.

## Reverse proxy and existing HTTP applications

See [DEPLOYMENT.md](docs/DEPLOYMENT.md) for Nginx and Apache configurations, systemd service, verified TLS backend, per-device registry and allowlisted HTTP bridge integration. `Server.Guard` protects SDK/static and protocol traffic; `Server.ServeHTTP` also validates ingress if mounted alone. `NewHTTPBridge` requires peer-mode identity and an application authorization function for every mapped route. Standard HTTP traffic is not automatically encrypted by EMTP.


## Durable per-device credential administration

Linux/macOS/FreeBSD source support; only Linux tested here. Use a private local filesystem (0700 parent, 0600 files); never NFS, copied state, or shared writers. The registry is an AES-GCM append journal with per-file domain-separated keys, authenticated header, record sequence and previous-record digest. Each mutation fsyncs before becoming visible. Retired keys and ID ownership are kept. Corrupt/torn state fails closed. File lock gives exclusive local ownership, not distributed consensus. An older complete journal can still be restored undetected; do not restore old state without revoking all affected credentials out of band. Ledger keys must be independent and protected. No secure erasure claim.

```sh
make build admin
umask 077
mkdir -m 700 state
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > state/registry.key
./emtpctl -journal state/credentials.journal -key-file state/registry.key init
# Output is the NEW device secret. Capture securely and provision separately.
./emtpctl -journal state/credentials.journal -key-file state/registry.key -id device-01 -principal account-01 issue
./emtp-server -cert cert.pem -key key.pem -credential-journal state/credentials.journal -credential-key-file state/registry.key
```

Stop the service before offline `issue` (same ID + principal rotates) or `revoke` (`-id device-01 revoke`). An embedding service can call `store.Put` and `store.Revoke` online behind an authenticated management workflow. Never expose these as unauthenticated HTTP endpoints. An existing static JSON registry is still accepted for compatibility; it does not preserve history across restart. Journal creation is explicit; never initialize a missing journal as a recovery procedure. The journal limit is 128 MiB; design a reviewed archival/migration policy before capacity is exhausted. Account/MFA, operator audit and secure device enrollment remain application responsibilities.

## Durable business-operation reconciliation

Only explicit per-peer routes with an authorization callback may use operation IDs. Example (Go library integration):

```go
ledger, err := emtp.OpenOperationLedger("state/operations.journal", independentLedgerKey, false)
if err != nil { return err }
defer ledger.Close()
// Initial creation is an explicit admin step: call OpenOperationLedger(..., true)
// once and close it before starting the service.
server, err := emtp.New(emtp.Config{
    Origin: "https://secure.example.com", Credentials: store,
    Operations: ledger,
    OperationRoutes: map[string]bool{"orders.create": true},
    AuthorizeOperation: authorizeRoute, // same signature as BridgeAuthorizer
    Handler: applicationHandler,
})
```

```js
import {EMTPClient, utf8, newOperationID} from '/client.js';
const client = new EMTPClient();
await client.connect({credentialID:'device-01', secret: provisionedSecret});
const operationID = newOperationID(); // save this non-secret ID in application state
const payload = utf8.encode(JSON.stringify({productId: 42}));
const result = await client.request('orders.create', payload, {operationID});
```

The server binds ID to principal, route and request digest; it persists pending before dispatch and result before response. Repeated ID + same bytes returns the authenticated cached outcome after reauthorization; different bytes return 409. In-flight or uncertain operations stay pending; 5xx returns 503 (uncertain); reconnect with the same ID to query outcome, never use a new ID for the same unresolved business action. `SessionInfo.OperationRef` is a stable digest to correlate with application records; bridge passes `X-EMTP-Operation-Ref` (not client-controlled). `ResolvePending` is an administrative API for verified outcomes only; it refuses active operations. This is **at-most-once dispatch from one non-rolled-back journal**, not atomic exactly-once side effects with a database or remote service. Ledger retains completed results, including sensitive response data; configure retention policy outside this prototype; no automatic deletion/compaction. Bound is 100,000 entries or 128 MiB. No silent retry after ambiguous transport delivery.

## Optional ML-KEM-768 + P-256 + peer PSK profile (qualification pending)

The standard `crypto/mlkem` package is a mandatory native compile dependency; there is no old-toolchain fallback. The hybrid suite still requires explicit server and client selection. Native and WASM builds now compile with Go 1.27.5; interoperability, standardized vectors and browser qualification remain open. Before even pilot use, run:

```sh
go version
make pq-assets
make test pq-interop pq-browser proxies
make build admin
./emtp-server -cert cert.pem -key key.pem -credential-journal state/credentials.journal -credential-key-file state/registry.key -require-pq
```

`pq-interop` requires Node 22+, Python, OpenSSL 3.5+ as an independent test-only ML-KEM provider. `pq-browser` uses the actual compiled Go WASM. Browser app imports `loadMLKEM768` from `/pq.js`, then `connect({credentialID, secret, pqProvider: await loadMLKEM768()})`; the demo has an explicit PQ checkbox. No auto-negotiation/fallback. PQ code uses standardized primitives but the composition is not independently reviewed; do not claim certified quantum security. See [protocol](docs/PROTOCOL.md).

## Independent entropy channel (research only)

`research/entropy` uses pre-provisioned independent secret pad files, fixed-size payloads, one-time universal authentication and durable cursor consumption. It is intentionally not wired into the public HTTP server or enabled by the browser SDK. See [mathematical model](docs/MATHEMATICS.md). The test generator uses OS randomness for reproducibility; it is not evidence of information-theoretic entropy. Do not confuse a short CSPRNG seed with independent pad material.

## Release validation

`make verify` requires Go 1.27.5 and runs reference tests (Go race/vet, direct HTTPS, live proxy tests and JS tests); `make pq-interop`, `make pq-wasm-interop`, `make pq-proxies` and `make pq-browser` require the same pinned toolchain. `make browser` requires an environment that permits local browser navigation. No release gate is satisfied solely by a source file or passing unit tests. Refer to [Tasks.md](Tasks.md) for blocking external certification, rollback and distributed ownership work.
