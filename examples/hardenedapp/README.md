# Hardened application integration example

`integration.go` is the application boundary for an EMTP deployment. It shows
how to wire `NewHardened` to live account policy, fail-closed audit, and a
business handler. It deliberately does not fake account login or MFA: those
must come from the target application's identity system. The example package
is a composition pattern, not a deployable identity provider or production
approval.

## Run the browser demo

From the repository root, build the same-origin ML-KEM WASM asset and start the
demo. On first launch it creates a localhost-only self-signed TLS certificate,
a single-device credential, and a local checkpoint:

```sh
make pq-assets
go run ./examples/hardenedapp/cmd/demo
```

Open `https://localhost:8443/hardened-example`, accept the local certificate
warning for this demo, and paste the secret shown by
`cat .hardened-demo/demo.secret`. The browser page connects with the required hybrid
suite, sends an encrypted echo, uploads a selected file, checks its staged
offset, and downloads or aborts it. The demo's browser fallback collects at
most 64 MiB into a Blob; the SDK itself remains pull-based.

The generated certificate and demo state are under `.hardened-demo/`. You can
also supply your own certificate with `-cert` and `-key`. The demo uses the repository's local
witness in the same rollback domain and a fixed `demo-user` policy. It has no
real login, MFA, independent audit service, independent witness, or production
secret-delivery workflow. Delete that directory only while the demo is stopped
to start over. It demonstrates the browser and API wiring, not deployment
assurance.

## Required pieces

1. **Identity and authorization.** Implement `Policy` using the application's
   authenticated account state. Map the EMTP credential principal to a device
   and account in trusted server-side storage. Check account status, device
   revocation, route grants and any required recent MFA on every request,
   including cached operation responses. Never derive account identity from
   request JSON or trust the EMTP principal as a login.
2. **Independent audit.** Implement `Audit.Record` as a durable write to an
   independently protected audit service. The example fails closed if an
   authorization decision cannot be audited. Audit access to recovery and
   enrollment through the same or stronger administrative channel.
3. **Anchored state.** Open credential and operation journals with separate
   keys and separate streams at a checkpoint authority administered outside
   the application host's rollback domain. Use `checkpoint.NewClient` with a
   dedicated client certificate and CA. Do not use the in-process witness
   test store in a deployment.
4. **Business idempotency.** For a route such as `orders.create`, persist the
   `SessionInfo.OperationRef` in the target database in the same transaction
   as the order and its outbox event. Add a unique constraint on that reference.
   On a duplicate reference, return the already committed outcome. Reconcile
   EMTP pending entries against that database before calling
   `OperationLedger.ResolvePending`; this is what closes the gap between the
   EMTP journal and business database. EMTP alone only prevents repeat
   dispatch from its own non-rolled-back ledger.
5. **Secret provisioning and recovery.** Issue device secrets only after an
   independently authenticated enrollment. Deliver them through a separate
   confidential channel. Recovery must consume a single-use approval after
   fresh independent authentication, call `CredentialStore.Recover`, then
   deliver the fresh key through that separate channel. Never return a secret
   over the compromised EMTP session or restore the old key after delivery
   failure.
6. **Transport and operations.** Expose `/emtp/` only on a TLS 1.3 listener
   behind the reviewed deployment boundary. Use the provided ingress checks
   when terminating TLS at a proxy. Set server read/header/idle timeouts,
   enforce host firewall rules, keep keys out of logs and backups, and monitor
   checkpoint latency, journal capacity, rejected requests and audit failures.

The `Application.Handle` adapter should dispatch a fixed route allowlist. Its
database calls must honor context cancellation and impose their own limits.
For large files, compose `NewUploadGateway` and `NewDownloadGateway` around the
application handler. Upload staging must durably enforce offsets and publish
only on commit; download readers must address immutable snapshots. Neither
gateway makes a mutable filesystem path safe by itself.

For a mutating route, the target database adapter should accept the server
provided operation reference and commit it with the business effect:

```go
func (a *App) Handle(ctx context.Context, route string, body []byte) (int, []byte) {
    info, ok := emtp.SessionFromContext(ctx)
    if !ok || info.Principal == "" { return 401, nil }
    if route != "orders.create" || info.OperationRef == "" { return 400, nil }
    // One DB transaction inserts a unique operation_ref, creates the order
    // and outbox row, and stores the response. A uniqueness conflict returns
    // the stored response; it never repeats the business effect.
    status, response, err := a.db.CreateOrderOnce(ctx, info.Principal, info.OperationRef, body)
    if err != nil { return 503, nil }
    return status, response
}
```

Do not use the client operation ID as a database authorization token. The
ledger's `OperationRef` is a stable correlation key derived by the server; the
account policy still runs before every dispatch and cached response.

## Composition sketch

Provision journals offline first. At runtime, the deployment bootstrap loads
independent journal keys from a protected secret manager, validates the
witness CA/client certificate, opens the two distinct anchored streams, and
fails startup if either stream is unavailable or stale:

```go
authority, err := checkpoint.NewClient(witnessURL, witnessRoots, witnessClientCert)
if err != nil { return err }
credentialStore, err := emtp.OpenCredentialStoreAnchored(
    credentialJournal, credentialKey, false,
    &checkpoint.Config{Authority: authority, Stream: "site-credentials"},
)
if err != nil { return err }
defer credentialStore.Close()
operationLedger, err := emtp.OpenOperationLedgerAnchored(
    operationJournal, operationKey, false,
    &checkpoint.Config{Authority: authority, Stream: "site-operations"},
)
if err != nil { return err }
defer operationLedger.Close()
```

The deployment-specific bootstrap then creates policy/audit/database adapters
and composes the server:

```go
handler, err := emtp.NewUploadGateway(beginUpload, openUpload, authorizeUpload, app.Handle)
if err != nil { return err }
handler, err = emtp.NewDownloadGateway(openSnapshot, handler)
if err != nil { return err }
gatewayApp := hardenedapp.ApplicationFunc(handler)

server, err := hardenedapp.NewServer("https://secure.example.com",
    credentialStore, operationLedger, policy, audit, gatewayApp,
    map[string]bool{"orders.create": true})
```

`NewServer` adds audit wrappers around policy callbacks and the entire gateway
handler chain. Enroll, rotate and revoke through an independently authenticated
administration service, never an unauthenticated EMTP route.

## Qualification limits

This example does not provide an account system, MFA, hardware-backed
checkpoint, transactional database adapter, secret delivery service, browser
enrollment UI, or production deployment. These are explicit target-application
and operational tasks. The Go 1.27.5 build and full browser/proxy matrix must
also pass on the supported qualification host before release.
