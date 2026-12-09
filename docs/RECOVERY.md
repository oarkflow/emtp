# Independently authorized fresh-secret recovery

The receipt ratchet alone cannot recover from compromise of its current state: anyone knowing the chain and observing subsequent public ciphertexts can follow the deterministic receipt evolution. Fresh independent secret input and authenticated delivery are required. This is not an automatic post-compromise recovery protocol.

## Trust boundary

The relying application must independently authenticate the account and device owner using a factor not compromised with the EMTP session (for example an independently protected passkey plus an approved recovery procedure). Never authorize recovery based only on the current session, cookie, current PSK, possession of an old receipt chain, or a client-supplied principal. There is deliberately no public EMTP recovery route.

1. Retrieve `store.CredentialVersion(deviceID)` through an authenticated administrative workflow. It returns ID, principal and generation, not the key.
2. Bind an independent, single-use approval reference to those exact fields. The approval callback must verify this reference, fresh authentication, principal and policy, and consume or otherwise prevent reuse of its approval.
3. `Recover(ctx, request, authorize)` verifies the observed version, calls the separate authorizer without holding the registry lock, then checks the exact version again under the lock. It checks the journal owner/head and generates a fresh 32-byte secret, rejecting races with concurrent recovery or revocation. The ordinary authenticated credential journal persists the replacement and approval reference before returning the secret.
4. Deliver the new secret through an independently authenticated, confidential provisioning channel. Never return it on the compromised EMTP session, put it into logs, browser persistent storage, or send it via URL. Clear the returned byte slice after delivery. Browser memory clearing is best-effort.
5. Reconnect with the fresh secret using the hybrid PQ handshake. Old generation sessions are rejected on subsequent admission. Already-admitted application effects are not canceled. If delivery is lost, perform a new independently authorized recovery against the new version; never restore the old key.

```go
version, ok := registry.CredentialVersion(deviceID)
if !ok { return errors.New("credential unavailable") }
key, next, err := registry.Recover(ctx, emtp.RecoveryRequest{
    Expected: version,
    Reference: independentlyIssuedApprovalID,
}, verifyIndependentRecoveryApproval)
if err != nil { return err }
defer clear(key)
return deliverThroughIndependentChannel(ctx, next, key)
```

`verifyIndependentRecoveryApproval` and `deliverThroughIndependentChannel` are application-specific integration points, not implemented account authentication or secret delivery services. The recovery reference is recorded in the encrypted journal; it is not a full operator audit system. A revoked credential cannot be reactivated by `Recover`; explicit independent administrative re-enrollment is required. Use anchored storage to reject rollback of credential generations. External approval replay prevention and durable business-side fencing remain the integrating application's responsibility.

## Hardened library constructor

`emtp.NewHardened(cfg)` forces hybrid PQ, requires the anchored durable peer registry and mandatory `AuthorizeRequest`, and requires an anchored operation ledger if one is configured. It rejects classical opt-in and shared PSK mode. `AuthorizeRequest` runs on each application request, including cached operation outcomes. It does not replace `AuthorizeOperation`, provider-specific resource policy or external identity assurance. Treat callback input as read-only. The standalone CLI remains a laboratory/test host and is not an account-login server. The caller still configures TLS/mTLS, witness separation, audit, credential enrollment, storage and target deployment.

Tests in `recovery_test.go` exercise denied/stale recovery, concurrent compare-and-swap, revocation during approval and old-session invalidation. Those Go tests must run on the pinned compiler; no current compile/test pass is claimed.
