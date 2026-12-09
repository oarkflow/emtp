# Independent checkpoint and ownership authority

## Guarantee and scope

EMTPJ02 is the anchored journal format. It binds the stream ID, the journal's authenticated header (including random file identity), record count and authenticated chain tip. The separate witness implements linearizable compare-and-advance with a persistent exclusive owner. The protected host cannot silently reopen an anchored file with the unanchored API or a different stream. Existing EMTPJ01 files remain readable only in legacy mode; there is no automatic conversion. Start a new anchored deployment after an independently authenticated credential re-enrollment and reconciliation of all old pending operations. A rollback adversary capable of replacing the executable/configuration with a legacy version must be excluded by deployment controls, including `-require-checkpoint` in immutable configuration.

For sequence i and final authenticated record digest P_i, the public checkpoint is

    H_i = SHA256("EMTP checkpoint head v1" || authenticated_header || BE64(i) || P_i)

The initial P_0 is zero. The checkpoint reveals the record count and digest, not journal plaintext or encryption keys. Stream identity is independently bound inside the header domain. Security of the checkpoint is computational, not information-theoretic.

For each mutation: (1) verify current owner/head with authority, (2) append authenticated encrypted record, (3) fsync local file, (4) CAS witness from (i,H_i) to (i+1,H_{i+1}), (5) wait for durable witness acknowledgement, (6) publish the new local state. No operation dispatch or entropy ciphertext is returned before both commits. The server also checks anchored credential authority on lookup/admission and anchored ledger authority before cached results/admission. Revocation does not undo already admitted operations. Any checkpoint failure poisons the open journal. No automatic retry or fallback. Clean shutdown releases ownership only for an unfailed journal. A lost response during acquisition/advance/release can require operator reconciliation.

The reference witness has one writer and its own authenticated local journal. It is NOT Byzantine fault tolerant, consensus-replicated, or independently anti-rollback. Its disk, key, configuration, certificate authority, administrators and backups MUST be in an independently controlled non-rollback domain. If that witness is restored to an older snapshot or compromised, the guarantee fails. Use a separately qualified monotonic/consensus authority implementing `checkpoint.Authority` for higher assurance. An ordinary second VM with the same snapshot administrator does not satisfy this assumption. It is safe only against rollback of the protected journal while the witness remains trustworthy. Neither an attacker controlling running processes nor a compromised browser is addressed.

## Deploy

Build with a supported patched Go toolchain:

    make build admin witness

Create two private storage locations on independent hosts, permissions 0700, and distinct base64url 32-byte journal keys (0600). Configure a dedicated witness server CA and dedicated client CA; client certificates must have explicit DNS SANs and clientAuth usage. Protect keys separately. The witness listener is private network only and uses TLS 1.3 mTLS, not a reverse proxy. The witness ACL is a JSON object mapping verified client DNS SANs to streams, e.g.

    {"emtp-node-a.internal":["site-credentials","site-operations"],"emtp-node-b.internal":["site-credentials","site-operations"]}

Restrict network access and protect the ACL from modification. An authorized writer is trusted for its streams. Do not share those certificates across applications/tenants. No owner IDs, state inspection or forced recovery are exposed by the network API. A trusted client can attempt to register or advance its allowed streams; do not grant that trust to the browser.

On witness host:

    ./emtp-witness -journal /var/lib/emtp-witness/state.journal -key-file /etc/emtp-witness/state.key init
    ./emtp-witness -journal /var/lib/emtp-witness/state.journal -key-file /etc/emtp-witness/state.key \
      -addr 10.0.0.10:9443 -cert /etc/emtp-witness/server.pem -key /etc/emtp-witness/server.key \
      -client-ca /etc/emtp-witness/client-ca.pem -acl /etc/emtp-witness/acl.json serve

On application host define shell arguments (Bash) for each stream:

    common=(-checkpoint-url https://witness.internal:9443/v1/checkpoint 
      -checkpoint-ca /etc/emtp/witness-ca.pem -checkpoint-cert /etc/emtp/node.pem 
      -checkpoint-key /etc/emtp/node.key)
    ./emtpctl -journal state/credentials.journal -key-file state/registry.key "${common[@]}" -checkpoint-stream site-credentials init
    ./emtpctl -journal state/credentials.journal -key-file state/registry.key "${common[@]}" -checkpoint-stream site-credentials -id device-01 -principal account-01 issue
    ./emtpctl -journal state/operations.journal -key-file state/operation.key "${common[@]}" -checkpoint-stream site-operations init-operations

Use normal direct or Nginx/Apache mTLS deployment flags, additionally:

    -credential-journal state/credentials.journal -credential-key-file state/registry.key 
    -require-checkpoint -checkpoint-stream site-credentials 
    -checkpoint-url https://witness.internal:9443/v1/checkpoint 
    -checkpoint-ca /etc/emtp/witness-ca.pem -checkpoint-cert /etc/emtp/node.pem -checkpoint-key /etc/emtp/node.key

These flags are shown as an argument fragment, not a complete shell command. The demo optionally supports durable `echo` operation IDs using `-operation-journal state/operations.journal -operation-key-file state/operation.key -operation-checkpoint-stream site-operations`. If enabled, ordinary demo echo calls must supply an operation ID; see SDK example. Real applications use `OpenOperationLedgerAnchored` and their own authorization/reconciliation. `-metrics-addr 127.0.0.1:9108` serves aggregate counters only, on a separate loopback listener. Do not route it through the public proxy.

## Handoff and recovery

1. Cleanly stop current EMTP, wait for in-flight handlers to finish and verify release of each stream. Never assume a shutdown timeout stopped external side effects. Take the latest exact journal files using a secure, authenticated channel; copy only closed files, preserve permissions, ensure independent journal key access. Keep previous host fenced. Start replacement with the same stream IDs and exact latest journals; it will obtain new owner tokens. All live browser sessions are invalidated and require reconnect. Two independent streams acquire separately; partial startup failure may leave ownership and require recovery. This is **active-passive with operator handoff**, not active-active or automatic failover.
2. After crash or uncertainty, do not use a lease timeout to take over. Physically/network fence the old host and all process copies (including downstream application access); revoke old mTLS identity if compromised. Stop the witness service for offline administration. Run `emtp-witness` with journal/key flags and `-stream site-credentials inspect` to obtain head and owner. Record operator authorization and recovery evidence externally. Only after fencing, run `-stream site-credentials -owner EXACT_OWNER -confirm-externally-fenced release-fenced`. Repeat for each affected stream. Restart witness. An exact-head journal can acquire. A stale or ahead journal cannot acquire; never reset witness or truncate a journal to force progress. If local commit succeeded but witness did not advance, preserve both logs and treat as a security incident; the reference deliberately has no auto repair. Reconcile application side effects; use new credential/operation namespace only after independent audit/re-enrollment and a plan that prevents duplicate business effects. Never reuse entropy material; destroy/reprovision the whole affected channel if exact state is not provable.
3. If witness unavailable, access fails closed; no fallback to legacy. Capacity is bounded (128 MiB journal, 10k streams). Monitor disk before saturation. No online compaction, retention or consensus backup is implemented. A reference witness is a single availability dependency; keep its state independent and never restore stale copies. Target-host disaster recovery and actual multi-host partitions must be qualified.

## Validation

`make witness-test` starts a real separate-process witness and Go HTTPS server, mTLS clients, CLI and browser SDK under Node; models two hosts with separate directories. Unit tests cover independent authority reopen, snapshots, stream substitution, missing anchor, concurrent acquire, wrong SAN/stream, lost acknowledgement, outage, and entropy cursor rollback. The finite model explores two owners and three slots, including crashes and fenced recovery. These are not independent cryptographic or HA certification.
