# Threat model and security boundaries

Status: experimental; no independent cryptanalysis, formal proof or penetration test. Neither the protocol nor its primitives are claimed to be unbreakable. Do not market it as a new proven cipher, PQ public-key scheme, or a replacement for TLS.

## Designed defenses

- Cookie theft alone does not let an attacker construct new valid records. Captured valid records may still be raced/relayed; the live session dispatches a sequence at most once.
- Header/context substitution, direction reflection and response swapping are addressed by domain-separated AAD including SID, direction, sequence, endpoint and request digest for responses.
- Exact Origin/Host, TLS requirement, strict content type, HttpOnly/Secure/SameSite cookie, CSP, no CORS and no caching reduce cross-site attacks. No defense against malicious same-origin code, browser extensions, XSS, compromised JS delivery or endpoint malware.
- Ephemeral ECDH and one-way chains aim to reduce retrospective compromise if prior secrets are unavailable. No physical or guaranteed secure erasure in Go/JS. PSK + future ECDH break can expose archived sessions if PSK later leaks. No information-theoretic claim.
- Bounded sessions, body limits, 64 concurrent protocol operations, expiry, cleanup and generic errors mitigate simple resource abuse. They do not eliminate DoS; the implemented fixed-window quotas and bounded hello replay cache help but do not eliminate distributed DoS. Add edge limits, monitoring and load tests.

## Deployment boundaries

Use supported patched Go, TLS 1.3 and trusted certificates, dedicated origin, HTTPS delivery of immutable reviewed JS, restrictive CSP, OS process isolation, disabled crash dumps where appropriate, managed secret storage, redacted logs, external rate limiting and separate application authentication. Do not store PSKs in frontend assets, URLs or cookies. Shared server-wide PSK allows any member to impersonate another member at the group-secret level and has no per-user revocation. Use shared PSK only in controlled pilot. The exclusive peer mode supports per-device secrets, principal binding and revocation/rotation within a process. An encrypted durable registry with exclusive local ownership and retired-key history is available; account login/MFA, audit and business authorization still require integration and review.

One process owns a session; no persistence/HA. Do not route one session to independent replicas without affinity. Process crash invalidates sessions. Do not persist chain states without atomic compare-and-swap, durable replay state, rollback protection and crash testing. Cooperating same-origin SDK instances use Web Locks to avoid cookie replacement; separate origins on the same hostname (including ports) can still conflict. Bounded upload/download helpers stream application payloads over sequential records; they do not add WebSocket, full-duplex multiplexing, transparent HTTP middleware, third-party cookie support, OAuth or automatic cross-origin compatibility. HTTP metadata and ciphertext size remain visible to the application gateway; TLS protects network metadata only to its endpoints. No endpoint confidentiality from the server.

No release until formal security analysis, independently reviewed implementation, browser matrix, per-user key lifecycle, attack testing, ingress limits, current TLS qualification and operational recovery are complete. Report issues to the project maintainer privately; do not publish secrets or production traces.

## Reverse proxy and bridge trust

Proxy mode requires a matching immediate peer CIDR, separate random 32-byte proxy token, exact `https` assertion, single valid proxy-supplied client IP and exact public Host/Origin. Guard strips standard forwarding and token headers before application dispatch. A trusted edge must overwrite all authority headers. The token is not a session key, and compromise of the proxy remains in scope as origin compromise, including malicious JS delivery. TLS backend verification is mandatory off-host; optional backend mTLS requires a verified client certificate and exact configured DNS SAN. Loopback HTTP is only acceptable on a controlled host. The bridge only maps named peer-authorized routes to fixed configured URLs; upstream plaintext and application authorization remain trusted. No transparent proxy or arbitrary destinations. Fixed-window IP quotas and replay cache are bounded and in-memory, not a proof against distributed attack or reboot replay.


## Durable state and recovery

Journal AEAD and header MAC use separately derived per-file keys. Records bind sequence and previous ciphertext digest. File permissions, local flock, authenticated parsing and sync-before-publish protect against accidental overlap and many corruption cases. They do NOT protect against malicious storage rollback, deletion of a valid final record, filesystem lies, host compromise, or cloning. The store does not restore an old session ratchet. Restart creates a new session; incomplete business operations fail closed. Do not recreate missing journals or put them on NFS. Deployment must add independent monotonic state and external backups/reconciliation policies before high-value use.

The operation ledger requires fresh route authorization even for cached outcomes. It prevents repeat dispatch in one intact journal and does not promise distributed exactly-once semantics. An application must maintain its own transaction/operation reference and reconcile uncertain side effects. Retained results require access and retention controls. A browser cannot choose the upstream operation reference; only authenticated routes get a server-derived value. No automatic retry or recovery from active key compromise is implied.

ML-KEM source is build-gated and requires peer PSK in addition to ECDH and a KEM secret. Old Go refuses PQ. Qualification of the newer toolchain and browser/WASM is pending. The combiner and receipt ratchet have no independent compositional proof. `research/entropy` is a separate one-way strict-mode experiment; its mathematical assumptions do not carry over to HTTP. Details in MATHEMATICS.md.

## Anchored state security boundary

See [CHECKPOINT.md](CHECKPOINT.md). Anchored journals refuse to operate with a stale checkpoint, competing owner or uncertain commit. Each durable mutation is confirmed by both local fsync and a remote durable compare-and-advance. Removal of the anchor or substitution of the stream is rejected by EMTPJ02. Credential admissions and cached operation reads check remote ownership. A reference witness has its own single-owner local journal and requires independently controlled non-rollback storage; if that witness is rolled back or compromised, the protection is lost. This is not live process memory rollback defense or Byzantine consensus. External fencing and downstream business reconciliation remain essential. No automatic failover, automatic recovery or unreviewed crypto mode is enabled.

## Latest toolchain continuation

The candidate pins Go 1.27.5 and removes the obsolete ML-KEM fallback. `NewHardened` enforces minimum anchored/PQ/authorization configuration; see RECOVERY.md. The generation-CAS recovery API is not self-healing cryptography and requires external independent account proof and secret delivery. Read-only segmented downloads rely on an authorized immutable resource provider; see STREAMING.md. No current Go compile or full-stack test is claimed until QUALIFICATION.md succeeds on the pinned toolchain. Prior test results are historical.
