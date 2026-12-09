# EMTP master implementation checklist and release gates

**Release decision: production cryptographic release BLOCKED.** This source candidate pins Go 1.27.5. No current Go compile, race test, native PQ, WASM, proxy or browser qualification was possible on that compiler because the official download failed DNS. Prior checkpoint tests remain historical evidence for the preceding source, not a pass for the current build. A checked item means the stated work exists and was tested where indicated.

## Current continuation (Go 1.27.5)
- [x] Verify official stable download listing and pin Go 1.27.5 in go.mod, Makefile and CI; remove legacy ML-KEM fallback.
- [x] Checksum-verifying user-local Linux/macOS installer and exact-version release guard; old toolchain rejection observed.
- [x] Exact Go 1.27.5 is available; `make check-go`, `go build ./...`, the runnable hardened example build, and `make pq-assets` passed in this environment.
- [ ] Run Go race/vet regression and the full test suite on Go 1.27.5.
- [x] Add native Go/WASM provider interoperability and hybrid Nginx/Apache mTLS harness source; Python/JS syntax checked.
- [ ] Execute the native/independent OpenSSL and Go WASM interop, hybrid reverse-proxy tests and all real browser tests on Go 1.27.5.
- [x] Independent Python-generated combiner/confirmation/receipt fixtures verified by actual browser SDK functions under Node WebCrypto; four single-input mutations alter extracted key.
- [ ] Run matching Go fixture test and standardized ML-KEM known-answer tests; independently analyze combiner/ratchet.
- [x] Add `NewHardened` policy constructor and common per-request authorization hook; source and tests authored.
- [ ] Qualify hardened constructor and cached outcome authorization on the pinned compiler, plus enforce target application MFA and route policy.
- [x] Add independently authorized active-credential generation-CAS recovery with fresh randomness, durable replacement reference and old-generation invalidation logic; source and tests authored.
- [ ] Run recovery race, revocation, old-session and restart tests on pinned compiler; integrate real independent account authentication, secret delivery and operator audit.
- [x] Add bounded pull-based read-only download gateway and browser ReadableStream helper; standalone Node SDK tests pass.
- [ ] Run Go upload/download gateway tests, full protected record and browser/proxy streaming integration, provider immutability qualification and resource load testing.
- [x] Add bounded, resumable staged-upload gateway and browser ReadableStream helper with sequential offset checks, per-request authorization hook, and application-owned commit/abort semantics.
- [ ] Implement and qualify WebSocket/full-duplex multiplexing and safe flow control; current record transport remains serial per session.

## Prior checkpoint engineering history (must be rerun on pinned toolchain)

## Core protocol and HTTP integration (verified)
- [x] Native Go, standard-library cryptography, browser WebCrypto, receipt-bound split authority (cookie locator plus key possession).
- [x] P-256 ephemeral exchange, explicit classical opt-in, exclusive PSK and peer PSK profiles, no silent downgrade.
- [x] Transcript confirmation, direction-separated HKDF/HMAC, AES-256-GCM, request/response binding, receipt evolution.
- [x] Strict sequence, concurrency rejection, authenticated close, expiry, resource limits and janitor.
- [x] HttpOnly, Secure, SameSite=Strict, host-only cookie, memory-only chains; exact Origin/Host and TLS boundary.
- [x] Strict flat JSON parsing: duplicate/case-variant/unknown fields, null sequence, missing sequence and nested values rejected; bounded parsing.
- [x] Authenticated ingress: immediate CIDR, separate proxy secret, public HTTPS and exact host; forwarding credential stripping.
- [x] Real Nginx/Apache HTTP and verified TLS backend integration, no cache/retry, body/time limits, spoof/bypass rejection.
- [x] Real Nginx/Apache mTLS backend integration; distinct client-auth CA and expected DNS SAN; missing and wrong-SAN client certificates rejected. Proxy token still required.
- [x] Bounded per-IP/global fixed-window quotas (IPv6 /64), handshake replay cache, busy-session rejection.
- [x] Per-device credentials and principal binding, generation/rotation/revoke; no subsequent admission after revoke.
- [x] Fixed-route authorized HTTP bridge, upstream redirects and external plaintext rejected, bounded response, server-generated operation reference if configured.
- [x] Deployment templates for Nginx, Apache, backend mTLS and systemd, including durable local state.

## Durable credentials and business operation gates
- [x] Encrypted authenticated local append journal with per-file keys, chained AAD and explicit create/open, private files/directories, exclusive file lock, sync-before-publish, corruption/torn record rejection.
- [x] Durable credential store, retired-key history, immutable credential-ID principal binding, generation persistence, fail-closed on mutation error.
- [x] Offline emtpctl init/issue/rotate/revoke (tested); Go embedding API supports dynamic changes behind application controls.
- [x] Durable operation ID bound to principal, route and exact request digest, explicit route authorization including cached outcomes, pending before dispatch and completed result before response.
- [x] Duplicate ID conflict, concurrent admission, cached response after reconnect/restart, uncertain 5xx pending and operator reconciliation, process SIGKILL pending-state recovery tested.
- [x] Browser SDK operation ID generation; no automatic business retry; Go SessionInfo operation reference and HTTP bridge forwarding of that server-derived reference.
- [ ] Integrate independent audited enrollment, account/MFA, operator authorization/audit and secure secret delivery in the target application. `examples/hardenedapp` now demonstrates the required integration contracts; it does not supply an identity provider.
- [ ] End-to-end transactional reconciliation with target application database, independently tested restore/backup policy, retention and journal compaction; at-most-once dispatch is not atomic exactly-once business effects.
- [x] Independent checkpoint authority reference: EMTPJ02 format binds stream, authenticated header, sequence and chain tip; durable CAS, explicit exclusive ownership, mTLS SAN/stream ACL; local and remote sync before publish.
- [x] Snapshot/truncation, stream replacement, missing anchor, competing owner, lost acknowledgement, partition poisoning and entropy rollback tests; separate-process witness integration passed.
- [ ] Qualify independently administered non-rollback witness infrastructure (or a hardware/consensus authority). Reference witness itself has a local journal and is not rollback-proof. Legacy EMTPJ01 journals are unanchored; no automatic migration/repair.
- [x] Controlled active-passive handoff with persistent owner, offline explicit fenced recovery, no timer takeover. Two separate directories/processes tested, including SIGKILL and stale snapshot rejection.
- [ ] Actual multi-host/network chaos, external host/application fencing, independently protected witness, consensus/automatic failover, active-active session routing and shared replay/rate-limit state. Restart invalidates live sessions. No cluster HA claim.

## Browser and PQ gates
- [x] Browser SDK Web Locks lifetime ownership to prevent competing same-origin cooperating tabs from replacing the cookie; explicit failure if API unavailable; reconnect/disconnect semantics. Node test mock verifies logic only.
- [x] Hybrid P-256 + ML-KEM-768 + peer PSK source, transcript/hello proof binding of KEM public and ciphertext, no silent suite substitution; native `crypto/mlkem` source.
- [x] Prior legacy build refused require-PQ; that fallback is now removed and current builds require Go 1.27.5.
- [x] Browser PQ provider API, same-origin Go WASM source/loader, explicit demo selection, build targets, Go hybrid test and independent OpenSSL test-only interoperability runner authored.
- [x] Compile native packages and Go/WASM ML-KEM provider on **pinned Go 1.27.5**.
- [ ] Run Go tests and validate native ML-KEM interoperability; Go/WASM interop, standardized vectors and browser qualification have NOT run here.
- [ ] Independently review hybrid combiner and AKE, verify standardized ML-KEM vectors and independent differential interoperability; current source is not certified PQ cryptography.
- [ ] Real Chromium, Firefox, WebKit and actual Safari/mobile browser cookie enforcement, Web Locks behavior, reload/expiry/reconnect, WASM/CSP matrix. Chromium retest blocked by administrator policy; Node WebCrypto is not browser certification.
- [ ] Account login, multi-device enrollment UI, automatic reviewed fresh-secret recovery, UX for revocation/expiry and inaccessible tabs; no automatic post-compromise healing.
- [x] Add runnable Go HTTPS local demo with browser UI for PQ connect, encrypted echo, staged upload, status, download and abort; `make pq-assets` and native build succeed.
- [x] Named bounded upload and download routes with browser ReadableStream helpers; no arbitrary HTTP tunnel.
- [ ] WebSocket/full-duplex and transparent HTTP integration if needed; current record requests remain serial per session.

## Mathematical research gates
- [x] Separate GF(2) linear leakage accounting experiment, exact rank and conditional entropy (fixed uniform source/linear leakage, <=64-bit width).
- [x] Isolated one-way independent entropy channel: fixed-size XOR masking, one-time 128-bit universal Toeplitz authentication, durable slot cursor, consume-before-return/verify, bounded slots and authorized local forward-only skip.
- [x] Research channel tests: restart, duplicate ownership, replay, tampered tag retirement, exhaustion and known hash vector; conditional secrecy and authentication proof sketch in MATHEMATICS.md.
- [ ] Secure physical provisioning and independently uniform secret sources, separate directions, anti-rollback and secret destruction qualification, browser/HTTP integration, loss/DoS policy and external review before strict profile can be enabled. Current entropy experiment NOT connected to HTTP.
- [x] Exact finite nonlinear/adaptive transcript leakage analyzer (uniform source up to 18 bits) with posterior Shannon entropy, worst/average min-entropy, guess probability and exact perfect-uniformity check; deterministic finite model only.
- [x] Bounded ownership/consumption state model: 946 states, 6,680 transitions, two hosts/three slots; no duplicate emission or overlapping owners under its assumptions.
- [ ] Originality/prior-art review, scalable/general adaptive leakage and quantum side information, new asymmetric primitive/trapdoor, reductions and independent cryptanalysis. No claim of a new proven primitive or general unbreakability.
- [ ] Formal/machine-checked AKE, record, ratchet, operation and strict channel composition proofs; side-channel and fault-injection qualification.

## Validation / operational release gates
- [x] Go race tests and vet; direct Node WebCrypto/HTTPS tests; ten live proxy scenarios (HTTP, TLS and mTLS); CLI smoke test; short fuzz tests 241,918 combined executions; isolated crypto microbenchmarks.
- [x] Reproducible build/test targets and all documented blockers in TEST_RESULTS.md.
- [ ] Current pinned-toolchain race/vet regression, direct Node WebCrypto, ten live proxy scenarios, malformed HTTP framing probes, concurrent live mTLS proxy load, loopback aggregate metrics and separate-process witness integration. Previous checkpoint results do not qualify the current source.
- [x] `make release-qualify` fail-closed supported-host preflight, explicit PQ test execution, independent interop, real browser engine matrix and load harness; CI source provided, not run in this environment.
- [ ] Sustained target-host ingress load, witness latency/capacity under remote traffic, distributed DoS, comprehensive HTTP desync/smuggling, proxy chain/CDN and multi-tenant quota testing; current bounded load is not capacity certification.
- [ ] Independent security review, side-channel analysis, comprehensive sustained fuzzing, penetration test, incident response and patch management.
- [x] Witness systemd template and checkpoint deployment/incident recovery runbook; loopback metrics handler tested.
- [ ] Target-host systemd/firewall, remote mTLS, CA and credential rotation/revocation drills, full monitoring/alerting, safe restore, audit and operational sign-off.
- [ ] Monitored isolated pilot, compliance/privacy assessment and independent production approval.

**Release policy:** do not advertise production readiness, perfect secrecy for HTTP, or quantum certification while required gates remain open. Never deploy unreviewed mathematical modules for real sensitive data. `make verify` covers local engineering tests; it cannot replace the external gates above.
