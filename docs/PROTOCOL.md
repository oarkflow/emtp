# EMTP/1 wire and mathematical specification (experimental)

## Core hypothesis: receipt-bound split authority (RBSA)

A cookie is a routing capability, not a bearer authorization token. Record acceptance requires both an opaque browser cookie and authenticated possession of the current directional chain state. The next pair of chain states depends on the exact ciphertext receipt of BOTH messages. This couples the directions: independent message delivery is deliberately traded for ordered authenticated transactions. This is a proposed composition of known primitives, not a claim of original cryptographic mathematics or a proven authenticated key-exchange construction.

Let F(x1,...,xn) concatenate each xi prefixed with a four-byte unsigned big-endian length. Labels are exact UTF-8 bytes; n is an eight-byte big-endian unsigned integer; H = SHA-256; M(k,x) = HMAC-SHA256. E(k,info)=M(k,info||0x01), the one-block HKDF-Expand operation. Inputs must be bounded as in the server. JSON binary fields on the wire are canonical unpadded base64url; inner body is standard padded base64 (Go []byte JSON). No compression. Sequence is a JSON integer 0..1048575.

## Handshake

POST /emtp/hello, application/json, exact configured HTTPS Origin and Host, no cross-origin fetch. Client sends {suite,public,nonce,proof?}. P-256 public point is 65-byte uncompressed SEC1, nonce 32 bytes. Suites are `EMTP1-P256-HKDF-SHA256-A256GCM` or `EMTP1-P256-PSK-HKDF-SHA256-A256GCM`. In PSK mode proof = M(PSK,F("EMTP/1 hello proof",origin,suite,clientPublic,clientNonce)); classical mode omits proof. Server checks the configured suite exactly and checks PSK proof before creating state. A bounded replay cache rejects duplicate accepted hellos within the TTL window (including after session close); replay after cache expiry or process restart remains possible. Ingress quotas also apply. Server returns {suite,public,nonce,sid,proof} and a fresh 32-byte opaque cookie. SID is 16 random bytes encoded base64url. Both generate ephemeral ECDH keys; shared = P256-ECDH.

T=H(F("EMTP/1 handshake",origin,suite,clientPublic,serverPublic,clientNonce,serverNonce,sid))

PRK=M(T,F(shared,PSK)); classical PSK is zero length.

C0=E(PRK,"EMTP/1 client chain"); S0=E(PRK,"EMTP/1 server chain"); Q=E(PRK,"EMTP/1 confirmation").

Server proof=M(Q,F("EMTP/1 server proof",T)); client proof=M(Q,F("EMTP/1 client proof",T)), carried only on record zero. Client verifies proof before using the session. TLS authenticates the origin in classical mode; PSK proves group secret possession in secret mode. No public-key identity or signature claim.

## Transaction

POST /emtp/record: {sid,seq,data,proof?}. Ciphertext plaintext is {route,body}. AAD = F("EMTP/1 record",sid,"c2s","/emtp/record",n,empty). Response uses direction "s2c" and final binding H(requestCiphertext). For a chain K and AAD A:

- key = E(K,F("EMTP/1 record key",A)); nonce = first 12 bytes of E(K,F("EMTP/1 record nonce",A)); AES-256-GCM, tag 128 bits appended.
- Cookie lookup, session ID and exact sequence, client proof at sequence zero, and authenticated decryption MUST succeed before dispatch. Invalid records must not advance state.
- Response plaintext = {status,body}; status represents app result and is encrypted. Outer HTTP 200 indicates protocol-level success. Errors are generic plaintext transport rejections, not app results.
- For request ciphertext X and response ciphertext Y, D=F("EMTP/1 receipt ratchet",n,H(X),H(Y)). Then C[n+1]=M(C[n],D) and S[n+1]=M(S[n],D). Server commits before writing response. Client commits only after authenticating response. Previous chain states are discarded on a best-effort basis. No message key reuse for distinct plaintext under compliant client behavior.
- In-flight loss or ambiguous delivery: discard local state, establish new session; no retransmission of modified plaintext at the same sequence; no automatic business retry. Application side effects are NOT atomic with network delivery, and need external idempotency and reconciliation. The replay lock protects within one live session only.
- `emtp.close` is reserved and returns authenticated close, expires the cookie and destroys server state. Absolute expiration or sequence exhaustion also terminates state. Restart discards all sessions (no key rollback).

## Mathematical research direction

The receipt-linked ratchet is not post-compromise healing: known current chain values plus recorded future ciphertexts reveal all subsequent chain values. Fresh independent secret provisioning or a reviewed new handshake is needed for recovery. Classical ECDH alone is quantum-vulnerable; a high-entropy independently provisioned PSK gives a separate computational dependency, not a formal quantum-security proof. A build-gated ML-KEM hybrid source implementation is described below; qualification remains a pending gate. Perfect-secrecy transport requires independent one-time entropy at least as long as protected data plus information-theoretic authentication, secure allocation, and rollback protection. A separate experimental one-way entropy channel implements basic local consumption and authentication, not HTTP strict mode or external rollback protection.

The separate rank experiment computes H(AR|LR)=rank([L;A])-rank(L) for uniform R and fixed GF(2) linear maps, widths 1..64. Independence requires this to equal the number of extraction rows. It cannot measure unknown real-world leakage or establish security against adaptive/nonlinear leakage. It provides a testable basis for future entropy-budget work rather than silently treating estimated entropy as guaranteed secrecy.

## Per-device peer suite (extension)

`EMTP1-P256-PEER-PSK-HKDF-SHA256-A256GCM` is exclusive: no fallback. The client includes `credential` (1..128 ASCII alphanumeric, hyphen or underscore). Its value is public metadata. The server looks up a provisioned 32-byte secret and principal by ID, verifies proof before allocation, and binds the current credential generation to the session.

Peer proof = M(PSK,F("EMTP/1 peer hello proof",origin,suite,credential,clientPublic,clientNonce)).

Peer T = H(F("EMTP/1 peer handshake",origin,suite,credential,clientPublic,serverPublic,clientNonce,serverNonce,sid)).

All later derivation, confirmation and record equations are unchanged. Rotation/revocation invalidates subsequent admitted records; operations already admitted are not cancelled. Generation is server-side state, not a wire field. This is possession of a provisioned credential, not user authentication or formal AKE security proof.

## Proxy ingress (out of band)

Proxy authentication does not alter cryptographic wire format. Browser always uses public HTTPS origin. Go proxy mode separately requires exact immediate CIDR plus one `X-EMTP-Proxy-Token` (canonical base64url of independent 32 bytes), one `X-Forwarded-Proto: https` and one `X-EMTP-Client-IP` (literal IP). Proxy overwrites these, never accepts browser authority. `Guard` strips them from downstream application requests. Public origin remains in cryptographic transcript. See DEPLOYMENT.md.


## Hybrid peer extension (source implemented, qualification pending)

Suite: `EMTP1-P256-MLKEM768-PEER-PSK-HKDF-SHA256-A256GCM`.

Client creates a fresh ML-KEM-768 keypair and ephemeral P-256 pair. `kem_public` is canonical base64url of exactly 1184 bytes; client hello proof is:

```
HMAC(PSK, F("EMTP/1 pq peer hello proof", origin, suite, credential,
            clientPublic, clientNonce, kemPublic))
```

Server validates suite, lengths, peer proof and KEM public key, encapsulates to that key, returns `kem_ciphertext` (1088 bytes) along with existing welcome. Transcript:

```
T = H(F("EMTP/1 pq peer handshake", origin, suite, credential,
        clientPublic, serverPublic, clientNonce, serverNonce,
        kemPublic, kemCiphertext, sid))
PRK = HMAC(T, F(ecdhShared, kemShared, PSK))
```

Three independent fixed-length secrets enter the framed combiner; expand with existing distinct client/server/confirmation labels. Client decapsulates and verifies server confirmation before record dispatch; client confirmation is checked at first record. No silent suite substitution; non-hybrid profiles reject KEM public fields; `-require-pq` refuses old Go. Both the transcript and the peer proof bind KEM key; ciphertext is transcript-bound. Security of the combiner under active compromise of one component and overall AKE composition remains a research/independent review requirement. The KEM does not replace authentication, and a compromised origin can serve malicious JS. No ML-DSA or public-key identity signature mode is implemented.

## Operation extension (optional peer routes)

Request may include `operation_id` canonical base64url of 16 random bytes. It is inside AEAD. Configured routes require it, a peer principal and independent authorization. Others reject it. A stable key is H(F("EMTP operation identity", principal, route, operationID)). Body digest = SHA256(body bytes); identical bytes required. Pending must be durable before application invocation; completed status/body durable before returning. Reconnect with same ID and body to retrieve outcome after fresh authorization; conflict or pending -> encrypted 409; uncertain or unavailable -> 503. There is no distributed exact-once guarantee. `emtp.close` remains reserved; operation ID does not alter ratchet equations. Strict wire JSON rejects duplicate, case-variant, nested or unexpected fields and missing sequence.

## Independent state checkpoint extension

This is a backend state-management extension; the browser EMTP/1 packet encoding and receipt-ratchet wire format are unchanged. Credential and operation state can use EMTPJ02 anchored journals with the `checkpoint.Authority` interface. The separate mTLS witness API supports `acquire`, `check`, `advance`, and `release` on `/v1/checkpoint`. An advance requires the exclusive owner, exact previous head and one-step next sequence; durable acknowledgement precedes publishing an application mutation. `docs/CHECKPOINT.md` specifies the trust boundary, configuration and recovery. No transparent downgrade, automatic lease expiration, or live session migration is supported.

## Optional authenticated download routes

The wire format and receipt transition are unchanged. The application can opt into the bounded `emtp.download.meta` and `emtp.download.chunk` routes described in STREAMING.md. These are serial authenticated application records, not a new full-duplex wire protocol. All resource ACLs and revision immutability must be enforced by the provider. The current source is not yet qualified on the pinned Go 1.27.5 compiler.
