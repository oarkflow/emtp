# EMTP reverse-proxy deployment

This is a deployment-qualified **research candidate**, not a cryptographically certified production release. Use an isolated pilot until Tasks.md release gates pass. Public HTTPS is mandatory. The default backend CLI is direct TLS; proxy mode is explicit. The proxy terminates public TLS and forwards opaque EMTP records, but controls the delivered JavaScript and sees cookies, timing and sizes. It is trusted, not an adversarial party from which EMTP promises confidentiality.

## Topologies

1. Browser -> Go TLS (direct; no trust of forwarded headers).
2. Browser -> Nginx or Apache TLS -> Go HTTP on **literal loopback only**. The same host must be controlled and isolated. A separate random proxy token plus the immediate TCP peer CIDR and exact forwarded HTTPS scheme authorize ingress. Never expose this backend publicly or on a shared/untrusted network.
3. Browser -> proxy TLS -> Go TLS with verified backend certificate and the same ingress token/CIDR checks. Use this for a different host; restrict the backend port to the trusted proxy via firewall/security group. The Go CLI refuses non-loopback plaintext backend binding. Backend mTLS is not implemented in this candidate; the independent proxy token authenticates the proxy at the application layer.
4. Browser -> edge -> EMTP -> existing HTTP application via explicitly allowed bridge routes. Bridge terminates the application encryption and sends plaintext to trusted upstream; HTTP allowed only on literal loopback. Existing applications must authorize their own business operations where applicable.

## Common installation

Build with the pinned Go 1.27.5 toolchain; use `scripts/install-go.sh` and `make check-go`. The current candidate has not compiled on the pinned toolchain because the download was blocked. The earlier checkpoint results were obtained on a different toolchain and are historical. Use a dedicated origin such as `https://secure.example.com`, valid public certificate, no cross-origin API access, and a single Go process per origin. Do not load-balance records across independent processes. Restart invalidates all sessions; a dropped response requires reconnect and application reconciliation, not automatic replay.

```sh
# From the project root
make test
make proxies  # Linux; real nginx/apache2, Go, Node 22+, OpenSSL, Python 3
make build
sudo install -m 0755 emtp-server /usr/local/bin/emtp-server
sudo install -d -m 0700 /etc/emtp/secrets
# Run following commands as root, in a controlled environment; never print credentials.
umask 077
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > /etc/emtp/secrets/proxy-token
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n' > /etc/emtp/secrets/psk
```

The shared PSK is for controlled demonstrations only; use independent per-device credentials for a multi-user pilot. Example JSON schema (replace the placeholder with a separately generated, independently provisioned base64url 32-byte secret):

```json
[{"id":"device-01","principal":"account-01","secret":"REPLACE_WITH_INDEPENDENT_32_BYTE_SECRET_BASE64URL"}]
```

Save as `/etc/emtp/secrets/credentials.json` with mode 0600, accessible only to the service via a protected mechanism (e.g. systemd LoadCredential). A credential ID is a public identifier on the handshake; use an opaque pseudonymous ID, not email or legal name. Deliver secrets out of band through a trusted provisioning flow; no URLs, cookies, local storage, static JS, logs or low-entropy passwords. The CLI loads registry at startup; replacing file requires restart. Embedded Go servers can rotate/revoke with `CredentialStore.Put`/`Revoke`; operations already admitted are not cancelled. Do not reuse retired keys. Principal binding is cryptographic device identity, not account login, MFA or business authorization.

Example invocation (service must have permission to read credentials):

```sh
/usr/local/bin/emtp-server \
  -ingress proxy -addr 127.0.0.1:8080 \
  -origin https://secure.example.com \
  -trusted-proxies 127.0.0.1/32 \
  -proxy-token-file /etc/emtp/secrets/proxy-token \
  -credentials-file /etc/emtp/secrets/credentials.json
```

For a single shared-PSK demo, substitute `-psk-file /etc/emtp/secrets/psk`. Never combine modes. The supplied systemd template is for per-device mode; create a dedicated `emtp` service user and substitute actual paths/origin. `LoadCredential` makes protected files available to the service without opening the source directory. Use a supported systemd version. Do not run as root.

## Nginx setup

Install `deploy/nginx/emtp.conf` in `/etc/nginx/conf.d/` and `deploy/nginx/emtp-upstream.inc` in `/etc/nginx/`. Replace hostname, certificate paths, backend port as needed. Configure only one set of shared zones per http context. Create the root-readable token include without displaying the secret:

```sh
umask 077
printf 'proxy_set_header X-EMTP-Proxy-Token "%s";\n' "$(cat /etc/emtp/secrets/proxy-token)" > /etc/nginx/emtp-token.inc
nginx -t && systemctl reload nginx
```

The tested config overwrites ingress headers, preserves the original Host (including nondefault port), disables upstream retries and caching, and limits hello traffic/concurrent connections. Do not enable caching, request mirroring, body modification, compression of EMTP records, or automatic POST retry. Keep error logging at warn or higher, and protect logs/config dump commands. If a CDN or load balancer precedes Nginx, the default `$remote_addr` sees that intermediary; do not accept public forwarded IPs. A separate reviewed trust-chain configuration is needed.

## Apache setup (Debian/Ubuntu example)

Enable required modules and install `deploy/apache/emtp.conf` under sites-available. Replace hostname, certificate and upstream addresses. The public SSL listener must be enabled globally. Use a dedicated vhost; do not enable forward proxying.

```sh
a2enmod ssl proxy proxy_http headers reqtimeout
umask 077
printf 'RequestHeader set X-EMTP-Proxy-Token "%s"\n' "$(cat /etc/emtp/secrets/proxy-token)" > /etc/apache2/emtp-token.conf
# Copy the edited vhost as /etc/apache2/sites-available/emtp.conf first.
a2ensite emtp
apache2ctl configtest && systemctl reload apache2
```

`CONN_REMOTE_ADDR` is the immediate TCP client of Apache, not an untrusted forwarded header. Apache uses the Go quotas; deploy separate edge DoS protection for production. Disable caching, mirroring, rewrites of EMTP request bodies, POST retry, and debug/trace logging. Keep logs free of query credentials, cookies, bodies and custom token headers; use a dedicated sanitized access-log format or disable access logging for the EMTP vhost. Do not expose backend error documents containing internals. Apache's config is tested with Apache 2.4.68 on Linux; distro paths may differ.

## TLS on backend hop

When using TLS, add `-cert /path/backend.pem -key /path/backend.key` on the Go CLI. Set `-addr` to the desired private listener and `-trusted-proxies` to the exact proxy source address(es). The proxy must validate the backend certificate and hostname; do not disable verification. The public HTTP Host remains the configured public origin, independently of the backend TLS SNI/certificate.

Nginx: copy `deploy/nginx/emtp-upstream.inc` and change `proxy_pass` to HTTPS. Add:

```nginx
proxy_ssl_server_name on;
proxy_ssl_name emtp-backend.internal;
proxy_ssl_verify on;
proxy_ssl_trusted_certificate /etc/emtp/tls/backend-ca.pem;
proxy_ssl_protocols TLSv1.3;
```

Apache: replace both ProxyPass URLs with `https://emtp-backend.internal:8443/`; add inside SSL vhost:

```apache
SSLProxyEngine On
SSLProxyVerify require
SSLProxyCheckPeerName On
SSLProxyCACertificateFile /etc/emtp/tls/backend-ca.pem
SSLProxyProtocol -all +TLSv1.3
```

Use a separate backend CA/certificate in deployment; test runner uses a temporary self-signed cert with matching localhost SAN for the isolated integration test. No remote/cloud network has been certified. Proxy token rotation requires coordinated proxy and Go restart; existing sessions are invalidated. Never reuse the token as a handshake key.

## Existing application integration

The SDK sends route names and encrypted bytes, not arbitrary URLs. The following Go code illustrates mounting a peer-only HTTP bridge. `authorizeRoute` is your application's required authorization callback; the example deliberately leaves business policy to the integrating app.

```go
store := emtp.NewCredentialStore()
// Register independently provisioned devices through your trusted account system.
if err := store.Put("device-01", "account-01", deviceSecret); err != nil { return err }
bridge, err := emtp.NewHTTPBridge(map[string]emtp.BridgeRoute{
    "orders.list": {Method: "GET", URL: "http://127.0.0.1:9000/orders"},
    "orders.create": {Method: "POST", URL: "http://127.0.0.1:9000/orders", ContentType: "application/json"},
}, authorizeRoute)
if err != nil { return err }
// defer bridge.Close() at application shutdown.
s, err := emtp.New(emtp.Config{
    Origin: "https://secure.example.com", Credentials: store,
    Proxy: &emtp.ProxyConfig{TrustedCIDRs: []string{"127.0.0.1/32"}, Token: ingressSecret},
    Handler: bridge.Handle,
})
if err != nil { return err }
// Run janitor, serve s.Guard(mux), and call s.Close() on shutdown.
```

Bridge targets are fixed administrator-configured URLs and methods. No arbitrary destination, browser cookies, proxy credential, client-set headers, upstream redirects or upstream response headers cross the bridge. Requests/response bodies are bounded; non-success application statuses are encrypted. The bridge has no built-in service authentication, account-cookie translation, arbitrary query templating, streaming, WebSocket, forward-proxy or transparent HTTP compatibility. Use a private upstream with appropriate authorization; do not expose an existing application simply by allowing all routes. For sensitive operations, implement application idempotency, audit and user-level authorization separately. TLS is still mandatory for external upstreams.

## Operational checks

- Check configuration syntax, public certificate and backend certificate validation; test direct backend attempts without a token (403).
- Validate no trusted IP/header derives from public client-provided headers. Use exact public Origin/Host; avoid default-port spelling mismatches.
- Ensure `__Host-emtp` remains Secure, HttpOnly, SameSite=Strict, Path=/ and no Domain. Do not rewrite cookies.
- Set edge/client/server timeouts coherently; default browser fetch timeout 15s, bridge timeout 12s, Go read/write limits 20/25s, proxy read 25s. Handle uncertain business delivery with reconciliation, not transport retry.
- Go defaults: 60 hellos/IP/min, 600 records/IP/min, global 1200/12000 per minute, IPv6 /64 grouping, 16384 quota entries, 16 concurrent hellos, 64 total concurrent protocol requests, 4096 sessions, 32768 hello replay entries, 15min TTL. Fixed windows allow boundary bursts, NAT sharing and coordinated distributed abuse; edge protection and realistic sizing are required. Stats are available to embedding code; no public metrics endpoint.
- Reject direct backend ingress, mismatched origin, missing/forged/duplicate token and invalid scheme; test replay and revoke device sessions. Use `make proxies` and `make test` after changes.
- Isolate process, use least privilege, audit and rotate secrets, ensure no logging of plaintext, tokens, cookies or device credentials. Test systemd and firewall in the target environment. Keep a separate origin and one active tab; no distributed HA yet; cooperating same-origin tabs are now coordinated by Web Locks.


## Backend mutual TLS (optional)

Use a separate client-authentication CA and a leaf client certificate with clientAuth EKU and the exact DNS SAN configured in `-backend-client-name`. Give Nginx or Apache the client certificate and key; keep the key private. Configure Go with `-ingress proxy -addr 127.0.0.1:8443 -cert BACKEND_CERT -key BACKEND_KEY -backend-client-ca CLIENT_CA -backend-client-name proxy.internal` plus the existing origin, trusted CIDR, token and credential options. The proxy must still verify the backend certificate name and CA. See `deploy/nginx/backend-mtls.inc` or `deploy/apache/backend-mtls.inc`; merge rather than duplicate existing proxy directives. `ProxyPass` name must resolve to your isolated backend. No missing/wrong-SAN certificate reaches HTTP; even a valid certificate needs the independent proxy token. Both paths tested on loopback. Real certificate rotation/revocation, cloud network/firewall and target-host policy remain external release gates.

## Local durable state

Use a local private directory owned by the `emtp` service user. See README for `emtpctl` provisioning. Example systemd alternative `deploy/systemd/emtp-durable.service` uses `StateDirectory=emtp` and systemd credential files. Stop service before offline changes, perform changes under the same OS identity with access to the journal, then start and verify. Keep key and storage access separate in deployment. No cross-host shared filesystem or automatic failover. Restoring a valid old journal can revive revoked credentials; rotate affected secrets and reconcile externally, never assume restore is safe. Prefer a monitored active/passive design with an independently fenced owner before distributed deployment; do not persist or restore ratchet keys.

## Independent checkpoint deployment

For new deployments requiring rollback resistance and controlled active-passive ownership, follow [CHECKPOINT.md](CHECKPOINT.md), including separate trust domain, private witness mTLS, anchored initialization and operator recovery. Nginx/Apache configuration remains unchanged; the witness is an independent private backend, not browser-accessible. `deploy/systemd/emtp-witness.service` is a template requiring host-specific address, user, paths, firewall and CA qualification.
