package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"emtp"
	"emtp/checkpoint"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func loadSecret(path, env string) ([]byte, error) {
	if path != "" {
		if os.Getenv(env) != "" {
			return nil, errors.New("choose secret file or environment, not both")
		}
		f, e := os.Open(path)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil {
			return nil, e
		}
		if !st.Mode().IsRegular() || st.Size() > 128 || st.Mode().Perm()&0077 != 0 {
			return nil, errors.New("secret file must be regular, <=128 bytes and mode 0600 or stricter")
		}
		buf := make([]byte, st.Size())
		if _, e = io.ReadFull(f, buf); e != nil {
			return nil, e
		}
		defer clear(buf)
		return emtp.Decode(strings.TrimSpace(string(buf)), 32)
	}
	if v := os.Getenv(env); v != "" {
		return emtp.Decode(v, 32)
	}
	return nil, nil
}
func loadCredentials(path string) (*emtp.CredentialStore, error) {
	if path == "" {
		return nil, nil
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !st.Mode().IsRegular() || st.Size() > 4<<20 || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("invalid credential file permissions or size")
	}
	type entry struct {
		ID        string `json:"id"`
		Principal string `json:"principal"`
		Secret    string `json:"secret"`
	}
	d := json.NewDecoder(io.LimitReader(f, (4<<20)+1))
	d.DisallowUnknownFields()
	var entries []entry
	if e = d.Decode(&entries); e != nil {
		return nil, e
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF || len(entries) == 0 {
		return nil, errors.New("invalid credential file")
	}
	store := emtp.NewCredentialStore()
	seen := map[string]bool{}
	for _, v := range entries {
		if seen[v.ID] {
			return nil, errors.New("duplicate credential ID")
		}
		seen[v.ID] = true
		k, e := emtp.Decode(v.Secret, 32)
		if e != nil {
			return nil, e
		}
		e = store.Put(v.ID, v.Principal, k)
		clear(k)
		if e != nil {
			return nil, e
		}
	}
	return store, nil
}
func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listener address")
	origin := flag.String("origin", "https://localhost:8443", "public HTTPS origin (exact host/port)")
	cert := flag.String("cert", "", "TLS certificate PEM")
	key := flag.String("key", "", "TLS private key PEM")
	classical := flag.Bool("allow-classical", false, "explicitly enable classical demo if no PSK")
	mode := flag.String("ingress", "direct", "direct or proxy")
	trusted := flag.String("trusted-proxies", "127.0.0.1/32,::1/128", "comma-separated immediate proxy CIDRs")
	proxyFile := flag.String("proxy-token-file", "", "base64url proxy token file, mode 0600")
	journalFile := flag.String("credential-journal", "", "existing encrypted credential journal (exclusive)")
	journalKey := flag.String("credential-key-file", "", "base64url 32-byte journal key file")
	opFile := flag.String("operation-journal", "", "existing durable operation journal for demo echo route")
	opKeyFile := flag.String("operation-key-file", "", "independent operation journal key file")
	opStream := flag.String("operation-checkpoint-stream", "", "distinct witness stream for operation ledger")
	requireAnchor := flag.Bool("require-checkpoint", false, "require independent witness for durable stores")
	metricsAddr := flag.String("metrics-addr", "", "optional loopback-only metrics listener")
	requirePQ := flag.Bool("require-pq", false, "require hybrid ML-KEM peer suite (no fallback)")
	clientCA := flag.String("backend-client-ca", "", "PEM CA for required proxy client certificates")
	clientName := flag.String("backend-client-name", "", "required DNS SAN in proxy client certificate")
	credsFile := flag.String("credentials-file", "", "per-device JSON credential file, mode 0600 (exclusive)")
	pskFile := flag.String("psk-file", "", "base64url handshake PSK file, mode 0600")
	helloRate := flag.Int("hello-per-ip", 60, "handshakes per client IP per minute")
	recordRate := flag.Int("record-per-ip", 600, "records per client IP per minute")
	maxSessions := flag.Int("max-sessions", 4096, "maximum live sessions")
	ttl := flag.Duration("session-ttl", 15*time.Minute, "absolute session lifetime")
	var cf checkpoint.Flags
	cf.Register(flag.CommandLine)
	flag.Parse()
	anchor, anchorErr := cf.Config()
	if anchorErr != nil {
		log.Fatal(anchorErr)
	}
	if *requireAnchor && anchor == nil {
		log.Fatal("independent checkpoint required")
	}
	if (*opFile == "") != (*opKeyFile == "") || (*opFile == "" && *opStream != "") || (*opFile != "" && anchor != nil && (!checkpoint.ValidID(*opStream) || *opStream == anchor.Stream)) || (*opStream != "" && anchor == nil) {
		log.Fatal("invalid operation journal or checkpoint configuration")
	}
	if anchor != nil && *journalFile == "" {
		log.Fatal("checkpoint requires durable credential journal")
	}
	if (*cert == "") != (*key == "") {
		log.Fatal("certificate and key must be supplied together")
	}
	if *mode != "direct" && *mode != "proxy" {
		log.Fatal("invalid ingress mode")
	}
	var proxy *emtp.ProxyConfig
	if *mode == "direct" {
		if *cert == "" {
			log.Fatal("direct mode requires TLS certificate and key")
		}
		if *proxyFile != "" || os.Getenv("EMTP_PROXY_TOKEN") != "" {
			log.Fatal("proxy credential supplied in direct mode")
		}
	} else {
		token, e := loadSecret(*proxyFile, "EMTP_PROXY_TOKEN")
		if e != nil || len(token) != 32 {
			log.Fatal("proxy mode requires valid independent proxy token")
		}
		defer clear(token)
		if *cert == "" {
			host, _, e := net.SplitHostPort(*addr)
			ip := net.ParseIP(host)
			if e != nil || ip == nil || !ip.IsLoopback() {
				log.Fatal("plaintext proxy backend must bind literal loopback; use TLS for remote backends")
			}
		}
		proxy = &emtp.ProxyConfig{TrustedCIDRs: strings.Split(*trusted, ","), Token: token}
	}
	psk, e := loadSecret(*pskFile, "EMTP_PSK")
	if e != nil {
		log.Fatal("invalid handshake PSK")
	}
	if proxy != nil && len(psk) > 0 && subtle.ConstantTimeCompare(psk, proxy.Token) == 1 {
		log.Fatal("proxy token and handshake PSK must be independent")
	}
	if (*journalFile == "") != (*journalKey == "") || (*journalFile != "" && *credsFile != "") {
		log.Fatal("choose credential file or journal with separate key")
	}
	creds, e := loadCredentials(*credsFile)
	if *journalFile != "" {
		var k []byte
		k, e = loadSecret(*journalKey, "EMTP_CREDENTIAL_KEY")
		if e != nil || len(k) != 32 {
			log.Fatal("invalid journal key")
		}
		if subtle.ConstantTimeCompare(k, psk) == 1 || (proxy != nil && subtle.ConstantTimeCompare(k, proxy.Token) == 1) {
			log.Fatal("journal key must be independent")
		}
		creds, e = emtp.OpenCredentialStoreAnchored(*journalFile, k, false, anchor)
		clear(k)
		if e == nil {
			defer func() {
				if err := creds.Close(); err != nil {
					log.Printf("credential close: %v", err)
				}
			}()
		}
	}
	if e != nil {
		log.Fatal("invalid credentials file")
	}
	var operations *emtp.OperationLedger
	var operationRoutes map[string]bool
	var authorizeOperation func(context.Context, emtp.SessionInfo, string, []byte) bool
	if *opFile != "" {
		if creds == nil {
			log.Fatal("operation ledger requires peer credentials")
		}
		k, err := loadSecret(*opKeyFile, "EMTP_OPERATION_KEY")
		if err != nil || len(k) != 32 {
			log.Fatal("invalid operation key")
		}
		if subtle.ConstantTimeCompare(k, psk) == 1 || (proxy != nil && subtle.ConstantTimeCompare(k, proxy.Token) == 1) {
			log.Fatal("operation key must be independent")
		}
		if *journalKey != "" {
			ck, err := loadSecret(*journalKey, "EMTP_CREDENTIAL_KEY")
			if err != nil || subtle.ConstantTimeCompare(k, ck) == 1 {
				log.Fatal("operation key must differ from registry key")
			}
			clear(ck)
		}
		var oa *checkpoint.Config
		if anchor != nil {
			oa = &checkpoint.Config{Authority: anchor.Authority, Stream: *opStream}
		}
		operations, e = emtp.OpenOperationLedgerAnchored(*opFile, k, false, oa)
		clear(k)
		if e != nil {
			log.Fatal(e)
		}
		defer func() {
			if err := operations.Close(); err != nil {
				log.Printf("operation close: %v", err)
			}
		}()
		operationRoutes = map[string]bool{"echo": true}
		authorizeOperation = func(_ context.Context, s emtp.SessionInfo, r string, _ []byte) bool {
			return s.Principal != "" && r == "echo"
		}
	}
	s, e := emtp.New(emtp.Config{Operations: operations, OperationRoutes: operationRoutes, AuthorizeOperation: authorizeOperation, Origin: *origin, RequirePQ: *requirePQ, PSK: psk, Credentials: creds, AllowClassical: *classical, Proxy: proxy, TTL: *ttl, MaxSessions: *maxSessions, Limits: emtp.RateLimits{HelloPerIP: *helloRate, RecordPerIP: *recordRate}, Handler: func(ctx context.Context, route string, body []byte) (int, []byte) {
		switch route {
		case "echo":
			return 200, body
		case "health":
			return 200, []byte("ok")
		default:
			return 404, []byte("unknown route")
		}
	}})
	clear(psk)
	if proxy != nil {
		clear(proxy.Token)
	}
	if e != nil {
		log.Fatal(e)
	}
	// Avoid ServeMux path-cleaning redirects on protected endpoints.
	demo := emtp.BrowserDemo()
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/emtp/") {
			s.ServeHTTP(w, r)
			return
		}
		demo.ServeHTTP(w, r)
	})
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13}
	if *clientCA != "" || *clientName != "" {
		if *mode != "proxy" || *cert == "" || *clientCA == "" || *clientName == "" {
			log.Fatal("mTLS requires proxy mode, backend TLS, CA and DNS SAN")
		}
		pem, err := os.ReadFile(*clientCA)
		if err != nil {
			log.Fatal(err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			log.Fatal("invalid proxy client CA")
		}
		tlsConfig.ClientCAs = pool
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		tlsConfig.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.VerifiedChains) == 0 || len(cs.PeerCertificates) == 0 {
				return errors.New("unverified proxy certificate")
			}
			return cs.PeerCertificates[0].VerifyHostname(*clientName)
		}
	}
	srv := &http.Server{Addr: *addr, Handler: s.Guard(mux), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 16384, TLSConfig: tlsConfig}
	var metrics *http.Server
	if *metricsAddr != "" {
		host, _, err := net.SplitHostPort(*metricsAddr)
		ip := net.ParseIP(host)
		if err != nil || ip == nil || !ip.IsLoopback() {
			log.Fatal("metrics must bind literal loopback")
		}
		listener, err := net.Listen("tcp", *metricsAddr)
		if err != nil {
			log.Fatal(err)
		}
		metrics = &http.Server{Handler: emtp.MetricsHandler(s), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 3 * time.Second, WriteTimeout: 3 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 4096}
		go func() {
			if err := metrics.Serve(listener); err != nil && err != http.ErrServerClosed {
				log.Printf("metrics listener: %v", err)
			}
		}()
		defer metrics.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go s.RunJanitor(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if srv.Shutdown(c) != nil {
			_ = srv.Close()
		}
	}()
	fmt.Printf("EMTP listening at %s (ingress=%s)\n", *origin, *mode)
	if *cert != "" {
		e = srv.ListenAndServeTLS(*cert, *key)
	} else {
		e = srv.ListenAndServe()
	}
	stop()
	<-done
	s.Close()
	if e != nil && e != http.ErrServerClosed {
		log.Fatal(e)
	}
}
