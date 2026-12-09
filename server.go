package emtp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

const CookieName = "__Host-emtp"
const maxBody = 1 << 20
const maxWire = 2 << 20

type Config struct {
	RequirePQ          bool
	Origin             string
	PSK                []byte
	Credentials        *CredentialStore
	TTL                time.Duration
	MaxSessions        int
	Handler            Handler
	Now                func() time.Time
	AllowClassical     bool
	Proxy              *ProxyConfig
	Limits             RateLimits
	MaxHelloReplay     int
	Operations         *OperationLedger
	OperationRoutes    map[string]bool
	AuthorizeOperation func(context.Context, SessionInfo, string, []byte) bool
	// Optional for laboratory mode; mandatory in NewHardened. Runs on every
	// application request, including cached operation outcomes.
	AuthorizeRequest func(context.Context, SessionInfo, string, []byte) bool
}
type Handler func(context.Context, string, []byte) (int, []byte)

// SessionInfo identifies a cryptographic session. Peer mode binds a provisioned
// principal, not account-level authorization. Other modes have no principal.
type SessionInfo struct {
	ID, Suite            string
	Sequence             uint64
	CredentialID         string
	Principal            string
	CredentialGeneration uint64
	OperationRef         string
}
type sessionContextKey struct{}

func SessionFromContext(ctx context.Context) (SessionInfo, bool) {
	v, ok := ctx.Value(sessionContextKey{}).(SessionInfo)
	return v, ok
}

type session struct {
	mu                  sync.Mutex
	sid                 string
	c, s                []byte
	confirm, transcript []byte
	seq                 uint64
	expiry              time.Time
	dead                bool
	credentialID        string
	principal           string
	generation          uint64
}

func (s *session) destroy() {
	s.dead = true
	clear(s.c)
	clear(s.s)
	clear(s.confirm)
	clear(s.transcript)
}

type Server struct {
	cfg          Config
	mu           sync.Mutex
	sessions     map[string]*session
	closed       bool
	slots        chan struct{}
	helloSlots   chan struct{}
	proxyNets    []netip.Prefix
	proxyToken   []byte
	limiter      *limiter
	helloSeen    map[[32]byte]time.Time
	rateRejected atomic.Uint64
	handshakes   atomic.Uint64
	records      atomic.Uint64
	rejected     atomic.Uint64
}

func New(cfg Config) (*Server, error) {
	u, e := url.Parse(cfg.Origin)
	if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.String() != cfg.Origin {
		return nil, errors.New("origin must be canonical https origin without path")
	}
	if cfg.RequirePQ && (!PQAvailable() || cfg.Credentials == nil) {
		return nil, errors.New("PQ profile requires ML-KEM capable Go and per-peer credentials")
	}
	if cfg.Credentials != nil && (len(cfg.PSK) != 0 || cfg.AllowClassical) {
		return nil, errors.New("per-peer credentials require exclusive peer mode")
	}
	if cfg.Credentials == nil && len(cfg.PSK) != 32 && !(len(cfg.PSK) == 0 && cfg.AllowClassical) {
		return nil, errors.New("32-byte provisioned secret required unless classical explicitly enabled")
	}
	if cfg.TTL == 0 {
		cfg.TTL = 15 * time.Minute
	}
	if cfg.TTL < time.Second || cfg.TTL > time.Hour {
		return nil, errors.New("TTL out of range")
	}
	if cfg.MaxSessions == 0 {
		cfg.MaxSessions = 4096
	}
	if cfg.MaxSessions < 1 || cfg.MaxSessions > 100000 {
		return nil, errors.New("session limit out of range")
	}
	if cfg.Operations != nil || len(cfg.OperationRoutes) > 0 {
		if cfg.Operations == nil || cfg.Credentials == nil || cfg.AuthorizeOperation == nil || len(cfg.OperationRoutes) == 0 {
			return nil, errors.New("operations require peer credentials, ledger, routes and authorization")
		}
		routes := make(map[string]bool)
		for r, v := range cfg.OperationRoutes {
			if !v || !validRoute(r) || r == "emtp.close" {
				return nil, errors.New("invalid operation route")
			}
			routes[r] = true
		}
		cfg.OperationRoutes = routes
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Handler == nil {
		return nil, errors.New("handler required")
	}
	nets, token, err := configureProxy(cfg.Proxy)
	if err != nil {
		return nil, err
	}
	if len(token) > 0 && (bytes.Equal(token, cfg.PSK) || (cfg.Credentials != nil && cfg.Credentials.containsKey(token))) {
		return nil, errors.New("proxy token must differ from handshake PSK")
	}
	lim, err := newLimiter(cfg.Limits)
	if err != nil {
		return nil, err
	}
	if cfg.MaxHelloReplay == 0 {
		cfg.MaxHelloReplay = 32768
	}
	if cfg.MaxHelloReplay < 1 || cfg.MaxHelloReplay > 1000000 {
		return nil, errors.New("hello replay limit out of range")
	}
	cfg.Proxy = nil // do not retain caller-owned proxy credential
	cfg.PSK = bytes.Clone(cfg.PSK)
	return &Server{cfg: cfg, sessions: map[string]*session{}, slots: make(chan struct{}, 64), helloSlots: make(chan struct{}, 16), proxyNets: nets, proxyToken: token, limiter: lim, helloSeen: make(map[[32]byte]time.Time)}, nil
}
func (s *Server) suite() string {
	if s.cfg.RequirePQ {
		return PQPeerSuite
	}
	if s.cfg.Credentials != nil {
		return PeerSuite
	}
	if len(s.cfg.PSK) > 0 {
		return SecretSuite
	}
	return Suite
}
func (s *Server) cookie(w http.ResponseWriter, token string, expiry time.Time, age int) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: expiry, MaxAge: age})
}
func (s *Server) reject(w http.ResponseWriter, status int) {
	s.rejected.Add(1)
	http.Error(w, "EMTP request rejected", status)
}
func (s *Server) lookup(token string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[token]
}
func (s *Server) remove(token string, ss *session) {
	s.mu.Lock()
	if s.sessions[token] == ss {
		delete(s.sessions, token)
	}
	s.mu.Unlock()
}
func (s *Server) Sweep() {
	now := s.cfg.Now()
	s.mu.Lock()
	for key, expiry := range s.helloSeen {
		if !now.Before(expiry) {
			delete(s.helloSeen, key)
		}
	}
	for token, ss := range s.sessions {
		if (!now.Before(ss.expiry) || (s.cfg.Credentials != nil && !s.cfg.Credentials.localActive(ss.credentialID, ss.generation))) && ss.mu.TryLock() {
			delete(s.sessions, token)
			ss.destroy()
			ss.mu.Unlock()
		}
	}
	s.mu.Unlock()
}
func (s *Server) RunJanitor(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Sweep()
		}
	}
}
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	old := s.sessions
	s.sessions = map[string]*session{}
	clear(s.helloSeen)
	s.mu.Unlock()
	for _, ss := range old {
		ss.mu.Lock()
		ss.destroy()
		ss.mu.Unlock()
	}
}
func (s *Server) Stats() map[string]uint64 {
	s.mu.Lock()
	n := len(s.sessions)
	s.mu.Unlock()
	return map[string]uint64{"sessions": uint64(n), "handshakes": s.handshakes.Load(), "records": s.records.Load(), "rejected": s.rejected.Load(), "rate_rejected": s.rateRejected.Load()}
}
func Headers(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	Headers(w)
	ip, ok := s.validateIngress(r)
	origin, originOK := singleHeader(r, "Origin")
	fetchSite := r.Header.Values("Sec-Fetch-Site")
	if !ok || !originOK || origin != s.cfg.Origin || r.Method != "POST" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" || (len(fetchSite) > 0 && (len(fetchSite) != 1 || fetchSite[0] != "same-origin")) {
		s.reject(w, 403)
		return
	}
	if r.URL.Path != "/emtp/hello" && r.URL.Path != "/emtp/record" {
		s.reject(w, 404)
		return
	}
	contentType, ok := singleHeader(r, "Content-Type")
	ct, _, e := mime.ParseMediaType(contentType)
	if !ok || e != nil || ct != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		s.reject(w, 415)
		return
	}
	hello := r.URL.Path == "/emtp/hello"
	limit := int64(maxWire)
	if hello {
		limit = 4096
	}
	if r.ContentLength > limit {
		s.reject(w, 413)
		return
	}
	if !s.limiter.allow(ip, hello, s.cfg.Now()) {
		s.rateRejected.Add(1)
		w.Header().Set("Retry-After", "60")
		s.reject(w, 429)
		return
	}
	if hello {
		select {
		case s.helloSlots <- struct{}{}:
			defer func() { <-s.helloSlots }()
		default:
			s.reject(w, 503)
			return
		}
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.reject(w, 503)
		return
	}
	if r.URL.Path == "/emtp/hello" {
		s.hello(w, r)
		return
	}
	s.record(w, r)
}
func mustHost(origin string) string { u, _ := url.Parse(origin); return u.Host }
func readJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	raw, e := io.ReadAll(r.Body)
	if e != nil {
		return e
	}
	defer clear(raw)
	return strictDecode(raw, v)
}

// Reject duplicate or case-variant members, null and nested values. All
// EMTP wire objects are flat. Go's default JSON parser accepts duplicate keys.
func strictDecode(raw []byte, v any) error {
	var fields map[string]bool
	switch v.(type) {
	case *Hello:
		fields = map[string]bool{"suite": true, "public": true, "nonce": true, "proof": true, "credential": true, "kem_public": true}
	case *Packet:
		fields = map[string]bool{"sid": true, "seq": true, "data": true, "proof": true}
	case *Request:
		fields = map[string]bool{"route": true, "body": true, "operation_id": true}
	default:
		return errors.New("unsupported wire object")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return errors.New("expected object")
	}
	for d.More() {
		tok, e = d.Token()
		if e != nil {
			return e
		}
		k, ok := tok.(string)
		if !ok || !fields[k] {
			return errors.New("unknown or duplicate field")
		}
		delete(fields, k)
		tok, e = d.Token()
		if e != nil {
			return e
		}
		switch tok.(type) {
		case string, float64:
		case nil:
			if k != "body" {
				return errors.New("null field")
			}
		default:
			return errors.New("invalid field type")
		}
	}
	tok, e = d.Token()
	if e != nil || tok != json.Delim('}') {
		return errors.New("invalid object")
	}
	if _, e = d.Token(); e != io.EOF {
		return errors.New("trailing json")
	}
	if fields["seq"] {
		return errors.New("missing sequence")
	}
	if _, ok := v.(*Request); ok && (fields["route"] || fields["body"]) {
		return errors.New("missing request field")
	}
	return json.Unmarshal(raw, v)
}
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

type Hello struct {
	Suite      string `json:"suite"`
	Public     string `json:"public"`
	Nonce      string `json:"nonce"`
	Proof      string `json:"proof,omitempty"`
	Credential string `json:"credential,omitempty"`
	KEMPublic  string `json:"kem_public,omitempty"`
}
type Welcome struct {
	Suite         string `json:"suite"`
	Public        string `json:"public"`
	Nonce         string `json:"nonce"`
	SID           string `json:"sid"`
	Proof         string `json:"proof"`
	KEMCiphertext string `json:"kem_ciphertext,omitempty"`
}

func (s *Server) hello(w http.ResponseWriter, r *http.Request) {
	var in Hello
	if readJSON(w, r, 4096, &in) != nil || in.Suite != s.suite() {
		s.reject(w, 400)
		return
	}
	cp, e := Decode(in.Public, 65)
	if e != nil {
		s.reject(w, 400)
		return
	}
	cn, e := Decode(in.Nonce, 32)
	if e != nil {
		s.reject(w, 400)
		return
	}
	var kemPublic []byte
	if s.cfg.RequirePQ {
		kemPublic, e = Decode(in.KEMPublic, PQPublicSize)
		if e != nil {
			s.reject(w, 400)
			return
		}
	} else if in.KEMPublic != "" {
		s.reject(w, 400)
		return
	}
	psk := s.cfg.PSK
	var cred credential
	if s.cfg.Credentials != nil {
		var ok bool
		if !validCredentialID(in.Credential) {
			s.reject(w, 401)
			return
		}
		cred, ok = s.cfg.Credentials.lookup(in.Credential)
		defer clear(cred.key[:])
		psk = cred.key[:]
		proof, err := Decode(in.Proof, 32)
		expected := PeerHelloProof(psk, s.cfg.Origin, in.Credential, cp, cn)
		if s.cfg.RequirePQ {
			expected = PQHelloProof(psk, s.cfg.Origin, in.Credential, cp, cn, kemPublic)
		}
		if !ok || err != nil || !hmac.Equal(proof, expected) {
			s.reject(w, 401)
			return
		}
		if len(s.proxyToken) > 0 && bytes.Equal(psk, s.proxyToken) {
			s.reject(w, 401)
			return
		}
	} else if in.Credential != "" {
		s.reject(w, 400)
		return
	} else if len(s.cfg.PSK) > 0 {
		proof, err := Decode(in.Proof, 32)
		if err != nil || !hmac.Equal(proof, HelloProof(s.cfg.PSK, s.cfg.Origin, in.Suite, cp, cn)) {
			s.reject(w, 401)
			return
		}
	} else if in.Proof != "" {
		s.reject(w, 400)
		return
	}
	k, e := KeyPair()
	if e != nil {
		s.reject(w, 503)
		return
	}
	shared, e := Shared(k, cp)
	if e != nil {
		s.reject(w, 400)
		return
	}
	defer clear(shared)
	sn, e := random(32)
	if e != nil {
		s.reject(w, 503)
		return
	}
	id, e := random(16)
	if e != nil {
		s.reject(w, 503)
		return
	}
	tok, e := random(32)
	if e != nil {
		s.reject(w, 503)
		return
	}
	sid, token := Encode(id), Encode(tok)
	sp := k.PublicKey().Bytes()
	tr := Transcript(s.cfg.Origin, in.Suite, cp, sp, cn, sn, sid)
	if s.cfg.Credentials != nil {
		tr = PeerTranscript(s.cfg.Origin, in.Credential, cp, sp, cn, sn, sid)
	}
	var c, sv, confirm, kemCT []byte
	if s.cfg.RequirePQ {
		var kemSecret []byte
		kemSecret, kemCT, e = pqEncapsulate(kemPublic)
		if e != nil {
			s.reject(w, 400)
			return
		}
		defer clear(kemSecret)
		tr = PQTranscript(s.cfg.Origin, in.Credential, cp, sp, cn, sn, kemPublic, kemCT, sid)
		c, sv, confirm = DerivePQ(shared, kemSecret, psk, tr)
	} else {
		c, sv, confirm = Derive(shared, psk, tr)
	}
	ss := &session{sid: sid, c: c, s: sv, confirm: confirm, transcript: tr, expiry: s.cfg.Now().Add(s.cfg.TTL), credentialID: in.Credential, principal: cred.principal, generation: cred.generation}
	proof := Confirmation(confirm, tr)
	// Replay cache is independent of session lifetime/close and bounded. The
	// same hello cannot allocate another session within its TTL replay window.
	var helloID [32]byte
	copy(helloID[:], Hash(Frame([]byte(in.Suite), []byte(in.Credential), cp, cn, kemPublic)))
	s.Sweep()
	s.mu.Lock()
	if _, seen := s.helloSeen[helloID]; seen {
		s.mu.Unlock()
		ss.destroy()
		s.reject(w, 409)
		return
	}
	if s.closed || len(s.sessions) >= s.cfg.MaxSessions || len(s.helloSeen) >= s.cfg.MaxHelloReplay || s.sessions[token] != nil {
		s.mu.Unlock()
		ss.destroy()
		s.reject(w, 503)
		return
	}
	s.sessions[token] = ss
	s.helloSeen[helloID] = ss.expiry
	s.mu.Unlock()
	s.handshakes.Add(1)
	s.cookie(w, token, ss.expiry, int(s.cfg.TTL.Seconds()))
	writeJSON(w, Welcome{Suite: in.Suite, Public: Encode(sp), Nonce: Encode(sn), SID: sid, Proof: Encode(proof), KEMCiphertext: Encode(kemCT)})
}

type Packet struct {
	SID   string `json:"sid"`
	Seq   uint64 `json:"seq"`
	Data  string `json:"data"`
	Proof string `json:"proof,omitempty"`
}
type Request struct {
	Route       string `json:"route"`
	Body        []byte `json:"body"`
	OperationID string `json:"operation_id,omitempty"`
}
type Response struct {
	Status int    `json:"status"`
	Body   []byte `json:"body"`
}

func validRoute(r string) bool {
	if len(r) == 0 || len(r) > 128 {
		return false
	}
	for _, c := range r {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}
func (s *Server) invoke(ctx context.Context, route string, body []byte) (status int, out []byte) {
	defer func() {
		if recover() != nil {
			slog.Error("EMTP handler panic")
			status = 500
			out = []byte("internal error")
		}
	}()
	status, out = s.cfg.Handler(ctx, route, body)
	if status < 100 || status > 599 || len(out) > maxBody/2 {
		return 500, []byte("invalid handler response")
	}
	return
}
func (s *Server) record(w http.ResponseWriter, r *http.Request) {
	var in Packet
	if readJSON(w, r, maxWire, &in) != nil || in.Seq >= MaxSequence {
		s.reject(w, 400)
		return
	}
	cookies := r.CookiesNamed(CookieName)
	if len(cookies) != 1 {
		s.reject(w, 401)
		return
	}
	token := cookies[0].Value
	if _, e := Decode(token, 32); e != nil {
		s.reject(w, 401)
		return
	}
	ss := s.lookup(token)
	if ss == nil {
		s.reject(w, 401)
		return
	}
	if !ss.mu.TryLock() {
		s.reject(w, 409)
		return
	}
	defer ss.mu.Unlock()
	if ss.dead || !s.cfg.Now().Before(ss.expiry) || (s.cfg.Credentials != nil && !s.cfg.Credentials.active(ss.credentialID, ss.generation)) {
		ss.destroy()
		s.remove(token, ss)
		s.reject(w, 401)
		return
	}
	if in.SID != ss.sid || in.Seq != ss.seq {
		s.reject(w, 409)
		return
	}
	if ss.seq == 0 {
		p, e := Decode(in.Proof, 32)
		if e != nil || !hmac.Equal(p, ClientConfirmation(ss.confirm, ss.transcript)) {
			s.reject(w, 401)
			return
		}
	} else if in.Proof != "" {
		s.reject(w, 400)
		return
	}
	ct, e := Decode(in.Data, -1)
	if e != nil || len(ct) > maxBody+16 || len(ct) < 16 {
		s.reject(w, 400)
		return
	}
	aad := AAD(ss.sid, "c2s", "/emtp/record", ss.seq, nil)
	plain, e := Open(ss.c, aad, ct)
	if e != nil {
		s.reject(w, 401)
		return
	}
	defer clear(plain)
	var req Request
	e = strictDecode(plain, &req)
	if e != nil || !validRoute(req.Route) || len(req.Body) > maxBody/2 {
		ss.destroy()
		s.remove(token, ss)
		s.reject(w, 400)
		return
	}
	defer clear(req.Body)
	clear(ss.confirm)
	ss.confirm = nil
	status, out := 200, []byte("closed")
	closing := req.Route == "emtp.close"
	if closing && req.OperationID != "" {
		status, out = 400, []byte("operation ID not supported on close")
	}
	if !closing {
		if s.cfg.Credentials != nil && !s.cfg.Credentials.active(ss.credentialID, ss.generation) {
			ss.destroy()
			s.remove(token, ss)
			s.reject(w, 401)
			return
		}
		info := SessionInfo{ID: ss.sid, Suite: s.suite(), Sequence: ss.seq, CredentialID: ss.credentialID, Principal: ss.principal, CredentialGeneration: ss.generation}
		ctx := context.WithValue(r.Context(), sessionContextKey{}, info)
		status, out = s.dispatch(ctx, info, req)
	}
	payload, e := json.Marshal(Response{status, out})
	if e != nil {
		ss.destroy()
		s.remove(token, ss)
		s.reject(w, 500)
		return
	}
	defer clear(payload)
	response, e := Seal(ss.s, AAD(ss.sid, "s2c", "/emtp/record", ss.seq, Hash(ct)), payload)
	if e != nil {
		ss.destroy()
		s.remove(token, ss)
		s.reject(w, 500)
		return
	}
	nc, ns := Advance(ss.c, ss.seq, ct, response), Advance(ss.s, ss.seq, ct, response)
	clear(ss.c)
	clear(ss.s)
	ss.c, ss.s = nc, ns
	ss.seq++
	s.records.Add(1)
	if closing || ss.seq >= MaxSequence {
		ss.destroy()
		s.remove(token, ss)
		s.cookie(w, "", time.Unix(1, 0), -1)
	}
	writeJSON(w, Packet{SID: ss.sid, Seq: in.Seq, Data: Encode(response)})
}

// Authorization runs even for a cached outcome, so revocation of application
// permissions cannot be bypassed by supplying an old operation ID.
func (s *Server) dispatch(ctx context.Context, info SessionInfo, req Request) (status int, out []byte) {
	defer func() {
		if recover() != nil {
			status = 500
			out = []byte("internal error")
		}
	}()
	if s.cfg.AuthorizeRequest != nil && !s.cfg.AuthorizeRequest(ctx, info, req.Route, req.Body) {
		return 403, nil
	}
	if !s.cfg.OperationRoutes[req.Route] {
		if req.OperationID != "" {
			return 400, []byte("operation ID not supported on route")
		}
		return s.invoke(ctx, req.Route, req.Body)
	}
	if _, e := Decode(req.OperationID, 16); e != nil {
		return 400, []byte("128-bit operation ID required")
	}
	if !s.cfg.AuthorizeOperation(ctx, info, req.Route, req.Body) {
		return 403, nil
	}
	key := opKey(info.Principal, req.Route, req.OperationID)
	v, execute, e := s.cfg.Operations.begin(key, req.Body)
	if e != nil {
		return 503, []byte("operation ledger unavailable")
	}
	if !execute {
		return v.Status, v.Body
	}
	info.OperationRef = key
	ctx = context.WithValue(ctx, sessionContextKey{}, info)
	status, out = s.invoke(ctx, req.Route, req.Body)
	if status >= 500 {
		s.cfg.Operations.abandon(key)
		return 503, []byte("operation outcome uncertain; reconcile")
	}
	if e = s.cfg.Operations.finish(key, v, status, out); e != nil {
		return 503, []byte("operation outcome uncertain; reconcile")
	}
	return status, out
}
