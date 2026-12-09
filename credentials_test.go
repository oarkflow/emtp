package emtp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func peerHello(t *testing.T, s *Server, id string, key []byte, want int) *peer {
	t.Helper()
	k, _ := KeyPair()
	cp := k.PublicKey().Bytes()
	cn, _ := random(32)
	h := Hello{Suite: PeerSuite, Credential: id, Public: Encode(cp), Nonce: Encode(cn), Proof: Encode(PeerHelloProof(key, origin, id, cp, cn))}
	w := postTest(s, "/emtp/hello", h, "", origin)
	if w.Code != want {
		t.Fatalf("got %d want %d", w.Code, want)
	}
	if want != 200 {
		return nil
	}
	var v Welcome
	if json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatal("welcome")
	}
	sp, _ := Decode(v.Public, 65)
	sn, _ := Decode(v.Nonce, 32)
	shared, e := Shared(k, sp)
	if e != nil {
		t.Fatal(e)
	}
	tr := PeerTranscript(origin, id, cp, sp, cn, sn, v.SID)
	c, sv, q := Derive(shared, key, tr)
	proof, _ := Decode(v.Proof, 32)
	if !hmac.Equal(proof, Confirmation(q, tr)) {
		t.Fatal("proof")
	}
	return &peer{v.SID, w.Result().Cookies()[0].Value, c, sv, ClientConfirmation(q, tr), 0}
}
func TestPeerLifecycle(t *testing.T) {
	store := NewCredentialStore()
	a, b, c := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	if store.Put("a", "alice", a) != nil || store.Put("b", "bob", b) != nil || store.Put("c", "charlie", a) == nil {
		t.Fatal("registry")
	}
	var got SessionInfo
	calls := 0
	s, e := New(Config{Origin: origin, Credentials: store, Handler: func(ctx context.Context, _ string, _ []byte) (int, []byte) {
		got, _ = SessionFromContext(ctx)
		calls++
		return 200, nil
	}})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	peerHello(t, s, "a", b, 401)
	peerHello(t, s, "unknown", a, 401)
	p := peerHello(t, s, "a", a, 200)
	v := p.packet(t, "echo", nil)
	p.read(t, postTest(s, "/emtp/record", v, p.token, origin), v)
	if got.Principal != "alice" || got.CredentialID != "a" || got.CredentialGeneration == 0 {
		t.Fatal("identity")
	}
	if store.Put("a", "alice", c) != nil {
		t.Fatal("rotate")
	}
	if postTest(s, "/emtp/record", p.packet(t, "echo", nil), p.token, origin).Code != 401 {
		t.Fatal("old session not revoked")
	}
	peerHello(t, s, "a", a, 401)
	p = peerHello(t, s, "a", c, 200)
	store.Revoke("a")
	if postTest(s, "/emtp/record", p.packet(t, "echo", nil), p.token, origin).Code != 401 || calls != 1 {
		t.Fatal("revocation")
	}
	peerHello(t, s, "a", c, 401)
	peerHello(t, s, "b", b, 200)
}
func TestHTTPBridge(t *testing.T) {
	var calls atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Cookie") != "" || r.Header.Get("X-EMTP-Proxy-Token") != "" {
			t.Error("leak")
		}
		switch r.URL.Path {
		case "/echo":
			if r.Method != "POST" {
				t.Error("method")
			}
			w.Write([]byte("upstream"))
		case "/redirect":
			http.Redirect(w, r, "/echo", 302)
		case "/large":
			w.Write(make([]byte, maxBody/2+1))
		}
	}))
	defer up.Close()
	bridge, e := NewHTTPBridge(map[string]BridgeRoute{"write": {Method: "POST", URL: up.URL + "/echo"}, "redirect": {Method: "GET", URL: up.URL + "/redirect"}, "large": {Method: "GET", URL: up.URL + "/large"}}, func(_ context.Context, s SessionInfo, _ string, _ []byte) bool { return s.Principal == "alice" })
	if e != nil {
		t.Fatal(e)
	}
	defer bridge.Close()
	if st, _ := bridge.Handle(context.Background(), "write", nil); st != 401 {
		t.Fatal(st)
	}
	ctx := context.WithValue(context.Background(), sessionContextKey{}, SessionInfo{Suite: PeerSuite, Principal: "bob"})
	if st, _ := bridge.Handle(ctx, "write", nil); st != 403 {
		t.Fatal(st)
	}
	ctx = context.WithValue(ctx, sessionContextKey{}, SessionInfo{Suite: PeerSuite, Principal: "alice"})
	if st, b := bridge.Handle(ctx, "write", []byte("data")); st != 200 || string(b) != "upstream" {
		t.Fatal(st)
	}
	if st, _ := bridge.Handle(ctx, "redirect", nil); st != 502 {
		t.Fatal(st)
	}
	if st, _ := bridge.Handle(ctx, "large", nil); st != 502 || calls.Load() != 3 {
		t.Fatal(st, calls.Load())
	}
	if _, e := NewHTTPBridge(map[string]BridgeRoute{"x": {Method: "GET", URL: "http://192.0.2.1"}}, func(context.Context, SessionInfo, string, []byte) bool { return true }); e == nil {
		t.Fatal("plaintext external")
	}
}
