package emtp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const origin = "https://example.test"

type peer struct {
	sid, token  string
	c, s, proof []byte
	seq         uint64
}

func postTest(s *Server, path string, v any, token, site string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(v)
	r := httptest.NewRequest("POST", origin+path, bytes.NewReader(body))
	r.TLS = &tls.ConnectionState{}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", site)
	if token != "" {
		r.AddCookie(&http.Cookie{Name: CookieName, Value: token})
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}
func connectTest(t *testing.T, s *Server, psk []byte) *peer {
	t.Helper()
	k, e := KeyPair()
	if e != nil {
		t.Fatal(e)
	}
	cn := bytes.Repeat([]byte{42}, 32)
	suite := Suite
	if len(psk) > 0 {
		suite = SecretSuite
	}
	h := Hello{Suite: suite, Public: Encode(k.PublicKey().Bytes()), Nonce: Encode(cn)}
	if len(psk) > 0 {
		h.Proof = Encode(HelloProof(psk, origin, suite, k.PublicKey().Bytes(), cn))
	}
	w := postTest(s, "/emtp/hello", h, "", origin)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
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
	tr := Transcript(origin, suite, k.PublicKey().Bytes(), sp, cn, sn, v.SID)
	c, sv, confirm := Derive(shared, psk, tr)
	proof, _ := Decode(v.Proof, 32)
	if !hmac.Equal(proof, Confirmation(confirm, tr)) {
		t.Fatal("server proof mismatch")
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Path != "/" || cookies[0].Domain != "" {
		t.Fatal("cookie flags")
	}
	return &peer{v.SID, cookies[0].Value, c, sv, ClientConfirmation(confirm, tr), 0}
}
func (p *peer) packet(t *testing.T, route string, body []byte) Packet {
	t.Helper()
	plain, _ := json.Marshal(Request{Route: route, Body: body})
	ct, e := Seal(p.c, AAD(p.sid, "c2s", "/emtp/record", p.seq, nil), plain)
	if e != nil {
		t.Fatal(e)
	}
	v := Packet{SID: p.sid, Seq: p.seq, Data: Encode(ct)}
	if p.seq == 0 {
		v.Proof = Encode(p.proof)
	}
	return v
}
func (p *peer) read(t *testing.T, w *httptest.ResponseRecorder, request Packet) Response {
	t.Helper()
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var v Packet
	if json.Unmarshal(w.Body.Bytes(), &v) != nil || v.Seq != p.seq || v.SID != p.sid {
		t.Fatal("packet")
	}
	ct, _ := Decode(request.Data, -1)
	res, _ := Decode(v.Data, -1)
	plain, e := Open(p.s, AAD(p.sid, "s2c", "/emtp/record", p.seq, Hash(ct)), res)
	if e != nil {
		t.Fatal(e)
	}
	var out Response
	if json.Unmarshal(plain, &out) != nil {
		t.Fatal("response")
	}
	p.c, p.s = Advance(p.c, p.seq, ct, res), Advance(p.s, p.seq, ct, res)
	p.seq++
	return out
}
func makeServer(t *testing.T, psk []byte, now func() time.Time, limit int) (*Server, *atomic.Int64) {
	t.Helper()
	calls := new(atomic.Int64)
	s, e := New(Config{Origin: origin, PSK: psk, AllowClassical: len(psk) == 0, TTL: time.Minute, MaxSessions: limit, Now: now, Handler: func(_ context.Context, route string, b []byte) (int, []byte) { calls.Add(1); return 200, b }})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	return s, calls
}
func TestRecords(t *testing.T) {
	for _, psk := range [][]byte{nil, bytes.Repeat([]byte{8}, 32)} {
		s, calls := makeServer(t, psk, nil, 10)
		p := connectTest(t, s, psk)
		for i := 0; i < 3; i++ {
			body := []byte{byte(i), 0, 255}
			v := p.packet(t, "echo", body)
			w := postTest(s, "/emtp/record", v, p.token, origin)
			out := p.read(t, w, v)
			if out.Status != 200 || !bytes.Equal(out.Body, body) {
				t.Fatal("echo")
			}
			if postTest(s, "/emtp/record", v, p.token, origin).Code != 409 {
				t.Fatal("replay")
			}
		}
		v := p.packet(t, "emtp.close", nil)
		w := postTest(s, "/emtp/record", v, p.token, origin)
		p.read(t, w, v)
		if calls.Load() != 3 || postTest(s, "/emtp/record", v, p.token, origin).Code != 401 || w.Result().Cookies()[0].MaxAge >= 0 {
			t.Fatal("close")
		}
	}
}
func TestForgeryAndOrigin(t *testing.T) {
	s, calls := makeServer(t, nil, nil, 10)
	p := connectTest(t, s, nil)
	v := p.packet(t, "echo", []byte("test"))
	if postTest(s, "/emtp/record", v, "", origin).Code != 401 {
		t.Fatal("no cookie")
	}
	if postTest(s, "/emtp/record", v, p.token, "https://evil.test").Code != 403 {
		t.Fatal("origin")
	}
	bad := v
	bad.Proof = Encode(make([]byte, 32))
	if postTest(s, "/emtp/record", bad, p.token, origin).Code != 401 {
		t.Fatal("bad proof")
	}
	bad = v
	ct, _ := Decode(v.Data, -1)
	ct[0] ^= 1
	bad.Data = Encode(ct)
	if postTest(s, "/emtp/record", bad, p.token, origin).Code != 401 {
		t.Fatal("tamper")
	}
	if calls.Load() != 0 {
		t.Fatal("handler called")
	}
	p.read(t, postTest(s, "/emtp/record", v, p.token, origin), v)
}
func TestConcurrentReplay(t *testing.T) {
	s, calls := makeServer(t, nil, nil, 10)
	p := connectTest(t, s, nil)
	v := p.packet(t, "echo", []byte("test"))
	var wg sync.WaitGroup
	var accepted atomic.Int64
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if postTest(s, "/emtp/record", v, p.token, origin).Code == 200 {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 || calls.Load() != 1 {
		t.Fatal("duplicate dispatch")
	}
}
func TestExpiryCapacity(t *testing.T) {
	now := time.Now()
	s, _ := makeServer(t, nil, func() time.Time { return now }, 1)
	p := connectTest(t, s, nil)
	k, _ := KeyPair()
	h := Hello{Suite: Suite, Public: Encode(k.PublicKey().Bytes()), Nonce: Encode(make([]byte, 32))}
	if postTest(s, "/emtp/hello", h, "", origin).Code != 503 {
		t.Fatal("capacity")
	}
	now = now.Add(2 * time.Minute)
	s.Sweep()
	if postTest(s, "/emtp/record", p.packet(t, "echo", nil), p.token, origin).Code != 401 {
		t.Fatal("expiry")
	}
	connectTest(t, s, nil)
}
func TestCryptoBinding(t *testing.T) {
	k := bytes.Repeat([]byte{1}, 32)
	ad := AAD("a", "c2s", "/emtp/record", 0, nil)
	ct, _ := Seal(k, ad, []byte("x"))
	for _, bad := range [][]byte{AAD("b", "c2s", "/emtp/record", 0, nil), AAD("a", "s2c", "/emtp/record", 0, nil), AAD("a", "c2s", "/emtp/record", 1, nil)} {
		if _, e := Open(k, bad, ct); e == nil {
			t.Fatal("binding")
		}
	}
	if _, e := Open(Advance(k, 0, ct, ct), ad, ct); e == nil {
		t.Fatal("old key")
	}
}
func TestNoDowngrade(t *testing.T) {
	s, _ := makeServer(t, make([]byte, 32), nil, 10)
	k, _ := KeyPair()
	if postTest(s, "/emtp/hello", Hello{Suite: Suite, Public: Encode(k.PublicKey().Bytes()), Nonce: Encode(make([]byte, 32))}, "", origin).Code != 400 {
		t.Fatal("downgrade")
	}
	if _, e := New(Config{Origin: origin}); e == nil {
		t.Fatal("unsafe default")
	}
}
func FuzzDecode(f *testing.F) {
	f.Add("YWJj")
	f.Add("!!!")
	f.Fuzz(func(t *testing.T, s string) {
		b, e := Decode(s, -1)
		if e == nil && Encode(b) != s {
			t.Fatal("noncanonical")
		}
	})
}
