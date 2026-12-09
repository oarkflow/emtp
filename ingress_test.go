package emtp

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newProxyServer(t *testing.T, limits RateLimits) *Server {
	t.Helper()
	s, e := New(Config{Origin: origin, AllowClassical: true, Proxy: &ProxyConfig{TrustedCIDRs: []string{"127.0.0.1/32"}, Token: bytes.Repeat([]byte{7}, 32)}, Limits: limits, Handler: func(context.Context, string, []byte) (int, []byte) { return 200, nil }})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(s.Close)
	return s
}
func proxyRequest() *http.Request {
	r := httptest.NewRequest("POST", "http://example.test/emtp/hello", bytes.NewBufferString("{}"))
	r.RemoteAddr = "127.0.0.1:12345"
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-EMTP-Client-IP", "192.0.2.1")
	r.Header.Set("X-EMTP-Proxy-Token", Encode(bytes.Repeat([]byte{7}, 32)))
	return r
}
func TestProxyGuard(t *testing.T) {
	s := newProxyServer(t, RateLimits{})
	called := false
	guard := s.Guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		if r.Header.Get("X-EMTP-Proxy-Token") != "" || r.Header.Get("X-Forwarded-Proto") != "" {
			t.Fatal("authority leaked")
		}
		if ip, ok := s.validateIngress(r); !ok || ip.String() != "192.0.2.1" {
			t.Fatal("lost ingress context")
		}
		s.ServeHTTP(w, r)
	}))
	r := proxyRequest()
	w := httptest.NewRecorder()
	guard.ServeHTTP(w, r)
	if !called || w.Code != 400 {
		t.Fatal(w.Code)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*http.Request)
	}{
		{"wrong peer", func(r *http.Request) { r.RemoteAddr = "192.0.2.8:123" }},
		{"wrong token", func(r *http.Request) { r.Header.Set("X-EMTP-Proxy-Token", Encode(make([]byte, 32))) }},
		{"missing token", func(r *http.Request) { r.Header.Del("X-EMTP-Proxy-Token") }},
		{"duplicated token", func(r *http.Request) { r.Header.Add("X-EMTP-Proxy-Token", r.Header.Get("X-EMTP-Proxy-Token")) }},
		{"downgrade", func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "http") }},
		{"chain spoof", func(r *http.Request) { r.Header.Set("X-Forwarded-Proto", "http, https") }},
		{"IP spoof list", func(r *http.Request) { r.Header.Set("X-EMTP-Client-IP", "192.0.2.1, 192.0.2.2") }},
		{"wrong host", func(r *http.Request) { r.Host = "evil.test" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called = false
			r := proxyRequest()
			tc.mutate(r)
			w := httptest.NewRecorder()
			guard.ServeHTTP(w, r)
			if called || w.Code != 403 {
				t.Fatal(w.Code)
			}
		})
	}
}
func TestProxyRate(t *testing.T) {
	s := newProxyServer(t, RateLimits{HelloPerIP: 1, HelloGlobal: 2, MaxClients: 2})
	for i, want := range []int{400, 429, 400, 429} {
		r := proxyRequest()
		if i >= 2 {
			r.Header.Set("X-EMTP-Client-IP", "192.0.2.2")
		}
		if i == 3 {
			r.Header.Set("X-EMTP-Client-IP", "192.0.2.3")
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%d got %d want %d", i, w.Code, want)
		}
	}
}
func TestDirectCannotTrustForwarding(t *testing.T) {
	s, _ := makeServer(t, nil, nil, 10)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, proxyRequest())
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
}
func TestHelloReplay(t *testing.T) {
	s, _ := makeServer(t, nil, nil, 10)
	k, _ := KeyPair()
	h := Hello{Suite: Suite, Public: Encode(k.PublicKey().Bytes()), Nonce: Encode(make([]byte, 32))}
	if postTest(s, "/emtp/hello", h, "", origin).Code != 200 {
		t.Fatal("first")
	}
	if postTest(s, "/emtp/hello", h, "", origin).Code != 409 {
		t.Fatal("replay")
	}
	if s.Stats()["sessions"] != 1 {
		t.Fatal("allocation")
	}
}
func TestLimitsWindow(t *testing.T) {
	l, _ := newLimiter(RateLimits{HelloPerIP: 1, MaxClients: 1})
	ip, _ := parsePeer("[2001:db8::1]:123")
	ip2, _ := parsePeer("[2001:db8::2]:123")
	now := time.Unix(120, 0)
	if !l.allow(ip, true, now) || l.allow(ip2, true, now) || !l.allow(ip2, true, now.Add(time.Minute)) {
		t.Fatal("quota")
	}
}
