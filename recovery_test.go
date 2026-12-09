package emtp

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
)

func TestRecoverCredential(t *testing.T) {
	s := NewCredentialStore()
	defer s.Close()
	original := bytes.Repeat([]byte{1}, 32)
	if e := s.Put("device", "alice", original); e != nil {
		t.Fatal(e)
	}
	version, ok := s.CredentialVersion("device")
	if !ok {
		t.Fatal("missing version")
	}
	req := RecoveryRequest{Expected: version, Reference: "independent-mfa-approval"}
	deny := func(context.Context, RecoveryRequest) bool { return false }
	if k, _, e := s.Recover(context.Background(), req, deny); e == nil || k != nil {
		t.Fatal("unauthorized recovery")
	}
	var successes atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			k, v, e := s.Recover(context.Background(), req, func(context.Context, RecoveryRequest) bool { return true })
			if e != nil {
				return
			}
			defer clear(k)
			if len(k) != 32 || bytes.Equal(k, original) || v.Generation == version.Generation {
				t.Error("invalid fresh generation")
			}
			successes.Add(1)
		}()
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatal("CAS failure", successes.Load())
	}
	if s.active("device", version.Generation) {
		t.Fatal("old generation still active")
	}
	v, ok := s.CredentialVersion("device")
	if !ok {
		t.Fatal("missing recovered credential")
	}
	if e := s.Revoke("device"); e != nil {
		t.Fatal(e)
	}
	if k, _, e := s.Recover(context.Background(), RecoveryRequest{Expected: v, Reference: "new-approval"}, func(context.Context, RecoveryRequest) bool { return true }); e == nil || k != nil {
		t.Fatal("revoked credential resurrected")
	}
}
func TestRecoverRevokeDuringApproval(t *testing.T) {
	s := NewCredentialStore()
	defer s.Close()
	if e := s.Put("device", "alice", bytes.Repeat([]byte{2}, 32)); e != nil {
		t.Fatal(e)
	}
	v, _ := s.CredentialVersion("device")
	k, _, e := s.Recover(context.Background(), RecoveryRequest{Expected: v, Reference: "approval"}, func(context.Context, RecoveryRequest) bool {
		if err := s.Revoke("device"); err != nil {
			t.Fatal(err)
		}
		return true
	})
	if e == nil || k != nil {
		t.Fatal("revoke was bypassed")
	}
}
func TestHardenedRejectsUnanchoredAndMissingAuthorization(t *testing.T) {
	s := NewCredentialStore()
	defer s.Close()
	cfg := Config{Origin: origin, Credentials: s, Handler: func(context.Context, string, []byte) (int, []byte) { return 200, nil }}
	if h, e := NewHardened(cfg); e == nil {
		h.Close()
		t.Fatal("missing authorization accepted")
	}
	cfg.AuthorizeRequest = func(context.Context, SessionInfo, string, []byte) bool { return true }
	if h, e := NewHardened(cfg); e == nil {
		h.Close()
		t.Fatal("unanchored store accepted")
	}
}
func TestRequestAuthorization(t *testing.T) {
	var dispatched atomic.Int64
	s, e := New(Config{Origin: origin, AllowClassical: true, AuthorizeRequest: func(_ context.Context, _ SessionInfo, route string, _ []byte) bool { return route == "permitted" }, Handler: func(context.Context, string, []byte) (int, []byte) { dispatched.Add(1); return 200, nil }})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	p := connectTest(t, s, nil)
	for _, tc := range []struct {
		route  string
		status int
	}{{"denied", 403}, {"permitted", 200}, {"denied", 403}} {
		r := p.packet(t, tc.route, nil)
		v := p.read(t, postTest(s, "/emtp/record", r, p.token, origin), r)
		if v.Status != tc.status {
			t.Fatal(v)
		}
	}
	if dispatched.Load() != 1 {
		t.Fatal("authorization bypass", dispatched.Load())
	}
}

func TestRecoveryInvalidatesExistingSession(t *testing.T) {
	store := NewCredentialStore()
	defer store.Close()
	old := bytes.Repeat([]byte{5}, 32)
	if e := store.Put("d", "alice", old); e != nil {
		t.Fatal(e)
	}
	server, e := New(Config{Origin: origin, Credentials: store, Handler: func(context.Context, string, []byte) (int, []byte) { return 200, nil }})
	if e != nil {
		t.Fatal(e)
	}
	defer server.Close()
	p := peerHello(t, server, "d", old, 200)
	v, _ := store.CredentialVersion("d")
	key, _, e := store.Recover(context.Background(), RecoveryRequest{Expected: v, Reference: "fresh-approval"}, func(context.Context, RecoveryRequest) bool { return true })
	if e != nil {
		t.Fatal(e)
	}
	defer clear(key)
	if w := postTest(server, "/emtp/record", p.packet(t, "echo", nil), p.token, origin); w.Code != 401 {
		t.Fatal("old session survived", w.Code)
	}
	peerHello(t, server, "d", old, 401)
	fresh := peerHello(t, server, "d", key, 200)
	r := fresh.packet(t, "echo", nil)
	if v := fresh.read(t, postTest(server, "/emtp/record", r, fresh.token, origin), r); v.Status != 200 {
		t.Fatal(v)
	}
}
