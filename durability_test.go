//go:build linux || darwin || freebsd

package emtp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func privateDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	return d
}
func TestDurableCredentials(t *testing.T) {
	path := filepath.Join(privateDir(t), "registry")
	key := bytes.Repeat([]byte{1}, 32)
	a, b := bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	s, e := OpenCredentialStore(path, key, true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = OpenCredentialStore(path, key, false); e == nil {
		t.Fatal("duplicate ownership")
	}
	if e = s.Put("a", "alice", a); e != nil {
		t.Fatal(e)
	}
	if e = s.Put("a", "alice", b); e != nil {
		t.Fatal(e)
	}
	v, _ := s.lookup("a")
	if v.generation != 2 {
		t.Fatal(v.generation)
	}
	if e = s.Revoke("a"); e != nil {
		t.Fatal(e)
	}
	s.Close()
	s, e = OpenCredentialStore(path, key, false)
	if e != nil {
		t.Fatal(e)
	}
	if _, ok := s.lookup("a"); ok {
		t.Fatal("revoked credential restored")
	}
	if s.Put("other", "bob", a) == nil || s.Put("a", "alice", b) == nil {
		t.Fatal("retired key reused")
	}
	if e = s.Put("a", "alice", bytes.Repeat([]byte{4}, 32)); e != nil {
		t.Fatal(e)
	}
	v, _ = s.lookup("a")
	if v.generation != 3 {
		t.Fatal(v.generation)
	}
	s.Close()
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("alice")) || bytes.Contains(raw, a) {
		t.Fatal("plaintext in journal")
	}
	if _, e = OpenCredentialStore(path, b, false); e == nil {
		t.Fatal("wrong key")
	}
	raw[len(raw)-1] ^= 1
	os.WriteFile(path, raw, 0600)
	if _, e = OpenCredentialStore(path, key, false); e == nil {
		t.Fatal("tampering accepted")
	}
}
func TestJournalIncompleteAndPermissions(t *testing.T) {
	d := privateDir(t)
	path := filepath.Join(d, "registry")
	key := bytes.Repeat([]byte{9}, 32)
	s, e := OpenCredentialStore(path, key, true)
	if e != nil {
		t.Fatal(e)
	}
	s.Close()
	if _, e = OpenCredentialStore(path, bytes.Repeat([]byte{8}, 32), false); e == nil {
		t.Fatal("wrong empty-journal key")
	}
	link := filepath.Join(d, "link")
	os.Symlink(path, link)
	if _, e = OpenCredentialStore(link, key, false); e == nil {
		t.Fatal("symlink accepted")
	}
	os.Chmod(path, 0644)
	if _, e = OpenCredentialStore(path, key, false); e == nil {
		t.Fatal("public journal")
	}
	os.Chmod(path, 0600)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	f.Write([]byte{0, 0})
	f.Close()
	if _, e = OpenCredentialStore(path, key, false); e == nil {
		t.Fatal("torn journal accepted")
	}
}
func opPacket(t *testing.T, p *peer, route, id string, body []byte) Packet {
	t.Helper()
	raw, _ := json.Marshal(Request{Route: route, OperationID: id, Body: body})
	ct, e := Seal(p.c, AAD(p.sid, "c2s", "/emtp/record", p.seq, nil), raw)
	if e != nil {
		t.Fatal(e)
	}
	v := Packet{SID: p.sid, Seq: p.seq, Data: Encode(ct)}
	if p.seq == 0 {
		v.Proof = Encode(p.proof)
	}
	return v
}
func TestDurableOperations(t *testing.T) {
	path := filepath.Join(privateDir(t), "ops")
	key := bytes.Repeat([]byte{7}, 32)
	secret := bytes.Repeat([]byte{8}, 32)
	l, e := OpenOperationLedger(path, key, true)
	if e != nil {
		t.Fatal(e)
	}
	store := NewCredentialStore()
	store.Put("dev", "alice", secret)
	var calls atomic.Int64
	var allow atomic.Bool
	allow.Store(true)
	newServer := func(l *OperationLedger) *Server {
		s, e := New(Config{Origin: origin, Credentials: store, Operations: l, OperationRoutes: map[string]bool{"write": true}, AuthorizeOperation: func(context.Context, SessionInfo, string, []byte) bool { return allow.Load() }, Handler: func(ctx context.Context, r string, b []byte) (int, []byte) {
			info, _ := SessionFromContext(ctx)
			if info.OperationRef == "" {
				t.Error("missing operation ref")
			}
			calls.Add(1)
			if string(b) == "uncertain" {
				return 500, nil
			}
			return 201, b
		}})
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	s := newServer(l)
	p := peerHello(t, s, "dev", secret, 200)
	id := Encode(bytes.Repeat([]byte{1}, 16))
	pending := Encode(bytes.Repeat([]byte{2}, 16))
	send := func(p *peer, op string, body []byte) Response {
		v := opPacket(t, p, "write", op, body)
		return p.read(t, postTest(s, "/emtp/record", v, p.token, origin), v)
	}
	if v := send(p, id, []byte("ok")); v.Status != 201 {
		t.Fatal(v)
	}
	if v := send(p, pending, []byte("uncertain")); v.Status != 503 {
		t.Fatal(v)
	}
	s.Close()
	l.Close()
	l, e = OpenOperationLedger(path, key, false)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	s = newServer(l)
	defer s.Close()
	p = peerHello(t, s, "dev", secret, 200)
	if v := send(p, id, []byte("ok")); v.Status != 201 || string(v.Body) != "ok" {
		t.Fatal(v)
	}
	if v := send(p, id, []byte("changed")); v.Status != 409 {
		t.Fatal(v)
	}
	if v := send(p, pending, []byte("uncertain")); v.Status != 409 {
		t.Fatal(v)
	}
	if calls.Load() != 2 {
		t.Fatal(calls.Load())
	}
	allow.Store(false)
	if v := send(p, id, []byte("ok")); v.Status != 403 {
		t.Fatal(v)
	}
	allow.Store(true)
	if e = l.ResolvePending("alice", "write", pending, 202, []byte("reconciled")); e != nil {
		t.Fatal(e)
	}
	if v := send(p, pending, []byte("uncertain")); v.Status != 202 || string(v.Body) != "reconciled" {
		t.Fatal(v)
	}
}
func TestOperationConcurrentAndCrash(t *testing.T) {
	path := filepath.Join(privateDir(t), "ops")
	key := bytes.Repeat([]byte{7}, 32)
	l, e := OpenOperationLedger(path, key, true)
	if e != nil {
		t.Fatal(e)
	}
	id := Encode(bytes.Repeat([]byte{1}, 16))
	k := opKey("alice", "write", id)
	var count atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, run, e := l.begin(k, []byte("x"))
			if e != nil {
				t.Error(e)
			}
			if run {
				count.Add(1)
			}
		}()
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatal(count.Load())
	}
	if l.ResolvePending("alice", "write", id, 200, nil) == nil {
		t.Fatal("resolved live operation")
	}
	l.Close()
	l, e = OpenOperationLedger(path, key, false)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	if v, run, e := l.begin(k, []byte("x")); e != nil || run || v.Status != 409 {
		t.Fatal(v, run, e)
	}
}
func TestPQDomainSeparationAndGate(t *testing.T) {
	a, b, c := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, 32)
	tr := Hash([]byte("transcript"))
	x, y, z := DerivePQ(a, b, c, tr)
	if hmac.Equal(x, y) || hmac.Equal(y, z) {
		t.Fatal("direction collision")
	}
	x2, _, _ := DerivePQ(a, c, b, tr)
	if hmac.Equal(x, x2) {
		t.Fatal("secret substitution")
	}
	if !PQAvailable() {
		_, e := New(Config{Origin: origin, Credentials: NewCredentialStore(), RequirePQ: true, Handler: func(context.Context, string, []byte) (int, []byte) { return 200, nil }})
		if e == nil {
			t.Fatal("PQ silently downgraded")
		}
	}
}

func TestStrictJSON(t *testing.T) {
	for _, raw := range []string{`{"sid":"x","seq":0,"seq":1,"data":"x"}`, `{"SID":"x","seq":0,"data":"x"}`, `{"sid":"x","data":"x"}`, `{"sid":"x","seq":null,"data":"x"}`, `{"sid":"x","seq":0,"data":{"x":1}}`, `{"sid":"x","seq":0,"data":"x"} {}`} {
		var p Packet
		if strictDecode([]byte(raw), &p) == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	var p Packet
	if e := strictDecode([]byte(`{"sid":"x","seq":0,"data":"x"}`), &p); e != nil {
		t.Fatal(e)
	}
}

func FuzzStrictPacket(f *testing.F) {
	f.Add([]byte(`{"sid":"x","seq":0,"data":"x"}`))
	f.Add([]byte(`{"sid":"x","seq":0,"seq":1,"data":"x"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 16384 {
			return
		}
		var p Packet
		if strictDecode(b, &p) == nil {
			r, e := json.Marshal(p)
			if e != nil {
				t.Fatal(e)
			}
			var p2 Packet
			if strictDecode(r, &p2) != nil || p2 != p {
				t.Fatal("round-trip mismatch")
			}
		}
	})
}
func BenchmarkRecordCrypto4KiB(b *testing.B)   { benchmarkRecordCrypto(b, 4096) }
func BenchmarkRecordCrypto512KiB(b *testing.B) { benchmarkRecordCrypto(b, 512<<10) }
func benchmarkRecordCrypto(b *testing.B, n int) {
	key := bytes.Repeat([]byte{1}, 32)
	payload := make([]byte, n)
	b.SetBytes(int64(n))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		aad := AAD("bench", "c2s", "/emtp/record", uint64(i), nil)
		ct, e := Seal(key, aad, payload)
		if e != nil {
			b.Fatal(e)
		}
		pt, e := Open(key, aad, ct)
		if e != nil || len(pt) != n {
			b.Fatal(e)
		}
	}
}
