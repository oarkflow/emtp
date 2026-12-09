//go:build linux || darwin || freebsd

package entropy

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestChannelLifecycle(t *testing.T) {
	d := t.TempDir()
	os.Chmod(d, 0700)
	a, b := filepath.Join(d, "send"), filepath.Join(d, "receive")
	id := [16]byte{1}
	key := bytes.Repeat([]byte{7}, 32)
	payload := 32
	data := make([]byte, MaterialPerSlot(payload)*4)
	rand.Read(data)
	os.WriteFile(a, data, 0600)
	os.WriteFile(b, data, 0600)
	s, e := Open(a, key, id, Sender, payload, true)
	if e != nil {
		t.Fatal(e)
	}
	r, e := Open(b, key, id, Receiver, payload, true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Open(a, key, id, Sender, payload, false); e == nil {
		t.Fatal("duplicate owner")
	}
	pkt, e := s.Seal([]byte("hello"))
	if e != nil {
		t.Fatal(e)
	}
	p, e := r.OpenRecord(pkt)
	if e != nil || string(p) != "hello" {
		t.Fatal(e, string(p))
	}
	if _, e = r.OpenRecord(pkt); e == nil {
		t.Fatal("replay")
	}
	s.Close()
	r.Close()
	s, e = Open(a, key, id, Sender, payload, false)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	r, e = Open(b, key, id, Receiver, payload, false)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	if s.Next() != 1 || r.Next() != 1 {
		t.Fatal("cursor reset")
	}
	pkt, e = s.Seal([]byte("tamper"))
	if e != nil {
		t.Fatal(e)
	}
	pkt[len(pkt)-1] ^= 1
	if _, e = r.OpenRecord(pkt); e == nil || r.Next() != 2 {
		t.Fatal("forgery did not retire slot")
	}
	pkt, e = s.Seal(nil)
	if e != nil {
		t.Fatal(e)
	}
	p, e = r.OpenRecord(pkt)
	if e != nil || len(p) != 0 {
		t.Fatal(e)
	}
	if e = s.SkipTo(4); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Seal(nil); e == nil {
		t.Fatal("entropy reused")
	}
	if _, e = r.OpenRecord(pkt); e == nil {
		t.Fatal("replay")
	}
}
func TestToeplitzKnownVector(t *testing.T) {
	seed := make([]byte, 17)
	mask := make([]byte, 16)
	seed[0] = 1
	got := toeplitz(seed, mask, []byte{1})
	if !bytes.Equal(got, append([]byte{1}, make([]byte, 15)...)) {
		t.Fatal(got)
	}
	seed[0] = 2
	got = toeplitz(seed, mask, []byte{2})
	if !bytes.Equal(got, append([]byte{1}, make([]byte, 15)...)) {
		t.Fatal(got)
	}
}
