//go:build linux || darwin || freebsd

package witness_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"emtp"
	"emtp/checkpoint"
	"emtp/research/entropy"
	"emtp/witness"
	"errors"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
func must(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func TestRestoreAndExclusiveOwnership(t *testing.T) {
	dir := t.TempDir()
	wd := t.TempDir()
	must(t, os.Chmod(dir, 0700))
	must(t, os.Chmod(wd, 0700))
	wp := filepath.Join(wd, "authority")
	w, e := witness.Open(wp, key(1), true)
	must(t, e)
	cfg := &checkpoint.Config{Authority: w, Stream: "credentials"}
	p := filepath.Join(dir, "creds")
	s, e := emtp.OpenCredentialStoreAnchored(p, key(2), true, cfg)
	must(t, e)
	must(t, s.Put("device", "account", key(3)))
	snapshot, e := os.ReadFile(p)
	must(t, e)
	p2 := filepath.Join(dir, "clone")
	must(t, os.WriteFile(p2, snapshot, 0600))
	if clone, e := emtp.OpenCredentialStoreAnchored(p2, key(2), false, cfg); e == nil {
		clone.Close()
		t.Fatal("competing host acquired")
	}
	must(t, s.Revoke("device"))
	must(t, s.Close())
	must(t, w.Close())
	w, e = witness.Open(wp, key(1), false)
	must(t, e)
	defer w.Close()
	cfg.Authority = w
	if old, e := emtp.OpenCredentialStoreAnchored(p2, key(2), false, cfg); e == nil {
		old.Close()
		t.Fatal("rollback accepted")
	}
	current, e := os.ReadFile(p)
	must(t, e)
	must(t, os.WriteFile(p2, current, 0600))
	s, e = emtp.OpenCredentialStoreAnchored(p2, key(2), false, cfg)
	must(t, e)
	must(t, s.Close())
	// A recreated journal with the same stream is also rejected.
	if fresh, e := emtp.OpenCredentialStoreAnchored(filepath.Join(dir, "fresh"), key(2), true, cfg); e == nil {
		fresh.Close()
		t.Fatal("stream reset accepted")
	}
}

type uncertain struct {
	checkpoint.Authority
	fail atomic.Bool
}

func (a *uncertain) Apply(ctx context.Context, v checkpoint.Request) error {
	e := a.Authority.Apply(ctx, v)
	if e == nil && v.Action == "advance" && a.fail.Load() {
		return errors.New("simulated lost acknowledgement")
	}
	return e
}
func TestUncertainCommitAndFencedRecovery(t *testing.T) {
	d := t.TempDir()
	must(t, os.Chmod(d, 0700))
	w, e := witness.Open(filepath.Join(d, "w"), key(1), true)
	must(t, e)
	defer w.Close()
	a := &uncertain{Authority: w}
	cfg := &checkpoint.Config{Authority: a, Stream: "c"}
	p := filepath.Join(d, "c")
	s, e := emtp.OpenCredentialStoreAnchored(p, key(2), true, cfg)
	must(t, e)
	a.fail.Store(true)
	if s.Put("x", "p", key(3)) == nil {
		t.Fatal("lost acknowledgement accepted")
	}
	must(t, s.Close())
	if x, e := emtp.OpenCredentialStoreAnchored(p, key(2), false, cfg); e == nil {
		x.Close()
		t.Fatal("uncertain owner takeover")
	}
	h, o, ok := w.Inspect("c")
	if !ok || h.Sequence != 1 || o == "" {
		t.Fatal(h, o)
	}
	must(t, w.Apply(context.Background(), checkpoint.Request{Action: "release", Stream: "c", Owner: o, Previous: h}))
	a.fail.Store(false)
	s, e = emtp.OpenCredentialStoreAnchored(p, key(2), false, cfg)
	must(t, e)
	defer s.Close()
	if s.Put("x", "p", key(3)) == nil {
		t.Fatal("reused key after recovery")
	}
}
func TestConcurrentAcquire(t *testing.T) {
	d := t.TempDir()
	must(t, os.Chmod(d, 0700))
	w, e := witness.Open(filepath.Join(d, "w"), key(1), true)
	must(t, e)
	defer w.Close()
	var h checkpoint.Head
	h.Digest[0] = 1
	o, e := checkpoint.NewOwner()
	must(t, e)
	must(t, w.Apply(context.Background(), checkpoint.Request{Action: "acquire", Stream: "s", Owner: o, Previous: h, Create: true}))
	must(t, w.Apply(context.Background(), checkpoint.Request{Action: "release", Stream: "s", Owner: o, Previous: h}))
	var wg sync.WaitGroup
	var wins atomic.Int32
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o, _ := checkpoint.NewOwner()
			if w.Apply(context.Background(), checkpoint.Request{Action: "acquire", Stream: "s", Owner: o, Previous: h}) == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatal(wins.Load())
	}
}
func TestEntropyRollback(t *testing.T) {
	d := t.TempDir()
	must(t, os.Chmod(d, 0700))
	w, e := witness.Open(filepath.Join(d, "w"), key(1), true)
	must(t, e)
	defer w.Close()
	p := filepath.Join(d, "pad")
	b := make([]byte, entropy.MaterialPerSlot(32)*2)
	_, e = rand.Read(b)
	must(t, e)
	must(t, os.WriteFile(p, b, 0600))
	cfg := &checkpoint.Config{Authority: w, Stream: "pad-send"}
	c, e := entropy.OpenAnchored(p, key(2), [16]byte{1}, entropy.Sender, 32, true, cfg)
	must(t, e)
	old, e := os.ReadFile(p + ".spent")
	must(t, e)
	_, e = c.Seal([]byte("message"))
	must(t, e)
	must(t, c.Close())
	must(t, os.WriteFile(p+".spent", old, 0600))
	if c, e = entropy.OpenAnchored(p, key(2), [16]byte{1}, entropy.Sender, 32, false, cfg); e == nil {
		c.Close()
		t.Fatal("entropy reuse possible")
	}
}
func TestMTLS(t *testing.T) {
	d := t.TempDir()
	must(t, os.Chmod(d, 0700))
	w, e := witness.Open(filepath.Join(d, "w"), key(1), true)
	must(t, e)
	defer w.Close()
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, e)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, e := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	must(t, e)
	ca, e = x509.ParseCertificate(der)
	must(t, e)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	issue := func(name string, serial int64, usage x509.ExtKeyUsage) tls.Certificate {
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, e)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature}
		if usage == x509.ExtKeyUsageServerAuth {
			tmpl.IPAddresses = append(tmpl.IPAddresses, []byte{127, 0, 0, 1})
		}
		der, e := x509.CreateCertificate(rand.Reader, tmpl, ca, &k.PublicKey, caKey)
		must(t, e)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	}
	ts := httptest.NewUnstartedServer(witness.Handler(w, map[string][]string{"node.test": {"credentials"}}))
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{issue("server.test", 2, x509.ExtKeyUsageServerAuth)}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	ts.StartTLS()
	defer ts.Close()
	good, e := checkpoint.NewClient(ts.URL+"/v1/checkpoint", pool, issue("node.test", 3, x509.ExtKeyUsageClientAuth))
	must(t, e)
	bad, e := checkpoint.NewClient(ts.URL+"/v1/checkpoint", pool, issue("bad.test", 4, x509.ExtKeyUsageClientAuth))
	must(t, e)
	o, e := checkpoint.NewOwner()
	must(t, e)
	v := checkpoint.Request{Action: "acquire", Stream: "credentials", Owner: o, Previous: checkpoint.Head{Digest: [32]byte{1}}, Create: true}
	if bad.Apply(context.Background(), v) == nil {
		t.Fatal("wrong SAN accepted")
	}
	must(t, good.Apply(context.Background(), v))
	v.Action = "check"
	v.Create = false
	must(t, good.Apply(context.Background(), v))
	v.Stream = "other"
	if good.Apply(context.Background(), v) == nil {
		t.Fatal("wrong stream accepted")
	}
	v.Stream = "credentials"
	v.Previous.Sequence = 1
	if !errors.Is(good.Apply(context.Background(), v), checkpoint.ErrConflict) {
		t.Fatal("stale head accepted")
	}
}
func TestAnchorCannotBeSilentlyRemoved(t *testing.T) {
	d := t.TempDir()
	must(t, os.Chmod(d, 0700))
	w, e := witness.Open(filepath.Join(d, "w"), key(1), true)
	must(t, e)
	defer w.Close()
	p := filepath.Join(d, "c")
	cfg := &checkpoint.Config{Authority: w, Stream: "c"}
	s, e := emtp.OpenCredentialStoreAnchored(p, key(2), true, cfg)
	must(t, e)
	must(t, s.Close())
	if s, e = emtp.OpenCredentialStore(p, key(2), false); e == nil {
		s.Close()
		t.Fatal("anchor removal accepted")
	}
	cfg.Stream = "different"
	if s, e = emtp.OpenCredentialStoreAnchored(p, key(2), false, cfg); e == nil {
		s.Close()
		t.Fatal("stream substitution accepted")
	}
}

type unavailable struct {
	checkpoint.Authority
	fail atomic.Bool
}

func (a *unavailable) Apply(ctx context.Context, v checkpoint.Request) error {
	if a.fail.Load() {
		return errors.New("simulated network partition")
	}
	return a.Authority.Apply(ctx, v)
}
func TestOutagePoisonAndNoAutomaticResume(t *testing.T) {
	d := t.TempDir()
	must(t, os.Chmod(d, 0700))
	w, e := witness.Open(filepath.Join(d, "w"), key(1), true)
	must(t, e)
	defer w.Close()
	a := &unavailable{Authority: w}
	cfg := &checkpoint.Config{Authority: a, Stream: "c"}
	p := filepath.Join(d, "c")
	s, e := emtp.OpenCredentialStoreAnchored(p, key(2), true, cfg)
	must(t, e)
	must(t, s.Put("one", "p", key(3)))
	a.fail.Store(true)
	if s.Put("two", "p", key(4)) == nil {
		t.Fatal("partition accepted")
	}
	a.fail.Store(false)
	if s.Put("two", "p", key(4)) == nil {
		t.Fatal("automatic resume accepted")
	}
	must(t, s.Close())
	h, o, _ := w.Inspect("c")
	if h.Sequence != 1 || o == "" {
		t.Fatal(h, o)
	}
}
