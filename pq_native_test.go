package emtp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/mlkem"
	"encoding/json"
	"testing"
)

func TestPQHandshake(t *testing.T) {
	secret := bytes.Repeat([]byte{9}, 32)
	store := NewCredentialStore()
	store.Put("d", "alice", secret)
	s, e := New(Config{Origin: origin, Credentials: store, RequirePQ: true, Handler: func(_ context.Context, _ string, b []byte) (int, []byte) { return 200, b }})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	peerHello(t, s, "d", secret, 400)
	dk, e := mlkem.GenerateKey768()
	if e != nil {
		t.Fatal(e)
	}
	kp, _ := KeyPair()
	cp := kp.PublicKey().Bytes()
	cn, _ := random(32)
	pk := dk.EncapsulationKey().Bytes()
	h := Hello{Suite: PQPeerSuite, Credential: "d", Public: Encode(cp), Nonce: Encode(cn), KEMPublic: Encode(pk), Proof: Encode(PQHelloProof(secret, origin, "d", cp, cn, pk))}
	w := postTest(s, "/emtp/hello", h, "", origin)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	var v Welcome
	json.Unmarshal(w.Body.Bytes(), &v)
	sp, _ := Decode(v.Public, 65)
	sn, _ := Decode(v.Nonce, 32)
	ct, _ := Decode(v.KEMCiphertext, PQCiphertextSize)
	ss, e := dk.Decapsulate(ct)
	if e != nil {
		t.Fatal(e)
	}
	ec, _ := Shared(kp, sp)
	tr := PQTranscript(origin, "d", cp, sp, cn, sn, pk, ct, v.SID)
	c, sv, q := DerivePQ(ec, ss, secret, tr)
	proof, _ := Decode(v.Proof, 32)
	if !hmac.Equal(proof, Confirmation(q, tr)) {
		t.Fatal("proof")
	}
	p := &peer{v.SID, w.Result().Cookies()[0].Value, c, sv, ClientConfirmation(q, tr), 0}
	r := p.packet(t, "echo", []byte("pq"))
	if res := p.read(t, postTest(s, "/emtp/record", r, p.token, origin), r); string(res.Body) != "pq" {
		t.Fatal(res)
	}
}
