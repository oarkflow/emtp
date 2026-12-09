package emtp

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestIndependentCombinerVector(t *testing.T) {
	raw, e := os.ReadFile("tests/combiner-vector.json")
	if e != nil {
		t.Fatal(e)
	}
	var v map[string]string
	if e = json.Unmarshal(raw, &v); e != nil {
		t.Fatal(e)
	}
	get := func(k string) []byte {
		b, e := hex.DecodeString(v[k])
		if e != nil || len(b) != 32 {
			t.Fatalf("bad fixture %s", k)
		}
		return b
	}
	check := func(k string, b []byte) {
		t.Helper()
		if hex.EncodeToString(b) != v[k] {
			t.Fatalf("mismatch %s", k)
		}
	}
	c, s, q := DerivePQ(get("ecdh"), get("kem"), get("psk"), get("transcript"))
	check("client", c)
	check("server", s)
	check("confirm", q)
	check("serverProof", Confirmation(q, get("transcript")))
	check("clientProof", ClientConfirmation(q, get("transcript")))
	check("receipt", Advance(c, 7, []byte("fixture-request"), []byte("fixture-response")))
}
