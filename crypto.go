package emtp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
)

const Suite = "EMTP1-P256-HKDF-SHA256-A256GCM"
const SecretSuite = "EMTP1-P256-PSK-HKDF-SHA256-A256GCM"
const PeerSuite = "EMTP1-P256-PEER-PSK-HKDF-SHA256-A256GCM"
const MaxSequence = uint64(1 << 20)

var b64 = base64.RawURLEncoding

func Encode(b []byte) string { return b64.EncodeToString(b) }
func Decode(s string, n int) ([]byte, error) {
	b, e := b64.Strict().DecodeString(s)
	if e != nil || (n >= 0 && len(b) != n) || Encode(b) != s {
		return nil, errors.New("invalid encoding")
	}
	return b, nil
}
func random(n int) ([]byte, error) {
	b := make([]byte, n)
	_, e := io.ReadFull(rand.Reader, b)
	return b, e
}

// Frame uses an unambiguous, length-prefixed encoding, including domain labels.
func Frame(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint32(out, uint32(len(p)))
		out = append(out, p...)
	}
	return out
}
func Hash(b []byte) []byte            { h := sha256.Sum256(b); return h[:] }
func mac(k, b []byte) []byte          { h := hmac.New(sha256.New, k); h.Write(b); return h.Sum(nil) }
func extract(salt, ikm []byte) []byte { return mac(salt, ikm) }
func expand(prk, info []byte) []byte  { return mac(prk, append(append([]byte{}, info...), 1)) }
func number(n uint64) []byte          { return binary.BigEndian.AppendUint64(nil, n) }
func label(s string) []byte           { return []byte(s) }
func Transcript(origin, suite string, client, server, cn, sn []byte, sid string) []byte {
	return Hash(Frame(label("EMTP/1 handshake"), label(origin), label(suite), client, server, cn, sn, label(sid)))
}

// A PSK is independently provisioned high-entropy material, never a password.
func Derive(shared, psk, transcript []byte) (c2s, s2c, confirm []byte) {
	p := extract(transcript, Frame(shared, psk))
	defer clear(p)
	return expand(p, label("EMTP/1 client chain")), expand(p, label("EMTP/1 server chain")), expand(p, label("EMTP/1 confirmation"))
}
func HelloProof(psk []byte, origin, suite string, public, nonce []byte) []byte {
	return mac(psk, Frame(label("EMTP/1 hello proof"), label(origin), label(suite), public, nonce))
}

// Peer mode adds a credential ID to both handshake bindings.
func PeerTranscript(origin, id string, client, server, cn, sn []byte, sid string) []byte {
	return Hash(Frame(label("EMTP/1 peer handshake"), label(origin), label(PeerSuite), label(id), client, server, cn, sn, label(sid)))
}
func PeerHelloProof(psk []byte, origin, id string, public, nonce []byte) []byte {
	return mac(psk, Frame(label("EMTP/1 peer hello proof"), label(origin), label(PeerSuite), label(id), public, nonce))
}
func Confirmation(key, transcript []byte) []byte {
	return mac(key, Frame(label("EMTP/1 server proof"), transcript))
}
func ClientConfirmation(key, transcript []byte) []byte {
	return mac(key, Frame(label("EMTP/1 client proof"), transcript))
}
func AAD(sid, dir, route string, seq uint64, binding []byte) []byte {
	return Frame(label("EMTP/1 record"), label(sid), label(dir), label(route), number(seq), binding)
}

// Each record derives a fresh AES key and nonce. A chain state is never reused
// for a different plaintext. Senders discard sessions on ambiguous delivery.
func recordAEAD(chain, aad []byte) (cipher.AEAD, []byte, error) {
	k := expand(chain, Frame(label("EMTP/1 record key"), aad))
	defer clear(k)
	n := expand(chain, Frame(label("EMTP/1 record nonce"), aad))
	b, e := aes.NewCipher(k)
	if e != nil {
		return nil, nil, e
	}
	a, e := cipher.NewGCM(b)
	return a, n[:12], e
}
func Seal(chain, aad, plain []byte) ([]byte, error) {
	a, n, e := recordAEAD(chain, aad)
	if e != nil {
		return nil, e
	}
	return a.Seal(nil, n, plain, aad), nil
}
func Open(chain, aad, ciphertext []byte) ([]byte, error) {
	a, n, e := recordAEAD(chain, aad)
	if e != nil {
		return nil, e
	}
	return a.Open(nil, n, ciphertext, aad)
}

// The receipt transition binds BOTH directional chains to the request/response pair.
// This is a protocol construction, not a new or independently proven primitive.
func Advance(chain []byte, seq uint64, request, response []byte) []byte {
	return mac(chain, Frame(label("EMTP/1 receipt ratchet"), number(seq), Hash(request), Hash(response)))
}
func KeyPair() (*ecdh.PrivateKey, error) { return ecdh.P256().GenerateKey(rand.Reader) }
func Shared(k *ecdh.PrivateKey, pub []byte) ([]byte, error) {
	p, e := ecdh.P256().NewPublicKey(pub)
	if e != nil {
		return nil, e
	}
	return k.ECDH(p)
}
