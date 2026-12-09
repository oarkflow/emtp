package emtp

// PQPeerSuite requires both independently provisioned peer credentials and
// ephemeral ML-KEM-768 + P-256. No negotiation or fallback is permitted.
const PQPeerSuite = "EMTP1-P256-MLKEM768-PEER-PSK-HKDF-SHA256-A256GCM"
const PQPublicSize = 1184
const PQCiphertextSize = 1088

func PQHelloProof(psk []byte, origin, id string, cp, cn, kemPublic []byte) []byte {
	return mac(psk, Frame(label("EMTP/1 pq peer hello proof"), label(origin), label(PQPeerSuite), label(id), cp, cn, kemPublic))
}
func PQTranscript(origin, id string, cp, sp, cn, sn, kemPublic, kemCT []byte, sid string) []byte {
	return Hash(Frame(label("EMTP/1 pq peer handshake"), label(origin), label(PQPeerSuite), label(id), cp, sp, cn, sn, kemPublic, kemCT, label(sid)))
}

// Framed fixed-length independent secrets are extracted together, with the
// full transcript as salt. This combiner needs independent composition review.
func DerivePQ(ecdh, kem, psk, tr []byte) (c, s, confirm []byte) {
	p := extract(tr, Frame(ecdh, kem, psk))
	defer clear(p)
	return expand(p, label("EMTP/1 client chain")), expand(p, label("EMTP/1 server chain")), expand(p, label("EMTP/1 confirmation"))
}
