package emtp

import "crypto/mlkem"

func PQAvailable() bool { return true }
func pqEncapsulate(public []byte) (shared, ciphertext []byte, err error) {
	ek, e := mlkem.NewEncapsulationKey768(public)
	if e != nil {
		return nil, nil, e
	}
	shared, ciphertext = ek.Encapsulate()
	return shared, ciphertext, nil
}
