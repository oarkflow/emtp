// Package rank is an experimental leakage-accounting tool, not a cipher.
// Rows are bit vectors over GF(2); width is bounded to 64 for this reference.
package rank

import "errors"

// Rank computes exact GF(2) matrix rank without modifying the input.
func Rank(rows []uint64) int {
	var basis [64]uint64
	count := 0
	for _, v := range rows {
		for i := 63; i >= 0 && v != 0; i-- {
			if v&(uint64(1)<<i) == 0 {
				continue
			}
			if basis[i] == 0 {
				basis[i] = v
				count++
				break
			}
			v ^= basis[i]
		}
	}
	return count
}

// ConditionalEntropy returns H(A R | L R), in bits, when R is uniform
// and both A and L are fixed linear maps. It is not a runtime leakage detector.
func ConditionalEntropy(width int, leak, extract []uint64) (int, error) {
	if width < 1 || width > 64 {
		return 0, errors.New("width must be 1..64")
	}
	rows := make([]uint64, 0, len(leak)+len(extract))
	rows = append(rows, leak...)
	rows = append(rows, extract...)
	if width < 64 {
		for _, r := range rows {
			if r>>width != 0 {
				return 0, errors.New("row outside width")
			}
		}
	}
	return Rank(rows) - Rank(leak), nil
}
