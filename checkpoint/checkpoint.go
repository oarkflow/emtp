// Package checkpoint defines an external, monotonic journal ownership authority.
// A successful mutation must be durable before returning. Implementations must
// be linearizable and must never restore an older state.
package checkpoint

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
)

type Head struct {
	Sequence uint64   `json:"sequence"`
	Digest   [32]byte `json:"digest"`
}
type Request struct {
	Action   string `json:"action"`
	Stream   string `json:"stream"`
	Owner    string `json:"owner"`
	Previous Head   `json:"previous"`
	Next     Head   `json:"next"`
	Create   bool   `json:"create"`
}
type Authority interface {
	Apply(context.Context, Request) error
}
type Config struct {
	Authority Authority
	Stream    string
}

func NewOwner() (string, error) {
	var b [32]byte
	_, e := rand.Read(b[:])
	return hex.EncodeToString(b[:]), e
}
func ValidID(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}
func ValidOwner(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

var ErrConflict = errors.New("checkpoint rejected: stale head, owner or invalid transition")
