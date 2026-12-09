//go:build !linux && !darwin && !freebsd

package journal

import (
	"emtp/checkpoint"
	"errors"
)

type Journal struct{}

func Open(string, []byte, string, bool, func([]byte) error) (*Journal, error) {
	return nil, errors.New("durable journal unsupported on this platform")
}
func (*Journal) Append([]byte) error { return errors.New("unsupported") }
func (*Journal) Close() error        { return nil }

func OpenAnchored(string, []byte, string, bool, func([]byte) error, *checkpoint.Config) (*Journal, error) {
	return nil, errors.New("unsupported")
}
func (*Journal) Check() error { return errors.New("unsupported") }
