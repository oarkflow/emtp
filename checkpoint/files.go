package checkpoint

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"os"
)

// Flags is shared by server and offline tools. All fields must be present or
// all absent; absence preserves the explicitly unanchored legacy mode.
type Flags struct{ Endpoint, CA, Cert, Key, Stream string }

func (f *Flags) Register(fs *flag.FlagSet) {
	fs.StringVar(&f.Endpoint, "checkpoint-url", "", "independent witness HTTPS URL ending /v1/checkpoint")
	fs.StringVar(&f.CA, "checkpoint-ca", "", "witness CA PEM")
	fs.StringVar(&f.Cert, "checkpoint-cert", "", "checkpoint client certificate PEM")
	fs.StringVar(&f.Key, "checkpoint-key", "", "checkpoint client private key PEM")
	fs.StringVar(&f.Stream, "checkpoint-stream", "", "unique immutable journal stream ID")
}
func (f Flags) Config() (*Config, error) {
	if f.Endpoint == "" && f.CA == "" && f.Cert == "" && f.Key == "" && f.Stream == "" {
		return nil, nil
	}
	if f.Endpoint == "" || f.CA == "" || f.Cert == "" || f.Key == "" || !ValidID(f.Stream) {
		return nil, errors.New("all checkpoint flags required")
	}
	st, e := os.Stat(f.Key)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("checkpoint key must be private regular file")
	}
	pem, e := os.ReadFile(f.CA)
	if e != nil {
		return nil, e
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid witness CA")
	}
	cert, e := tls.LoadX509KeyPair(f.Cert, f.Key)
	if e != nil {
		return nil, e
	}
	a, e := NewClient(f.Endpoint, roots, cert)
	if e != nil {
		return nil, e
	}
	return &Config{Authority: a, Stream: f.Stream}, nil
}
