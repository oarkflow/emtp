package checkpoint

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"time"
)

// NewClient requires an explicit CA and client certificate. No proxy, redirect,
// environment-derived trust or plaintext fallback is allowed.
func NewClient(endpoint string, roots *x509.CertPool, cert tls.Certificate) (Authority, error) {
	u, e := url.Parse(endpoint)
	if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "/v1/checkpoint" || roots == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return nil, errors.New("invalid checkpoint mTLS configuration")
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots.Clone(), Certificates: []tls.Certificate{cert}}, ForceAttemptHTTP2: true, MaxIdleConns: 8, MaxConnsPerHost: 16, IdleConnTimeout: 30 * time.Second, ResponseHeaderTimeout: 3 * time.Second}
	return &client{endpoint, &http.Client{Transport: tr, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type client struct {
	endpoint string
	http     *http.Client
}

func (c *client) Apply(ctx context.Context, v Request) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	r, e := http.NewRequestWithContext(ctx, "POST", c.endpoint, bytes.NewReader(b))
	if e != nil {
		return e
	}
	r.Header.Set("Content-Type", "application/json")
	res, e := c.http.Do(r)
	if e != nil {
		return e
	}
	defer res.Body.Close()
	_, e = io.Copy(io.Discard, io.LimitReader(res.Body, 1024))
	if e != nil {
		return e
	}
	if res.StatusCode == 204 {
		return nil
	}
	if res.StatusCode == 409 {
		return ErrConflict
	}
	return errors.New("checkpoint authority unavailable")
}
