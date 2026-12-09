package emtp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

// BridgeRoute is an administrator-defined fixed upstream request. Browser
// input cannot set the destination, method, headers, or follow redirects.
type BridgeRoute struct{ Method, URL, ContentType string }
type BridgeAuthorizer func(context.Context, SessionInfo, string, []byte) bool

// HTTPBridge dispatches decrypted records to existing HTTP applications. Only
// peer-mode credentials are accepted, and every route requires authorization.
// The upstream sees plaintext; it must be trusted and isolated. This is an
// application adapter, not a transparent forward proxy or account-login flow.
type HTTPBridge struct {
	routes    map[string]BridgeRoute
	authorize BridgeAuthorizer
	client    *http.Client
	transport *http.Transport
}

func NewHTTPBridge(routes map[string]BridgeRoute, authorize BridgeAuthorizer) (*HTTPBridge, error) {
	if authorize == nil || len(routes) == 0 || len(routes) > 4096 {
		return nil, errors.New("bridge requires bounded routes and authorizer")
	}
	safe := make(map[string]BridgeRoute, len(routes))
	for name, r := range routes {
		if !validRoute(name) || name == "emtp.close" {
			return nil, errors.New("invalid bridge route")
		}
		switch r.Method {
		case "GET", "POST", "PUT", "PATCH", "DELETE":
		default:
			return nil, errors.New("invalid bridge method")
		}
		u, e := url.Parse(r.URL)
		if e != nil || u.Host == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
			return nil, errors.New("invalid upstream URL")
		}
		if u.Scheme != "https" {
			ip, e := netip.ParseAddr(u.Hostname())
			if u.Scheme != "http" || e != nil || !ip.IsLoopback() {
				return nil, errors.New("upstream must use HTTPS or literal loopback HTTP")
			}
		}
		if r.ContentType == "" {
			r.ContentType = "application/octet-stream"
		}
		if _, e := http.NewRequest(r.Method, r.URL, nil); e != nil {
			return nil, errors.New("invalid upstream request")
		}
		safe[name] = r
	}
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext, ForceAttemptHTTP2: true, DisableCompression: true, TLSHandshakeTimeout: 4 * time.Second, ResponseHeaderTimeout: 8 * time.Second, MaxResponseHeaderBytes: 16384, MaxIdleConns: 64, MaxIdleConnsPerHost: 16, MaxConnsPerHost: 32, IdleConnTimeout: 45 * time.Second}
	cl := &http.Client{Transport: tr, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &HTTPBridge{safe, authorize, cl, tr}, nil
}
func (b *HTTPBridge) Close() { b.transport.CloseIdleConnections() }
func (b *HTTPBridge) Handle(ctx context.Context, name string, body []byte) (int, []byte) {
	session, ok := SessionFromContext(ctx)
	if !ok || (session.Suite != PeerSuite && session.Suite != PQPeerSuite) || session.Principal == "" {
		return 401, nil
	}
	route, ok := b.routes[name]
	if !ok {
		return 404, nil
	}
	if !b.authorize(ctx, session, name, body) {
		return 403, nil
	}
	if len(body) > maxBody/2 || route.Method == "GET" && len(body) != 0 {
		return 400, nil
	}
	req, e := http.NewRequestWithContext(ctx, route.Method, route.URL, bytes.NewReader(body))
	if e != nil {
		return 502, nil
	}
	// No application or browser cookies, ingress credential, client-provided
	// destination, or identity headers are forwarded. Upstream auth is separate.
	if session.OperationRef != "" {
		req.Header.Set("X-EMTP-Operation-Ref", session.OperationRef)
	}
	req.Header.Set("Content-Type", route.ContentType)
	req.Header.Set("Accept-Encoding", "identity")
	res, e := b.client.Do(req)
	if e != nil {
		return 502, nil
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return 502, nil
	}
	if res.Header.Get("Content-Encoding") != "" && res.Header.Get("Content-Encoding") != "identity" {
		return 502, nil
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, maxBody/2+1))
	if e != nil || len(data) > maxBody/2 {
		return 502, nil
	}
	return res.StatusCode, data
}
