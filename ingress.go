package emtp

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ProxyConfig enables a distinct, authenticated reverse-proxy ingress mode.
// The immediate peer must match an explicit network AND present a random token.
// The proxy MUST overwrite (not append) all three EMTP ingress headers.
// Use loopback/private isolated networks or authenticated TLS for the backend hop.
type ProxyConfig struct {
	TrustedCIDRs []string
	Token        []byte // 32 random bytes, independent of application/handshake secrets
}
type ingressContextKey struct{}
type ingressContext struct {
	server *Server
	ip     netip.Addr
}

func parsePeer(remote string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return netip.Addr{}, err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return netip.Addr{}, errors.New("invalid peer address")
	}
	return ip.Unmap(), nil
}
func singleHeader(r *http.Request, name string) (string, bool) {
	v := r.Header.Values(name)
	return firstSingle(v)
}
func firstSingle(v []string) (string, bool) {
	if len(v) != 1 || v[0] == "" || strings.ContainsAny(v[0], ",\r\n") {
		return "", false
	}
	return v[0], true
}
func configureProxy(p *ProxyConfig) ([]netip.Prefix, []byte, error) {
	if p == nil {
		return nil, nil, nil
	}
	if len(p.Token) != 32 || len(p.TrustedCIDRs) == 0 {
		return nil, nil, errors.New("proxy requires explicit CIDRs and 32-byte token")
	}
	var nets []netip.Prefix
	for _, raw := range p.TrustedCIDRs {
		n, e := netip.ParsePrefix(raw)
		if e != nil || n.Bits() == 0 || n.Addr().Is4In6() || n != n.Masked() {
			return nil, nil, errors.New("invalid or overly broad proxy CIDR")
		}
		nets = append(nets, n)
	}
	return nets, bytes.Clone(p.Token), nil
}
func (s *Server) validateIngress(r *http.Request) (netip.Addr, bool) {
	if r.Host != mustHost(s.cfg.Origin) {
		return netip.Addr{}, false
	}
	if v, ok := r.Context().Value(ingressContextKey{}).(ingressContext); ok && v.server == s {
		return v.ip, true
	}
	peer, err := parsePeer(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	if len(s.proxyNets) == 0 {
		if r.TLS == nil {
			return netip.Addr{}, false
		}
		// Forwarding headers are not authority in direct mode.
		return peer, true
	}
	trusted := false
	for _, n := range s.proxyNets {
		if n.Contains(peer) {
			trusted = true
			break
		}
	}
	if !trusted {
		return netip.Addr{}, false
	}
	scheme, ok := singleHeader(r, "X-Forwarded-Proto")
	if !ok || scheme != "https" {
		return netip.Addr{}, false
	}
	token, ok := singleHeader(r, "X-EMTP-Proxy-Token")
	if !ok {
		return netip.Addr{}, false
	}
	raw, e := Decode(token, 32)
	if e != nil {
		return netip.Addr{}, false
	}
	defer clear(raw)
	if subtle.ConstantTimeCompare(raw, s.proxyToken) != 1 {
		return netip.Addr{}, false
	}
	ipstr, ok := singleHeader(r, "X-EMTP-Client-IP")
	if !ok {
		return netip.Addr{}, false
	}
	ip, e := netip.ParseAddr(ipstr)
	if e != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// Guard applies the same ingress trust policy to an entire HTTP application,
// including SDK/static files. It strips proxy authority headers from downstream code.
// ServeHTTP also validates ingress when used without Guard.
func (s *Server) Guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Headers(w)
		ip, ok := s.validateIngress(r)
		if !ok {
			s.reject(w, 403)
			return
		}
		r = r.Clone(context.WithValue(r.Context(), ingressContextKey{}, ingressContext{s, ip}))
		for _, name := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port", "X-Real-IP", "X-EMTP-Proxy-Token", "X-EMTP-Client-IP"} {
			r.Header.Del(name)
		}
		next.ServeHTTP(w, r)
	})
}
