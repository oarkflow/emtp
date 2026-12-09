package witness

import (
	"emtp/checkpoint"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// Handler requires verified mTLS identity and a per-identity explicit stream
// allowlist. No administrative recovery or inspection is available over HTTP.
func Handler(s *Store, grants map[string][]string) http.Handler {
	acl := map[string]map[string]bool{}
	for name, streams := range grants {
		acl[name] = map[string]bool{}
		for _, stream := range streams {
			if checkpoint.ValidID(stream) {
				acl[name][stream] = true
			}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != "POST" || r.URL.Path != "/v1/checkpoint" || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "rejected", 403)
			return
		}
		var v checkpoint.Request
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		d.DisallowUnknownFields()
		if d.Decode(&v) != nil || d.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid request", 400)
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		allowed := false
		for _, name := range leaf.DNSNames {
			if acl[name][v.Stream] {
				allowed = true
				break
			}
		}
		if !allowed {
			http.Error(w, "rejected", 403)
			return
		}
		if e := s.Apply(r.Context(), v); e != nil {
			if errors.Is(e, checkpoint.ErrConflict) {
				http.Error(w, "conflict", 409)
			} else {
				http.Error(w, "unavailable", 503)
			}
			return
		}
		w.WriteHeader(204)
	})
}
