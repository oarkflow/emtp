package emtp

import (
	"fmt"
	"net/http"
)

// MetricsHandler exports aggregate counters only. Serve on a separate protected
// listener; never attach it to public application routing.
func MetricsHandler(s *Server) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/metrics" || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		v := s.Stats()
		for _, k := range []string{"sessions", "handshakes", "records", "rejected", "rate_rejected"} {
			typ := "counter"
			name := "emtp_" + k + "_total"
			if k == "sessions" {
				typ = "gauge"
				name = "emtp_sessions"
			}
			fmt.Fprintf(w, "# TYPE %s %s\n%s %d\n", name, typ, name, v[k])
		}
	})
}
