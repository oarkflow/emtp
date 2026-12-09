package emtp

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetrics(t *testing.T) {
	s, e := New(Config{Origin: "https://example.test", AllowClassical: true, Handler: func(context.Context, string, []byte) (int, []byte) { return 200, nil }})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	h := MetricsHandler(s)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "emtp_sessions 0") || !strings.Contains(w.Body.String(), "emtp_rejected_total 0") {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/metrics?x=1", nil))
	if w.Code != 404 {
		t.Fatal(w.Code)
	}
}
