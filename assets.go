package emtp

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed web/*
var assets embed.FS

func BrowserDemo() http.Handler {
	sub, _ := fs.Sub(assets, "web")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Headers(w)
		if _, err := fs.Stat(sub, "mlkem.wasm"); err == nil {
			w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			http.Error(w, "method not allowed", 405)
			return
		}
		if r.URL.Path == "/hardened-example" {
			r.URL.Path = "/hardened-example.html"
		}
		switch r.URL.Path {
		case "/", "/hardened-example.html", "/client.js", "/download.js", "/upload.js", "/demo.js", "/example.js", "/style.css", "/pq.js", "/wasm_exec.js", "/mlkem.wasm":
			http.FileServer(http.FS(sub)).ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}
