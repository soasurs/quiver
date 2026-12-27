// Package dashboard serves Quiver's embedded, zero-framework web dashboard.
package dashboard

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed static/*
var staticFS embed.FS

const cspHeader = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"

// Handler returns an http.Handler serving the embedded dashboard UI and static assets
// with strict security headers.
func Handler() http.Handler {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic("dashboard: embed fs: " + err.Error())
	}
	fileSrv := http.StripPrefix("/assets/", http.FileServer(http.FS(sub)))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", cspHeader)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")

		if r.URL.Path == "/" || r.URL.Path == "/index.html" {
			data, err := fs.ReadFile(sub, "index.html")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("Cache-Control", "no-cache")
			_, _ = w.Write(data)
			return
		}
		if len(r.URL.Path) > len("/assets/") && r.URL.Path[:len("/assets/")] == "/assets/" {
			if r.URL.Path == "/assets/index.html" {
				http.NotFound(w, r)
				return
			}
			h.Set("Cache-Control", "no-cache")
			fileSrv.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})
}
