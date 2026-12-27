package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDashboardHandler(t *testing.T) {
	h := Handler()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: got %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("GET /: unexpected Content-Type %q", ct)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Fatalf("GET /: missing strict CSP header: %q", csp)
	}
	if !strings.Contains(rec.Body.String(), "/assets/app.js") {
		t.Fatal("GET /: missing /assets/app.js script reference")
	}

	// Serve ES module assets.
	for _, asset := range []string{"/assets/app.js", "/assets/i18n.js"} {
		req = httptest.NewRequest(http.MethodGet, asset, nil)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: got %d, want 200", asset, rec.Code)
		}
	}

	// Unknown paths and /assets/index.html return 404.
	for _, p := range []string{"/unknown", "/assets/nope.js", "/assets/index.html"} {
		req = httptest.NewRequest(http.MethodGet, p, nil)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s: got %d, want 404", p, rec.Code)
		}
	}
}
