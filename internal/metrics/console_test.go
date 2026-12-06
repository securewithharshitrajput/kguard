package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestConsoleXSSAndSecurityHeaders(t *testing.T) {
	c := New()
	h := c.Handler()

	// Root HTML page.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", rec.Code)
	}
	html := rec.Body.String()
	if !strings.Contains(html, `<script src="/console.js"></script>`) {
		t.Fatalf("GET / missing external script tag")
	}
	if strings.Contains(html, "onclick=") {
		t.Fatalf("GET / must not contain inline onclick=")
	}
	if strings.Contains(html, "innerHTML = data") || strings.Contains(html, "innerHTML=") {
		t.Fatalf("GET / must not contain innerHTML")
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("GET / missing Content-Security-Policy header")
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("GET / missing X-Content-Type-Options: nosniff")
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("GET / missing Referrer-Policy: no-referrer")
	}

	// /console.js asset.
	recJS := httptest.NewRecorder()
	h.ServeHTTP(recJS, httptest.NewRequest(http.MethodGet, "/console.js", nil))
	if recJS.Code != http.StatusOK {
		t.Fatalf("GET /console.js = %d, want 200", recJS.Code)
	}
	if !strings.HasPrefix(recJS.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("GET /console.js Content-Type = %q, want text/javascript*", recJS.Header().Get("Content-Type"))
	}
	js := recJS.Body.String()
	if !strings.Contains(js, "function esc(") {
		t.Fatalf("/console.js missing function esc(")
	}
	if strings.Contains(js, "onclick=") || strings.Contains(js, "innerHTML") {
		t.Fatalf("/console.js must not contain onclick= or innerHTML")
	}
}
