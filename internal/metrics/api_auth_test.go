package metrics

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func randomHexToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(b)
}

func TestAPIAuthModes(t *testing.T) {
	// APIOpen (zero value): GET /api/v1/alerts returns 200.
	cOpen := New()
	rec := httptest.NewRecorder()
	cOpen.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/alerts", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("APIOpen /api/v1/alerts = %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header on /api/v1/alerts: %q", rec.Header().Get("X-Content-Type-Options"))
	}

	// APIToken: protected /api/* and registered handlers, open observability endpoints.
	tok := randomHexToken(t)
	cTok := New()
	cTok.SetAPIAuth(APIToken, tok)
	cTok.RegisterHandler("/api/v1/blast-radius", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	h := cTok.Handler()

	// No header -> 401 + WWW-Authenticate.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/alerts", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("APIToken no header /api/v1/alerts = %d, want 401", rec.Code)
	}
	if !strings.Contains(rec.Header().Get("WWW-Authenticate"), "Bearer") {
		t.Fatalf("missing WWW-Authenticate Bearer header: %q", rec.Header().Get("WWW-Authenticate"))
	}

	// Wrong token -> 401.
	reqWrong := httptest.NewRequest(http.MethodGet, "/api/v1/alerts", nil)
	reqWrong.Header.Set("Authorization", "Bearer "+tok+"-wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqWrong)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("APIToken wrong token = %d, want 401", rec.Code)
	}

	// Correct token -> 200.
	reqOK := httptest.NewRequest(http.MethodGet, "/api/v1/alerts", nil)
	reqOK.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqOK)
	if rec.Code != http.StatusOK {
		t.Fatalf("APIToken valid token = %d, want 200", rec.Code)
	}

	// Registered handler obeys APIToken too.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/blast-radius?pid=1", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("APIToken /api/v1/blast-radius without header = %d, want 401", rec.Code)
	}
	reqBlastOK := httptest.NewRequest(http.MethodGet, "/api/v1/blast-radius?pid=1", nil)
	reqBlastOK.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqBlastOK)
	if rec.Code != http.StatusOK {
		t.Fatalf("APIToken /api/v1/blast-radius with token = %d, want 200", rec.Code)
	}

	// /metrics, /healthz, /readyz stay 200 with no header.
	for _, p := range []string{"/metrics", "/healthz", "/readyz"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("APIToken %s = %d, want 200", p, rec.Code)
		}
	}

	// APIDisabled: /api/v1/alerts -> 404, / -> 404, /metrics -> 200.
	cDis := New()
	cDis.SetAPIAuth(APIDisabled, "")
	hDis := cDis.Handler()
	for _, tc := range []struct {
		path string
		want int
	}{
		{"/api/v1/alerts", http.StatusNotFound},
		{"/", http.StatusNotFound},
		{"/console.js", http.StatusNotFound},
		{"/metrics", http.StatusOK},
		{"/healthz", http.StatusOK},
		{"/readyz", http.StatusOK},
	} {
		rec = httptest.NewRecorder()
		hDis.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != tc.want {
			t.Fatalf("APIDisabled %s = %d, want %d", tc.path, rec.Code, tc.want)
		}
	}

	// Unknown path /nope -> 404 in every mode.
	for name, col := range map[string]*Collector{"open": cOpen, "token": cTok, "disabled": cDis} {
		rec = httptest.NewRecorder()
		col.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/nope", nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s /nope = %d, want 404", name, rec.Code)
		}
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:9090", true},
		{"[::1]:9090", true},
		{"localhost:9090", true},
		{":9090", false},
		{"0.0.0.0:9090", false},
		{"10.0.0.5:9090", false},
		{"garbage", false},
	}
	for _, c := range cases {
		if got := IsLoopbackAddr(c.addr); got != c.want {
			t.Errorf("IsLoopbackAddr(%q) = %v, want %v", c.addr, got, c.want)
		}
	}
}
