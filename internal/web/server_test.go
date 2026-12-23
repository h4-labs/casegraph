package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/h4-labs/casegraph/internal/skill"
	"github.com/h4-labs/casegraph/internal/store"
)

func TestWebServerSecurityHeadersAndEndpoints(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(filepath.Join(t.TempDir(), "case.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	c, err := st.CreateOrGetCase(ctx, "demo", t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewHandler(Config{
		Store:   st,
		CaseID:  c.ID,
		Specs:   []skill.Spec{{ID: "builtin-inventory", Builtin: true, Parser: "builtin-inventory"}},
		Version: "0.1.0",
		Addr:    "127.0.0.1:8477",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Valid loopback Host returns CSP + JSON.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8477/api/snapshot", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: csp=%q", csp)
	}

	// DNS-rebinding Host header must be rejected.
	badHost := httptest.NewRequest(http.MethodGet, "http://evil.example/api/snapshot", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, badHost)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for foreign Host header, got %d", rec2.Code)
	}

	// Exports + static index serve cleanly.
	for _, path := range []string{"/", "/app.js", "/style.css", "/api/skills", "/api/plan", "/api/verify", "/api/correlations", "/api/chains", "/api/timeline", "/api/trace?entity=demo&depth=2", "/api/attack", "/api/export/ocsf", "/api/export/stix", "/api/export/opengraph", "/api/export/navigator", "/api/export/sigma", "/api/export/sarif", "/api/export/dot", "/api/export/md", "/api/export/html"} {
		r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8477"+path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d", path, w.Code)
		}
	}
}
