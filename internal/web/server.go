package web

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/export"
	"github.com/h4-labs/casegraph/internal/planner"
	"github.com/h4-labs/casegraph/internal/skill"
	"github.com/h4-labs/casegraph/internal/store"
)

//go:embed static/*
var staticFS embed.FS

// Config configures the embedded read-only dual-graph workbench server.
type Config struct {
	Store   *store.Store
	CaseID  int64
	Specs   []skill.Spec
	Version string
	Addr    string
}

// NewHandler constructs the HTTP handler with strict CSP, nosniff, and Host checks.
func NewHandler(cfg Config) (http.Handler, error) {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		return nil, err
	}
	fileSrv := http.FileServer(http.FS(sub))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/snapshot", func(w http.ResponseWriter, r *http.Request) {
		snap, err := cfg.Store.GetSnapshot(r.Context(), cfg.CaseID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, snap)
	})

	mux.HandleFunc("GET /api/skills", func(w http.ResponseWriter, r *http.Request) {
		type item struct {
			skill.Spec
			Available  bool   `json:"available"`
			BinaryPath string `json:"binary_path,omitempty"`
		}
		out := make([]item, 0, len(cfg.Specs))
		for _, sp := range cfg.Specs {
			bp := sp.ResolveBinary()
			out = append(out, item{Spec: sp, Available: bp != "", BinaryPath: bp})
		}
		writeJSON(w, http.StatusOK, out)
	})

	mux.HandleFunc("GET /api/plan", func(w http.ResponseWriter, r *http.Request) {
		snap, err := cfg.Store.GetSnapshot(r.Context(), cfg.CaseID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		recs := planner.RecommendDeterministic(snap, cfg.Specs)
		writeJSON(w, http.StatusOK, map[string]any{"recommendations": recs})
	})

	mux.HandleFunc("GET /api/verify", func(w http.ResponseWriter, r *http.Request) {
		res, err := cfg.Store.VerifyEvidence(r.Context(), cfg.CaseID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		okCount, modCount, missCount := 0, 0, 0
		for _, v := range res {
			switch v.Status {
			case "OK":
				okCount++
			case "MODIFIED":
				modCount++
			case "MISSING":
				missCount++
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       okCount,
			"modified": modCount,
			"missing":  missCount,
			"results":  res,
		})
	})

	mux.HandleFunc("GET /api/export/{format}", func(w http.ResponseWriter, r *http.Request) {
		snap, err := cfg.Store.GetSnapshot(r.Context(), cfg.CaseID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		format := strings.ToLower(r.PathValue("format"))
		switch format {
		case "json":
			b, err := export.ToJSON(snap)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="casegraph.json"`)
			_, _ = w.Write(b)
		case "sarif":
			b, err := export.ToSARIF(snap, cfg.Version)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/sarif+json; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="casegraph.sarif.json"`)
			_, _ = w.Write(b)
		case "dot":
			w.Header().Set("Content-Type", "text/vnd.graphviz; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="casegraph.dot"`)
			_, _ = w.Write([]byte(export.ToDOT(snap)))
		case "md", "markdown":
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="casegraph-report.md"`)
			_, _ = w.Write([]byte(export.ToMarkdown(snap)))
		default:
			writeJSONError(w, http.StatusBadRequest, "unsupported export format (use json, sarif, dot, md)")
		}
	})

	mux.Handle("GET /", fileSrv)

	bindHost, _, _ := net.SplitHostPort(cfg.Addr)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAllowedHost(r.Host, bindHost) {
			writeJSONError(w, http.StatusForbidden, "disallowed Host header")
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		mux.ServeHTTP(w, r)
	}), nil
}

// ListenAndServe runs the workbench HTTP server until ctx is cancelled.
func ListenAndServe(ctx context.Context, cfg Config) error {
	h, err := NewHandler(cfg)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)
	case err := <-errCh:
		return err
	}
}

func isAllowedHost(reqHost, bindHost string) bool {
	if reqHost == "" {
		return true
	}
	h := reqHost
	if host, _, err := net.SplitHostPort(reqHost); err == nil {
		h = host
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	if h == "127.0.0.1" || h == "localhost" || h == "::1" {
		return true
	}
	if bindHost != "" && strings.ToLower(strings.Trim(bindHost, "[]")) == h {
		return true
	}
	return false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
