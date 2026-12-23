package web

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/attack"
	"github.com/h4-labs/casegraph/internal/chains"
	"github.com/h4-labs/casegraph/internal/export"
	"github.com/h4-labs/casegraph/internal/planner"
	"github.com/h4-labs/casegraph/internal/skill"
	"github.com/h4-labs/casegraph/internal/store"
	"github.com/h4-labs/casegraph/internal/trace"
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

// TimelineEvent merges observed facts and evidence recordings into chronological order.
type TimelineEvent struct {
	Timestamp  string `json:"timestamp"`
	Kind       string `json:"kind"` // fact | correlation | evidence
	Severity   string `json:"severity,omitempty"`
	RuleID     string `json:"rule_id,omitempty"`
	Collector  string `json:"collector,omitempty"`
	Title      string `json:"title"`
	SourcePath string `json:"source_path"`
	AnchorRef  string `json:"anchor_ref,omitempty"`
	SHA256     string `json:"sha256"`
}

// BuildTimeline produces a sorted chronological timeline from a snapshot.
func BuildTimeline(snap store.Snapshot) []TimelineEvent {
	var out []TimelineEvent
	for _, f := range snap.Facts {
		ts := f.ObservedAt
		if ts == "" {
			ts = f.CreatedAt
		}
		k := "fact"
		if strings.HasPrefix(f.RuleID, "CORR-") {
			k = "correlation"
		}
		out = append(out, TimelineEvent{
			Timestamp:  ts,
			Kind:       k,
			Severity:   f.Severity,
			RuleID:     f.RuleID,
			Collector:  f.SkillID,
			Title:      f.Title,
			SourcePath: f.SourcePath,
			AnchorRef:  f.AnchorRef,
			SHA256:     f.EvidenceSHA256,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Timestamp != out[j].Timestamp {
			return out[i].Timestamp < out[j].Timestamp
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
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

	mux.HandleFunc("GET /api/correlations", func(w http.ResponseWriter, r *http.Request) {
		snap, err := cfg.Store.GetSnapshot(r.Context(), cfg.CaseID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		var corr []store.Fact
		for _, f := range snap.Facts {
			if f.SkillID == "correlate" || strings.HasPrefix(f.RuleID, "CORR-") {
				corr = append(corr, f)
			}
		}
		if corr == nil {
			corr = []store.Fact{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"correlations": corr})
	})

	mux.HandleFunc("GET /api/chains", func(w http.ResponseWriter, r *http.Request) {
		snap, err := cfg.Store.GetSnapshot(r.Context(), cfg.CaseID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, chains.Analyze(snap))
	})

	mux.HandleFunc("GET /api/timeline", func(w http.ResponseWriter, r *http.Request) {
		snap, err := cfg.Store.GetSnapshot(r.Context(), cfg.CaseID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		tl := BuildTimeline(snap)
		if tl == nil {
			tl = []TimelineEvent{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"events": tl})
	})

	mux.HandleFunc("GET /api/trace", func(w http.ResponseWriter, r *http.Request) {
		snap, err := cfg.Store.GetSnapshot(r.Context(), cfg.CaseID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		entity := r.URL.Query().Get("entity")
		depth := 2
		if raw := r.URL.Query().Get("depth"); raw != "" {
			if d, perr := strconv.Atoi(raw); perr == nil {
				depth = d
			}
		}
		writeJSON(w, http.StatusOK, trace.Build(snap, entity, depth))
	})

	mux.HandleFunc("GET /api/attack", func(w http.ResponseWriter, r *http.Request) {
		snap, err := cfg.Store.GetSnapshot(r.Context(), cfg.CaseID)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		type entry struct {
			attack.Technique
			Count   int      `json:"count"`
			FactIDs []int64  `json:"fact_ids"`
			Rules   []string `json:"rules"`
		}
		byID := map[string]*entry{}
		ruleSeen := map[string]map[string]bool{}
		for _, f := range snap.Facts {
			for _, t := range attack.MapFact(f.RuleID, f.Title, f.Detail) {
				e := byID[t.ID]
				if e == nil {
					e = &entry{Technique: t}
					byID[t.ID] = e
					ruleSeen[t.ID] = map[string]bool{}
				}
				e.Count++
				e.FactIDs = append(e.FactIDs, f.ID)
				if !ruleSeen[t.ID][f.RuleID] {
					ruleSeen[t.ID][f.RuleID] = true
					e.Rules = append(e.Rules, f.RuleID)
				}
			}
		}
		list := make([]entry, 0, len(byID))
		for _, e := range byID {
			list = append(list, *e)
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].Count != list[j].Count {
				return list[i].Count > list[j].Count
			}
			return list[i].ID < list[j].ID
		})
		writeJSON(w, http.StatusOK, map[string]any{"techniques": list})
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
		case "ocsf":
			b, err := export.ToOCSFJSONL(snap, cfg.Version)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="casegraph.ocsf.jsonl"`)
			_, _ = w.Write(b)
		case "stix":
			b, err := export.ToSTIXBundle(snap, cfg.Version)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/stix+json; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="casegraph.stix.json"`)
			_, _ = w.Write(b)
		case "opengraph", "bloodhound":
			b, err := export.ToBloodHoundOpenGraph(snap)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="bloodhound-opengraph.json"`)
			_, _ = w.Write(b)
		case "navigator", "attack-navigator":
			b, err := export.ToATTACKNavigatorLayer(snap)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="attack-navigator.json"`)
			_, _ = w.Write(b)
		case "sigma":
			b, err := export.ToSigmaYAML(snap)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="detected-sigma.yml"`)
			_, _ = w.Write(b)
		case "dot":
			w.Header().Set("Content-Type", "text/vnd.graphviz; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="casegraph.dot"`)
			_, _ = w.Write([]byte(export.ToDOT(snap)))
		case "md", "markdown":
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="casegraph-report.md"`)
			_, _ = w.Write([]byte(export.ToMarkdown(snap)))
		case "html":
			b, err := export.ToHTML(snap, cfg.Version)
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="casegraph-report.html"`)
			_, _ = w.Write(b)
		default:
			writeJSONError(w, http.StatusBadRequest, "unsupported export format (use json, sarif, ocsf, stix, opengraph, navigator, sigma, dot, md, html)")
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
