package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/h4-labs/casegraph/internal/redact"
	_ "modernc.org/sqlite"
)

// Store wraps the pure-Go SQLite dual-graph database.
type Store struct {
	db   *sql.DB
	path string
}

// Case represents one investigation workspace.
type Case struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	TargetPath string `json:"target_path"`
	Notes      string `json:"notes"`
	CreatedAt  string `json:"created_at"`
	UpdatedAt  string `json:"updated_at"`
}

// Hypothesis is an Investigation Graph node guiding skill execution.
type Hypothesis struct {
	ID        int64  `json:"id"`
	CaseID    int64  `json:"case_id"`
	Title     string `json:"title"`
	Rationale string `json:"rationale"`
	Status    string `json:"status"`
	Source    string `json:"source"`
	CreatedAt string `json:"created_at"`
	UpdatedAt string `json:"updated_at"`
}

// SkillRun records one deterministic tool execution with hashes and exit metadata.
type SkillRun struct {
	ID           int64    `json:"id"`
	CaseID       int64    `json:"case_id"`
	HypothesisID *int64   `json:"hypothesis_id,omitempty"`
	SkillID      string   `json:"skill_id"`
	SkillVersion string   `json:"skill_version,omitempty"`
	BinaryPath   string   `json:"binary_path,omitempty"`
	BinarySHA256 string   `json:"binary_sha256,omitempty"`
	Args         []string `json:"args"`
	TargetPath   string   `json:"target_path"`
	Status       string   `json:"status"`
	ExitCode     int      `json:"exit_code"`
	StdoutSHA256 string   `json:"stdout_sha256,omitempty"`
	StderrSHA256 string   `json:"stderr_sha256,omitempty"`
	ErrorText    string   `json:"error_text,omitempty"`
	StartedAt    string   `json:"started_at"`
	FinishedAt   string   `json:"finished_at"`
}

// EvidenceFile tracks a file's recorded SHA-256 digest for chain-of-custody verification.
type EvidenceFile struct {
	Path       string `json:"path"`
	SHA256     string `json:"sha256"`
	SizeBytes  int64  `json:"size_bytes"`
	FileKind   string `json:"file_kind"`
	RecordedAt string `json:"recorded_at,omitempty"`
}

// Node is an Entity Graph observable.
type Node struct {
	ID        int64          `json:"id"`
	CaseID    int64          `json:"case_id,omitempty"`
	Kind      string         `json:"kind"`
	Key       string         `json:"key"`
	Label     string         `json:"label"`
	Meta      map[string]any `json:"meta,omitempty"`
	FirstSeen string         `json:"first_seen,omitempty"`
	LastSeen  string         `json:"last_seen,omitempty"`
}

// Edge links two Entity Graph nodes under a skill run.
type Edge struct {
	ID          int64  `json:"id"`
	SrcNodeID   int64  `json:"src_node_id"`
	SrcKind     string `json:"src_kind,omitempty"`
	SrcKey      string `json:"src_key,omitempty"`
	Rel         string `json:"rel"`
	DstNodeID   int64  `json:"dst_node_id"`
	DstKind     string `json:"dst_kind,omitempty"`
	DstKey      string `json:"dst_key,omitempty"`
	SkillRunID  int64  `json:"skill_run_id"`
	EvidenceRef string `json:"evidence_ref,omitempty"`
}

// Fact is an Investigation Graph finding anchored to a concrete evidence digest & reference.
type Fact struct {
	ID             int64   `json:"id"`
	CaseID         int64   `json:"case_id,omitempty"`
	SkillRunID     int64   `json:"skill_run_id"`
	SkillID        string  `json:"skill_id,omitempty"`
	HypothesisID   *int64  `json:"hypothesis_id,omitempty"`
	RuleID         string  `json:"rule_id"`
	Severity       string  `json:"severity"`
	Title          string  `json:"title"`
	Detail         string  `json:"detail,omitempty"`
	SourcePath     string  `json:"source_path"`
	EvidenceSHA256 string  `json:"evidence_sha256"`
	AnchorRef      string  `json:"anchor_ref"`
	ObservedAt     string  `json:"observed_at,omitempty"`
	CreatedAt      string  `json:"created_at,omitempty"`
	LinkedNodeIDs  []int64 `json:"linked_node_ids,omitempty"`
}

// NodeRef identifies an Entity Graph node within a GraphDelta.
type NodeRef struct {
	Kind string
	Key  string
	Role string
}

// EdgeInput specifies an Entity Graph relation to insert inside ApplyDelta.
type EdgeInput struct {
	SrcKind     string
	SrcKey      string
	Rel         string
	DstKind     string
	DstKey      string
	EvidenceRef string
}

// FactInput specifies a Fact to insert inside ApplyDelta.
type FactInput struct {
	HypothesisID   *int64
	RuleID         string
	Severity       string
	Title          string
	Detail         string
	SourcePath     string
	EvidenceSHA256 string
	AnchorRef      string
	ObservedAt     string
	Links          []NodeRef
}

// GraphDelta is the normalized output emitted by any skill adapter.
type GraphDelta struct {
	EvidenceFiles []EvidenceFile
	Nodes         []Node
	Edges         []EdgeInput
	Facts         []FactInput
}

// Summary reports aggregate dual-graph counts for a case.
type Summary struct {
	Case          Case           `json:"case"`
	NodeCount     int            `json:"node_count"`
	EdgeCount     int            `json:"edge_count"`
	FactCount     int            `json:"fact_count"`
	RunCount      int            `json:"run_count"`
	EvidenceCount int            `json:"evidence_count"`
	HypoCount     int            `json:"hypothesis_count"`
	NodesByKind   map[string]int `json:"nodes_by_kind"`
	FactsBySev    map[string]int `json:"facts_by_severity"`
	RunsByStatus  map[string]int `json:"runs_by_status"`
}

// Snapshot returns the complete dual-graph bundle for visualization or export.
type Snapshot struct {
	Summary    Summary        `json:"summary"`
	Hypotheses []Hypothesis   `json:"hypotheses"`
	SkillRuns  []SkillRun     `json:"skill_runs"`
	Evidence   []EvidenceFile `json:"evidence_files"`
	Nodes      []Node         `json:"nodes"`
	Edges      []Edge         `json:"edges"`
	Facts      []Fact         `json:"facts"`
}

// VerifyResult reports the integrity state of one recorded evidence file.
type VerifyResult struct {
	Path         string `json:"path"`
	RecordedHash string `json:"recorded_sha256"`
	ActualHash   string `json:"actual_sha256,omitempty"`
	Status       string `json:"status"` // OK | MODIFIED | MISSING | ERROR
	Error        string `json:"error,omitempty"`
}

// Open opens (or creates) a SQLite WAL database and ensures schema invariants exist.
func Open(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("database path is empty")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	// Single-writer discipline avoids SQLITE_BUSY under concurrent HTTP reads + CLI runs.
	db.SetMaxOpenConns(1)
	_, _ = db.Exec(`PRAGMA busy_timeout = 5000;`)
	if _, err := db.Exec(Schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	return &Store{db: db, path: path}, nil
}

// OpenReadOnly opens an existing casegraph SQLite database without executing DDL
// or mutating journal/WAL state, rejecting unrelated SQLite files safely.
func OpenReadOnly(path string) (*Store, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("database path is empty")
	}
	if _, err := os.Stat(path); err != nil {
		return nil, err
	}
	escaped := strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(filepath.ToSlash(path))
	dsn := "file:" + escaped + "?mode=ro&_pragma=busy_timeout(5000)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite read-only %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	var cnt int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('cases','facts','nodes','skill_runs')`).Scan(&cnt); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("inspect sqlite %s: %w", path, err)
	}
	if cnt < 4 {
		_ = db.Close()
		return nil, fmt.Errorf("not a casegraph database (found %d/4 schema tables)", cnt)
	}
	return &Store{db: db, path: path}, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	return s.db.Close()
}

// Path returns the SQLite file path.
func (s *Store) Path() string {
	return s.path
}

// CreateOrGetCase creates a case or returns the existing case with the same name.
func (s *Store) CreateOrGetCase(ctx context.Context, name, targetPath, notes string) (Case, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Case{}, errors.New("case name is required")
	}
	targetPath = redact.CleanTargetPath(targetPath)
	if targetPath == "" {
		return Case{}, errors.New("target path is required")
	}
	now := nowRFC3339()
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO cases(name, target_path, notes, created_at, updated_at) VALUES (?, ?, ?, ?, ?)`,
		name, targetPath, redact.ScrubText(notes), now, now,
	)
	if err != nil {
		return Case{}, err
	}
	return s.GetCaseByName(ctx, name)
}

// GetCaseByName fetches a case by unique name.
func (s *Store) GetCaseByName(ctx context.Context, name string) (Case, error) {
	var c Case
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, target_path, notes, created_at, updated_at FROM cases WHERE name = ?`,
		name,
	).Scan(&c.ID, &c.Name, &c.TargetPath, &c.Notes, &c.CreatedAt, &c.UpdatedAt)
	return c, err
}

// GetDefaultCase returns the most recently updated case.
func (s *Store) GetDefaultCase(ctx context.Context) (Case, error) {
	var c Case
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, target_path, notes, created_at, updated_at FROM cases ORDER BY id ASC LIMIT 1`,
	).Scan(&c.ID, &c.Name, &c.TargetPath, &c.Notes, &c.CreatedAt, &c.UpdatedAt)
	return c, err
}

// ListCases lists all cases in the database.
func (s *Store) ListCases(ctx context.Context) ([]Case, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, name, target_path, notes, created_at, updated_at FROM cases ORDER BY id ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Case
	for rows.Next() {
		var c Case
		if err := rows.Scan(&c.ID, &c.Name, &c.TargetPath, &c.Notes, &c.CreatedAt, &c.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AddHypothesis inserts or returns an existing hypothesis for a case.
func (s *Store) AddHypothesis(ctx context.Context, caseID int64, title, rationale, source string) (int64, error) {
	title = strings.TrimSpace(redact.ScrubText(title))
	if title == "" {
		return 0, errors.New("hypothesis title is required")
	}
	switch source {
	case "operator", "builtin", "llm_proposal":
	default:
		source = "operator"
	}
	now := nowRFC3339()
	_, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO hypotheses(case_id, title, rationale, status, source, created_at, updated_at)
		 VALUES (?, ?, ?, 'open', ?, ?, ?)`,
		caseID, title, redact.ScrubText(rationale), source, now, now,
	)
	if err != nil {
		return 0, err
	}
	var id int64
	err = s.db.QueryRowContext(ctx,
		`SELECT id FROM hypotheses WHERE case_id = ? AND title = ?`, caseID, title,
	).Scan(&id)
	return id, err
}

// SeedDefaultHypotheses creates the baseline investigative hypotheses for a case.
func (s *Store) SeedDefaultHypotheses(ctx context.Context, caseID int64) error {
	seeds := []struct{ title, rationale string }{
		{"Artifact inventory and binary integrity baseline", "Establish SHA-256 digests and file formats before attributing detections."},
		{"Exposed credentials in agent logs or source trees", "Check live and deleted AI coding agent stores and repository files without storing raw secrets."},
		{"Desktop Electron fuse or ASAR hardening gaps", "Inspect embedded fuse wires and ASAR headers offline for risky defaults or outdated runtimes."},
		{"GitHub Actions workflow supply-chain risks", "Audit CI workflows offline for template injection, pinned-ref gaps, or credential persistence."},
		{"Suspicious host events or network egress", "Correlate EVTX Sigma hits (Hayabusa) and DNS/TLS/HTTP flows (TShark) when logs or PCAPs exist."},
	}
	for _, sd := range seeds {
		if _, err := s.AddHypothesis(ctx, caseID, sd.title, sd.rationale, "builtin"); err != nil {
			return err
		}
	}
	return nil
}

// RecordSkillRun inserts one skill execution row and returns its ID.
func (s *Store) RecordSkillRun(ctx context.Context, r SkillRun) (int64, error) {
	argsJSON, err := json.Marshal(r.Args)
	if err != nil {
		argsJSON = []byte("[]")
	}
	if r.StartedAt == "" {
		r.StartedAt = nowRFC3339()
	}
	if r.FinishedAt == "" {
		r.FinishedAt = nowRFC3339()
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO skill_runs(
			case_id, hypothesis_id, skill_id, skill_version, binary_path, binary_sha256,
			args_json, target_path, status, exit_code, stdout_sha256, stderr_sha256,
			error_text, started_at, finished_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		r.CaseID, r.HypothesisID, r.SkillID, r.SkillVersion, r.BinaryPath, r.BinarySHA256,
		string(argsJSON), redact.CleanTargetPath(r.TargetPath), r.Status, r.ExitCode,
		r.StdoutSHA256, r.StderrSHA256, redact.TruncateUTF8(redact.ScrubText(r.ErrorText), 1024),
		r.StartedAt, r.FinishedAt,
	)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ApplyDelta atomically persists evidence files, entity nodes, edges, anchored facts,
// and cross-graph links produced by a single skill run.
func (s *Store) ApplyDelta(ctx context.Context, caseID, skillRunID int64, delta GraphDelta) (nodesUpserted, edgesAdded, factsAdded int, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, 0, err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()

	now := nowRFC3339()
	for _, ef := range delta.EvidenceFiles {
		p := redact.CleanTargetPath(ef.Path)
		if p == "" || !redact.IsHexSHA256(ef.SHA256) {
			err = fmt.Errorf("invalid evidence file record: path=%q sha256=%q", ef.Path, ef.SHA256)
			return
		}
		kind := ef.FileKind
		if kind == "" {
			kind = "unknown"
		}
		if _, err = tx.ExecContext(ctx,
			`INSERT INTO evidence_files(case_id, path, sha256, size_bytes, file_kind, recorded_at)
			 VALUES (?, ?, ?, ?, ?, ?)
			 ON CONFLICT(case_id, path) DO UPDATE SET
			   sha256 = excluded.sha256,
			   size_bytes = excluded.size_bytes,
			   file_kind = excluded.file_kind,
			   recorded_at = excluded.recorded_at`,
			caseID, p, ef.SHA256, ef.SizeBytes, kind, now,
		); err != nil {
			return
		}
	}

	nodeIDs := make(map[string]int64, len(delta.Nodes))
	upsertNode := func(kind, key, label string, meta map[string]any) (int64, error) {
		key = redact.ScrubText(strings.TrimSpace(key))
		if key == "" {
			return 0, fmt.Errorf("empty node key for kind %q", kind)
		}
		mapKey := kind + "\x00" + key
		if id, ok := nodeIDs[mapKey]; ok {
			return id, nil
		}
		label = redact.TruncateUTF8(redact.ScrubText(strings.TrimSpace(label)), 256)
		if label == "" {
			label = redact.TruncateUTF8(key, 128)
		}
		metaBytes := []byte("{}")
		if len(meta) > 0 {
			scrubbed := scrubMap(meta)
			if b, merr := json.Marshal(scrubbed); merr == nil {
				metaBytes = b
			}
		}
		if _, e := tx.ExecContext(ctx,
			`INSERT INTO nodes(case_id, kind, node_key, label, meta_json, first_seen, last_seen)
			 VALUES (?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(case_id, kind, node_key) DO UPDATE SET
			   label = excluded.label,
			   meta_json = CASE WHEN excluded.meta_json != '{}' THEN excluded.meta_json ELSE nodes.meta_json END,
			   last_seen = excluded.last_seen`,
			caseID, kind, key, label, string(metaBytes), now, now,
		); e != nil {
			return 0, e
		}
		var id int64
		if e := tx.QueryRowContext(ctx,
			`SELECT id FROM nodes WHERE case_id = ? AND kind = ? AND node_key = ?`,
			caseID, kind, key,
		).Scan(&id); e != nil {
			return 0, e
		}
		nodeIDs[mapKey] = id
		return id, nil
	}

	for _, n := range delta.Nodes {
		if _, err = upsertNode(n.Kind, n.Key, n.Label, n.Meta); err != nil {
			return
		}
		nodesUpserted++
	}

	for _, ed := range delta.Edges {
		var srcID, dstID int64
		if srcID, err = upsertNode(ed.SrcKind, ed.SrcKey, ed.SrcKey, nil); err != nil {
			return
		}
		if dstID, err = upsertNode(ed.DstKind, ed.DstKey, ed.DstKey, nil); err != nil {
			return
		}
		res, e := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO edges(case_id, src_node_id, rel, dst_node_id, skill_run_id, evidence_ref, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			caseID, srcID, strings.TrimSpace(ed.Rel), dstID, skillRunID, redact.ScrubText(ed.EvidenceRef), now,
		)
		if e != nil {
			err = e
			return
		}
		if n, _ := res.RowsAffected(); n > 0 {
			edgesAdded++
		}
	}

	for _, f := range delta.Facts {
		sev := normalizeSeverity(f.Severity)
		srcPath := redact.CleanTargetPath(f.SourcePath)
		anchor := strings.TrimSpace(redact.ScrubText(f.AnchorRef))
		ruleID := strings.TrimSpace(f.RuleID)
		title := redact.TruncateUTF8(redact.ScrubText(strings.TrimSpace(f.Title)), 240)
		detail := redact.TruncateUTF8(redact.ScrubText(strings.TrimSpace(f.Detail)), 2048)

		if !redact.IsHexSHA256(f.EvidenceSHA256) {
			err = fmt.Errorf("fact %q rejected: invalid evidence_sha256 %q (must be 64 lowercase hex chars)", ruleID, f.EvidenceSHA256)
			return
		}
		if srcPath == "" || anchor == "" {
			err = fmt.Errorf("fact %q rejected: source_path and anchor_ref are required", ruleID)
			return
		}

		dedup := factDedupHash(ruleID, srcPath, f.EvidenceSHA256, anchor)
		res, e := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO facts(
				case_id, skill_run_id, hypothesis_id, rule_id, severity, title, detail,
				source_path, evidence_sha256, anchor_ref, observed_at, dedup_hash, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			caseID, skillRunID, f.HypothesisID, ruleID, sev, title, detail,
			srcPath, f.EvidenceSHA256, anchor, f.ObservedAt, dedup, now,
		)
		if e != nil {
			err = e
			return
		}
		var factID int64
		if n, _ := res.RowsAffected(); n > 0 {
			factsAdded++
			factID, _ = res.LastInsertId()
		} else {
			if e := tx.QueryRowContext(ctx,
				`SELECT id FROM facts WHERE case_id = ? AND dedup_hash = ?`, caseID, dedup,
			).Scan(&factID); e != nil {
				err = e
				return
			}
		}

		for _, ln := range f.Links {
			nid, e := upsertNode(ln.Kind, ln.Key, ln.Key, nil)
			if e != nil {
				err = e
				return
			}
			role := ln.Role
			if role == "" {
				role = "subject"
			}
			if _, e := tx.ExecContext(ctx,
				`INSERT OR IGNORE INTO fact_links(fact_id, node_id, role) VALUES (?, ?, ?)`,
				factID, nid, role,
			); e != nil {
				err = e
				return
			}
		}

		// Promote hypothesis status to supported once an anchored fact links to it.
		if f.HypothesisID != nil && sev != "INFO" {
			_, _ = tx.ExecContext(ctx,
				`UPDATE hypotheses SET status = 'supported', updated_at = ?
				 WHERE id = ? AND status = 'open'`,
				now, *f.HypothesisID,
			)
		}
	}

	_, _ = tx.ExecContext(ctx, `UPDATE cases SET updated_at = ? WHERE id = ?`, now, caseID)
	err = tx.Commit()
	return
}

// GetSummary computes aggregate counts for a case.
func (s *Store) GetSummary(ctx context.Context, caseID int64) (Summary, error) {
	var sum Summary
	sum.NodesByKind = map[string]int{}
	sum.FactsBySev = map[string]int{}
	sum.RunsByStatus = map[string]int{}

	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, target_path, notes, created_at, updated_at FROM cases WHERE id = ?`, caseID,
	).Scan(&sum.Case.ID, &sum.Case.Name, &sum.Case.TargetPath, &sum.Case.Notes, &sum.Case.CreatedAt, &sum.Case.UpdatedAt)
	if err != nil {
		return sum, err
	}

	for _, qc := range []struct {
		query string
		dst   *int
	}{
		{`SELECT COUNT(*) FROM nodes WHERE case_id = ?`, &sum.NodeCount},
		{`SELECT COUNT(*) FROM edges WHERE case_id = ?`, &sum.EdgeCount},
		{`SELECT COUNT(*) FROM facts WHERE case_id = ?`, &sum.FactCount},
		{`SELECT COUNT(*) FROM skill_runs WHERE case_id = ?`, &sum.RunCount},
		{`SELECT COUNT(*) FROM evidence_files WHERE case_id = ?`, &sum.EvidenceCount},
		{`SELECT COUNT(*) FROM hypotheses WHERE case_id = ?`, &sum.HypoCount},
	} {
		if qerr := s.db.QueryRowContext(ctx, qc.query, caseID).Scan(qc.dst); qerr != nil {
			return sum, qerr
		}
	}

	fillCounts := func(query string, dst map[string]int) error {
		rows, qerr := s.db.QueryContext(ctx, query, caseID)
		if qerr != nil {
			return qerr
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var c int
			if serr := rows.Scan(&k, &c); serr != nil {
				return serr
			}
			dst[k] = c
		}
		return rows.Err()
	}
	if err := fillCounts(`SELECT kind, COUNT(*) FROM nodes WHERE case_id = ? GROUP BY kind`, sum.NodesByKind); err != nil {
		return sum, err
	}
	if err := fillCounts(`SELECT severity, COUNT(*) FROM facts WHERE case_id = ? GROUP BY severity`, sum.FactsBySev); err != nil {
		return sum, err
	}
	if err := fillCounts(`SELECT status, COUNT(*) FROM skill_runs WHERE case_id = ? GROUP BY status`, sum.RunsByStatus); err != nil {
		return sum, err
	}
	return sum, nil
}

// GetSnapshot loads the full dual-graph snapshot for UI rendering or exports.
func (s *Store) GetSnapshot(ctx context.Context, caseID int64) (Snapshot, error) {
	var snap Snapshot
	sum, err := s.GetSummary(ctx, caseID)
	if err != nil {
		return snap, err
	}
	snap.Summary = sum
	snap.Hypotheses = []Hypothesis{}
	snap.SkillRuns = []SkillRun{}
	snap.Evidence = []EvidenceFile{}
	snap.Nodes = []Node{}
	snap.Edges = []Edge{}
	snap.Facts = []Fact{}

	rows, err := s.db.QueryContext(ctx,
		`SELECT id, case_id, title, rationale, status, source, created_at, updated_at
		 FROM hypotheses WHERE case_id = ? ORDER BY id ASC`, caseID,
	)
	if err != nil {
		return snap, fmt.Errorf("snapshot hypotheses: %w", err)
	}
	for rows.Next() {
		var h Hypothesis
		if err := rows.Scan(&h.ID, &h.CaseID, &h.Title, &h.Rationale, &h.Status, &h.Source, &h.CreatedAt, &h.UpdatedAt); err != nil {
			rows.Close()
			return snap, fmt.Errorf("scan hypothesis: %w", err)
		}
		snap.Hypotheses = append(snap.Hypotheses, h)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return snap, fmt.Errorf("iterate hypotheses: %w", err)
	}
	rows.Close()

	rows, err = s.db.QueryContext(ctx,
		`SELECT id, case_id, hypothesis_id, skill_id, skill_version, binary_path, binary_sha256,
		        args_json, target_path, status, exit_code, stdout_sha256, stderr_sha256,
		        error_text, started_at, finished_at
		 FROM skill_runs WHERE case_id = ? ORDER BY id ASC`, caseID,
	)
	if err != nil {
		return snap, fmt.Errorf("snapshot skill_runs: %w", err)
	}
	for rows.Next() {
		var r SkillRun
		var argsRaw string
		var hyp sql.NullInt64
		if err := rows.Scan(&r.ID, &r.CaseID, &hyp, &r.SkillID, &r.SkillVersion, &r.BinaryPath, &r.BinarySHA256,
			&argsRaw, &r.TargetPath, &r.Status, &r.ExitCode, &r.StdoutSHA256, &r.StderrSHA256,
			&r.ErrorText, &r.StartedAt, &r.FinishedAt); err != nil {
			rows.Close()
			return snap, fmt.Errorf("scan skill_run: %w", err)
		}
		if hyp.Valid {
			v := hyp.Int64
			r.HypothesisID = &v
		}
		_ = json.Unmarshal([]byte(argsRaw), &r.Args)
		snap.SkillRuns = append(snap.SkillRuns, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return snap, fmt.Errorf("iterate skill_runs: %w", err)
	}
	rows.Close()

	rows, err = s.db.QueryContext(ctx,
		`SELECT path, sha256, size_bytes, file_kind, recorded_at
		 FROM evidence_files WHERE case_id = ? ORDER BY path ASC`, caseID,
	)
	if err != nil {
		return snap, fmt.Errorf("snapshot evidence_files: %w", err)
	}
	for rows.Next() {
		var e EvidenceFile
		if err := rows.Scan(&e.Path, &e.SHA256, &e.SizeBytes, &e.FileKind, &e.RecordedAt); err != nil {
			rows.Close()
			return snap, fmt.Errorf("scan evidence_file: %w", err)
		}
		snap.Evidence = append(snap.Evidence, e)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return snap, fmt.Errorf("iterate evidence_files: %w", err)
	}
	rows.Close()

	rows, err = s.db.QueryContext(ctx,
		`SELECT id, case_id, kind, node_key, label, meta_json, first_seen, last_seen
		 FROM nodes WHERE case_id = ? ORDER BY kind ASC, node_key ASC`, caseID,
	)
	if err != nil {
		return snap, fmt.Errorf("snapshot nodes: %w", err)
	}
	for rows.Next() {
		var n Node
		var metaRaw string
		if err := rows.Scan(&n.ID, &n.CaseID, &n.Kind, &n.Key, &n.Label, &metaRaw, &n.FirstSeen, &n.LastSeen); err != nil {
			rows.Close()
			return snap, fmt.Errorf("scan node: %w", err)
		}
		if metaRaw != "" && metaRaw != "{}" {
			_ = json.Unmarshal([]byte(metaRaw), &n.Meta)
		}
		snap.Nodes = append(snap.Nodes, n)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return snap, fmt.Errorf("iterate nodes: %w", err)
	}
	rows.Close()

	rows, err = s.db.QueryContext(ctx,
		`SELECT e.id, e.src_node_id, ns.kind, ns.node_key, e.rel, e.dst_node_id, nd.kind, nd.node_key, e.skill_run_id, e.evidence_ref
		 FROM edges e
		 JOIN nodes ns ON ns.id = e.src_node_id
		 JOIN nodes nd ON nd.id = e.dst_node_id
		 WHERE e.case_id = ? ORDER BY e.id ASC`, caseID,
	)
	if err != nil {
		return snap, fmt.Errorf("snapshot edges: %w", err)
	}
	for rows.Next() {
		var ed Edge
		if err := rows.Scan(&ed.ID, &ed.SrcNodeID, &ed.SrcKind, &ed.SrcKey, &ed.Rel,
			&ed.DstNodeID, &ed.DstKind, &ed.DstKey, &ed.SkillRunID, &ed.EvidenceRef); err != nil {
			rows.Close()
			return snap, fmt.Errorf("scan edge: %w", err)
		}
		snap.Edges = append(snap.Edges, ed)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return snap, fmt.Errorf("iterate edges: %w", err)
	}
	rows.Close()

	linksByFact := map[int64][]int64{}
	rows, err = s.db.QueryContext(ctx,
		`SELECT fl.fact_id, fl.node_id FROM fact_links fl
		 JOIN facts f ON f.id = fl.fact_id WHERE f.case_id = ? ORDER BY fl.fact_id, fl.node_id`, caseID,
	)
	if err != nil {
		return snap, fmt.Errorf("snapshot fact_links: %w", err)
	}
	for rows.Next() {
		var fid, nid int64
		if err := rows.Scan(&fid, &nid); err != nil {
			rows.Close()
			return snap, fmt.Errorf("scan fact_link: %w", err)
		}
		linksByFact[fid] = append(linksByFact[fid], nid)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return snap, fmt.Errorf("iterate fact_links: %w", err)
	}
	rows.Close()

	rows, err = s.db.QueryContext(ctx,
		`SELECT f.id, f.case_id, f.skill_run_id, sr.skill_id, f.hypothesis_id,
		        f.rule_id, f.severity, f.title, f.detail, f.source_path, f.evidence_sha256,
		        f.anchor_ref, f.observed_at, f.created_at
		 FROM facts f
		 JOIN skill_runs sr ON sr.id = f.skill_run_id
		 WHERE f.case_id = ?
		 ORDER BY CASE f.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 WHEN 'LOW' THEN 3 ELSE 4 END, f.id ASC`, caseID,
	)
	if err != nil {
		return snap, fmt.Errorf("snapshot facts: %w", err)
	}
	for rows.Next() {
		var f Fact
		var hyp sql.NullInt64
		if err := rows.Scan(&f.ID, &f.CaseID, &f.SkillRunID, &f.SkillID, &hyp,
			&f.RuleID, &f.Severity, &f.Title, &f.Detail, &f.SourcePath,
			&f.EvidenceSHA256, &f.AnchorRef, &f.ObservedAt, &f.CreatedAt); err != nil {
			rows.Close()
			return snap, fmt.Errorf("scan fact: %w", err)
		}
		if hyp.Valid {
			v := hyp.Int64
			f.HypothesisID = &v
		}
		f.LinkedNodeIDs = linksByFact[f.ID]
		snap.Facts = append(snap.Facts, f)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return snap, fmt.Errorf("iterate facts: %w", err)
	}
	rows.Close()
	return snap, nil
}

// VerifyEvidence re-hashes every recorded evidence file on disk to detect tampering or deletion.
func (s *Store) VerifyEvidence(ctx context.Context, caseID int64) ([]VerifyResult, error) {
	var caseTarget string
	_ = s.db.QueryRowContext(ctx, `SELECT target_path FROM cases WHERE id = ?`, caseID).Scan(&caseTarget)
	rows, err := s.db.QueryContext(ctx,
		`SELECT path, sha256 FROM evidence_files WHERE case_id = ? ORDER BY path ASC`, caseID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var results []VerifyResult
	for rows.Next() {
		var path, recorded string
		if err := rows.Scan(&path, &recorded); err != nil {
			return nil, err
		}
		diskPath := path
		if !filepath.IsAbs(diskPath) && caseTarget != "" {
			if fi, serr := os.Stat(caseTarget); serr == nil && fi.IsDir() {
				diskPath = filepath.Join(caseTarget, filepath.FromSlash(path))
			}
		}
		actual, herr := HashFileSHA256(diskPath)
		if herr != nil {
			st := "ERROR"
			if os.IsNotExist(herr) {
				st = "MISSING"
			}
			results = append(results, VerifyResult{Path: path, RecordedHash: recorded, Status: st, Error: herr.Error()})
			continue
		}
		if actual != recorded {
			results = append(results, VerifyResult{Path: path, RecordedHash: recorded, ActualHash: actual, Status: "MODIFIED"})
		} else {
			results = append(results, VerifyResult{Path: path, RecordedHash: recorded, ActualHash: actual, Status: "OK"})
		}
	}
	return results, rows.Err()
}

// ListKnownEvidenceHashes returns a path -> sha256 map for enriching adapter facts.
func (s *Store) ListKnownEvidenceHashes(ctx context.Context, caseID int64) map[string]string {
	m := map[string]string{}
	rows, err := s.db.QueryContext(ctx, `SELECT path, sha256 FROM evidence_files WHERE case_id = ?`, caseID)
	if err != nil {
		return m
	}
	defer rows.Close()
	for rows.Next() {
		var p, h string
		if rows.Scan(&p, &h) == nil {
			m[p] = h
		}
	}
	return m
}

// HashFileSHA256 streams a file from disk and returns its lowercase hex SHA-256 digest.
func HashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// DBExecRaw is used strictly by unit tests verifying SQLite CHECK/FK enforcement.
func (s *Store) DBExecRaw(ctx context.Context, q string, args ...any) error {
	_, err := s.db.ExecContext(ctx, q, args...)
	return err
}

func factDedupHash(ruleID, sourcePath, sha, anchor string) string {
	h := sha256.Sum256([]byte(ruleID + "\x00" + sourcePath + "\x00" + sha + "\x00" + anchor))
	return hex.EncodeToString(h[:])
}

func normalizeSeverity(sev string) string {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "CRITICAL", "CRIT":
		return "CRITICAL"
	case "HIGH", "ERROR":
		return "HIGH"
	case "MEDIUM", "MED", "WARN", "WARNING":
		return "MEDIUM"
	case "LOW", "NOTE":
		return "LOW"
	default:
		return "INFO"
	}
}

func scrubValue(v any) any {
	switch tv := v.(type) {
	case string:
		return redact.TruncateUTF8(redact.ScrubText(tv), 512)
	case []string:
		out := make([]string, len(tv))
		for i, s := range tv {
			out[i] = redact.TruncateUTF8(redact.ScrubText(s), 512)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = scrubValue(elem)
		}
		return out
	case map[string]any:
		return scrubMap(tv)
	default:
		return v
	}
}

func scrubMap(in map[string]any) map[string]any {
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make(map[string]any, len(in))
	for _, k := range keys {
		lk := strings.ToLower(k)
		if lk == "secret" || lk == "match" || lk == "raw" || lk == "token" || lk == "password" {
			continue
		}
		out[k] = scrubValue(in[k])
	}
	return out
}

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}
