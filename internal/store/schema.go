package store

// Schema defines the dual-graph SQLite schema.
//
// Invariant 1 (anchored facts only): facts enforces a non-empty source_path,
// non-empty anchor_ref, a 64-char lowercase hex evidence_sha256, and a valid
// foreign key to skill_runs. An unverified claim cannot be stored as a fact.
//
// Invariant 2 (no raw secrets): credential entities use kind='secret_fp' and
// deterministic SHA-256 fingerprint keys; callers must pass text through redact.
const Schema = `
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;

CREATE TABLE IF NOT EXISTS cases (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	name        TEXT NOT NULL UNIQUE,
	target_path TEXT NOT NULL,
	notes       TEXT NOT NULL DEFAULT '',
	created_at  TEXT NOT NULL,
	updated_at  TEXT NOT NULL
);

-- Investigation graph: hypotheses guiding skill execution.
CREATE TABLE IF NOT EXISTS hypotheses (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	case_id     INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
	title       TEXT NOT NULL,
	rationale   TEXT NOT NULL DEFAULT '',
	status      TEXT NOT NULL CHECK (status IN ('open','supported','refuted','inconclusive')) DEFAULT 'open',
	source      TEXT NOT NULL CHECK (source IN ('operator','builtin','llm_proposal')) DEFAULT 'builtin',
	created_at  TEXT NOT NULL,
	updated_at  TEXT NOT NULL,
	UNIQUE(case_id, title)
);

-- Investigation graph: immutable record of every tool/adapter execution.
CREATE TABLE IF NOT EXISTS skill_runs (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	case_id       INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
	hypothesis_id INTEGER REFERENCES hypotheses(id) ON DELETE SET NULL,
	skill_id      TEXT NOT NULL,
	skill_version TEXT NOT NULL DEFAULT '',
	binary_path   TEXT NOT NULL DEFAULT '',
	binary_sha256 TEXT NOT NULL DEFAULT '',
	args_json     TEXT NOT NULL DEFAULT '[]',
	target_path   TEXT NOT NULL,
	status        TEXT NOT NULL CHECK (status IN ('OK','FINDINGS','UNAVAILABLE','ERROR','TIMEOUT','SKIPPED')),
	exit_code     INTEGER NOT NULL DEFAULT 0,
	stdout_sha256 TEXT NOT NULL DEFAULT '',
	stderr_sha256 TEXT NOT NULL DEFAULT '',
	error_text    TEXT NOT NULL DEFAULT '',
	started_at    TEXT NOT NULL,
	finished_at   TEXT NOT NULL
);

-- Evidence registry used by "casegraph verify" to detect post-collection tampering.
CREATE TABLE IF NOT EXISTS evidence_files (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	case_id      INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
	path         TEXT NOT NULL,
	sha256       TEXT NOT NULL CHECK (length(sha256) = 64 AND sha256 NOT GLOB '*[^0-9a-f]*'),
	size_bytes   INTEGER NOT NULL CHECK (size_bytes >= 0),
	file_kind    TEXT NOT NULL DEFAULT 'unknown',
	recorded_at  TEXT NOT NULL,
	UNIQUE(case_id, path)
);

-- Entity graph: deduplicated observables across all tool outputs.
CREATE TABLE IF NOT EXISTS nodes (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	case_id    INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
	kind       TEXT NOT NULL CHECK (kind IN (
		'host','user','file','process','ip','domain','hash',
		'secret_fp','agent_session','electron_app','workflow','event',
		'package','cve'
	)),
	node_key   TEXT NOT NULL,
	label      TEXT NOT NULL,
	meta_json  TEXT NOT NULL DEFAULT '{}',
	first_seen TEXT NOT NULL,
	last_seen  TEXT NOT NULL,
	UNIQUE(case_id, kind, node_key)
);

-- Entity graph: typed relations anchored to a skill_run.
CREATE TABLE IF NOT EXISTS edges (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	case_id      INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
	src_node_id  INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	rel          TEXT NOT NULL,
	dst_node_id  INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	skill_run_id INTEGER NOT NULL REFERENCES skill_runs(id) ON DELETE CASCADE,
	evidence_ref TEXT NOT NULL DEFAULT '',
	created_at   TEXT NOT NULL,
	UNIQUE(case_id, src_node_id, rel, dst_node_id)
);

-- Investigation graph: anchored facts. Cannot exist without proof metadata.
CREATE TABLE IF NOT EXISTS facts (
	id              INTEGER PRIMARY KEY AUTOINCREMENT,
	case_id         INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
	skill_run_id    INTEGER NOT NULL REFERENCES skill_runs(id) ON DELETE CASCADE,
	hypothesis_id   INTEGER REFERENCES hypotheses(id) ON DELETE SET NULL,
	rule_id         TEXT NOT NULL,
	severity        TEXT NOT NULL CHECK (severity IN ('CRITICAL','HIGH','MEDIUM','LOW','INFO')),
	title           TEXT NOT NULL,
	detail          TEXT NOT NULL DEFAULT '',
	source_path     TEXT NOT NULL CHECK (length(trim(source_path)) > 0),
	evidence_sha256 TEXT NOT NULL CHECK (length(evidence_sha256) = 64 AND evidence_sha256 NOT GLOB '*[^0-9a-f]*'),
	anchor_ref      TEXT NOT NULL CHECK (length(trim(anchor_ref)) > 0),
	observed_at     TEXT NOT NULL DEFAULT '',
	dedup_hash      TEXT NOT NULL,
	created_at      TEXT NOT NULL,
	UNIQUE(case_id, dedup_hash)
);

-- Cross-graph bridge linking Investigation Graph facts to Entity Graph nodes.
CREATE TABLE IF NOT EXISTS fact_links (
	fact_id INTEGER NOT NULL REFERENCES facts(id) ON DELETE CASCADE,
	node_id INTEGER NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
	role    TEXT NOT NULL DEFAULT 'subject',
	PRIMARY KEY (fact_id, node_id, role)
);

CREATE INDEX IF NOT EXISTS idx_nodes_case_kind ON nodes(case_id, kind);
CREATE INDEX IF NOT EXISTS idx_edges_case_src ON edges(case_id, src_node_id);
CREATE INDEX IF NOT EXISTS idx_edges_case_dst ON edges(case_id, dst_node_id);
CREATE INDEX IF NOT EXISTS idx_facts_case_sev ON facts(case_id, severity);
CREATE INDEX IF NOT EXISTS idx_facts_run ON facts(skill_run_id);
CREATE INDEX IF NOT EXISTS idx_skill_runs_case ON skill_runs(case_id);
`
