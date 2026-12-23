# Architecture

`casegraph` stores two linked graphs in a single pure-Go SQLite database (`modernc.org/sqlite`, WAL mode, `foreign_keys = ON`):

```mermaid
flowchart LR
  subgraph INV["Investigation Graph"]
    H["hypotheses"] --> R["skill_runs<br/>(binary SHA-256, args, exit, stdout SHA-256)"]
    R --> F["facts<br/>(CHECK: source_path, anchor_ref, 64-hex evidence_sha256)"]
    F --> C["correlate<br/>(YAML CORR-001..006)"]
  end

  subgraph ENT["Entity Graph"]
    N1["file / hash / secret_fp (12-hex SHA-256)"]
    N2["agent_session / electron_app / workflow"]
    N3["host / ip / domain / event"]
  end

  F -- "fact_links (role)" --> N1
  F -- "fact_links (role)" --> N2
  F -- "fact_links (role)" --> N3
  C -- "fact_links" --> ENT
  C --> O["Exports:<br/>OCSF 1.3 / SARIF 2.1.0 / DOT / MD"]
  E["evidence_files<br/>(casegraph verify)"] -. "SHA-256 baseline" .-> F
```

## Core Invariants

1. **Anchored facts only (enforced in SQLite):** Every row in `facts` requires a foreign key to `skill_runs(id)`, non-empty `source_path`, non-empty `anchor_ref`, and a 64-character lowercase hex `evidence_sha256`. Correlations (`CORR-*`) inherit the SHA-256 and path of the primary contributing fact and cite contributing fact IDs in `anchor_ref`.
2. **Canonical 12-hex credential fingerprints:** Secret-bearing adapters (`agentir-leakcheck`, `secretscan` for Betterleaks v2 and Gitleaks v8) normalize all credential hashes to a canonical 12-hex lowercase SHA-256 prefix (`internal/redact.CanonicalSecretFP`) so cross-tool correlation (`CORR-001`) joins identical keys without ever persisting raw secrets.
3. **No shell evaluation:** External CLI collectors run via `exec.CommandContext(ctx, resolvedBin, argv...)` with explicit argument arrays, capped stdout/stderr/file reads (32 MiB), and per-skill timeouts.
4. **Tamper-evident chain of custody:** `casegraph verify` re-hashes every path in `evidence_files` on disk and reports `OK`, `MODIFIED`, or `MISSING` (exiting `1` on mismatch).
5. **Planner boundary:** Both the deterministic recommender and the optional local OpenAI-compatible LLM hook (`--llm-url`, off by default) return ranked `skill_id` proposals validated strictly against loaded YAML specs. They cannot write directly to `facts`.
6. **Standards-based interoperability:** `internal/attack` maps findings to MITRE ATT&CK technique IDs; `internal/export` emits OCSF 1.3 `class_uid: 2004` JSONL and SARIF 2.1.0 with `attack.*` tags; `internal/diff` compares two case SQLite snapshots to catch added/modified evidence hashes and new `CRITICAL`/`HIGH` facts.
