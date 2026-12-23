# Architecture

`casegraph` stores two linked graphs in a single pure-Go SQLite database (`modernc.org/sqlite`, WAL mode, `foreign_keys = ON`):

```mermaid
flowchart LR
  subgraph INV["Investigation Graph"]
    H["hypotheses"] --> R["skill_runs<br/>(binary SHA-256, args, exit, stdout SHA-256)"]
    R --> F["facts<br/>(CHECK: source_path, anchor_ref, 64-hex evidence_sha256)"]
  end

  subgraph ENT["Entity Graph"]
    N1["file / hash / secret_fp"]
    N2["agent_session / electron_app / workflow"]
    N3["host / ip / domain / event"]
  end

  F -- "fact_links (role)" --> N1
  F -- "fact_links (role)" --> N2
  F -- "fact_links (role)" --> N3
  E["evidence_files<br/>(casegraph verify)"] -. "SHA-256 baseline" .-> F
```

## Core Invariants

1. **Anchored facts only (enforced in SQLite):** Every row in `facts` requires a foreign key to `skill_runs(id)`, a non-empty `source_path`, a non-empty `anchor_ref`, and a 64-character lowercase hex `evidence_sha256`. Unanchored assertions cannot be inserted, even by a planner proposal.
2. **Zero raw secrets persisted:** Secret-bearing adapters (`agentir-leakcheck`, `secretscan` for Betterleaks v2 and Gitleaks v8) hash raw matches into 16-hex SHA-256 prefixes (`secret_fp`), drop `secret`/`match`/`raw`/`token`/`password` keys from node metadata, and pass strings through `internal/redact`.
3. **No shell evaluation:** External CLI collectors run via `exec.CommandContext(ctx, resolvedBin, argv...)` with explicit argument arrays, capped stdout/stderr/file reads (32 MiB), and per-skill timeouts.
4. **Tamper-evident chain of custody:** `casegraph verify` re-hashes every path in `evidence_files` on disk and reports `OK`, `MODIFIED`, or `MISSING` (exiting `1` on mismatch).
5. **Planner boundary:** Both the deterministic recommender and the optional local OpenAI-compatible LLM hook (`--llm-url`, off by default) return ranked `skill_id` proposals validated strictly against loaded YAML specs. They cannot write directly to `facts`.

## Cross-Platform Runtime

Because `casegraph` uses `CGO_ENABLED=0`, `modernc.org/sqlite`, and `go:embed` for static web assets, a single binary runs natively on Windows, Linux, and macOS without Docker, PostgreSQL, or runtime CDN access.
