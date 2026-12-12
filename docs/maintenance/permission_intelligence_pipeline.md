# Permission intelligence pipeline (operator / developer)

This note frames how ScytaleDroid separates **run evidence** (core DB) from **dictionary and classification knowledge** (Permission Intel DB). When docs disagree with code, treat Python as authoritative.

## Core ideas

- **ScytaleDroid core DB** stores **observed run/app evidence**: what was scanned, what the pipeline extracted, what was persisted for this `static_run_id` / session.
- **Permission Intel DB** (`android_permission_intel`) stores **dictionary and governance knowledge**: AOSP/OEM/custom/unknown reference data, protection metadata, governance snapshots — not static-analysis *results* rows.
- **`static_permission_matrix`** is **evidence-oriented**: per observed permission (after dedupe), profile flags, `source`, `declared_in`, etc., for that run.
- **`static_permission_risk_vnext`** is **canonicalized risk/profile-oriented**: one **lowercase** permission key per logical permission, coarse risk class / rationale from the same profile map used for the matrix.

**Erebus** uses its own configuration (`EREBUS_*`) and databases. It does **not** configure ScytaleDroid Permission Intel; do not point operators at `EREBUS_*` for ScytaleDroid Intel.

## Two databases (summary)

| Concern | Database | Env namespace | Purpose |
| --- | --- | --- | --- |
| **Core (operational static)** | Analyst catalog (e.g. `scytaledroid_core_prod`) | `SCYTALEDROID_DB_*` / `SCYTALEDROID_DB_URL` | Runs, findings, `static_permission_matrix`, `static_permission_risk_vnext`, audit snapshots, persistence failures. |
| **Permission Intel** | `android_permission_intel` (expected) | `SCYTALEDROID_PERMISSION_INTEL_DB_*` or `_URL` | Dictionary + governance tables/views (not static scan results). |

### Core DB: `risk_scores` vs static schema gate

- **`static_permission_matrix`** and **`static_permission_risk_vnext`** are canonical **run evidence** for permissions (facts + per-permission risk detail).
- **`risk_scores`** is a **persisted rollup** (session/package summary) on the **same analyst core** catalog. It supports menus, health checks, and reporting; it is **not** part of `schema_gate.static_schema_gate()`. Treat **empty or missing `risk_scores`** as a **rollup / deployment signal**, not as proof that canonical findings or matrix persistence violated the gate.
- **Legacy `metrics` / `buckets` / `contributors`** remain **mirror / reconcile** surfaces only (`AGENTS.md`, `legacy_static_reader_dependency_map.md`).

## Deduplication (matrix + vnext)

**Rule:** **first-seen spelling wins** for the matrix; later keys that match the same **lowercase** canonical name are skipped. **`static_permission_risk_vnext`** uses the same logical dedupe (one lowercase row per permission).

- **Duplicate permissions** produce structured **`persistence_warnings`** (`duplicate_permission_skipped`, `canonical_permission_name`, `duplicates_skipped_count`, `duplicate_examples`) — they are **warnings**, not persistence failures, and must not cause transaction rollback or DB unique-key collisions.
- Matrix dedupe is logged at **debug**; vnext emits **batched** warnings (one per canonical permission, not one line per duplicate).

## Persistence errors (matrix vs vnext)

Before any matrix replacement or risk write, permission-profile names are
checked for unsupported whitespace, invalid text and conservative case or
compatibility collisions. Ambiguous inputs fail instead of silently dropping a
spelling. This conservative preflight is not a complete MariaDB collation model;
the database constraint and transaction remain necessary.

Both stages run inside the same DB transaction. **`permission_matrix.write`** failures must **abort** the transaction (same as **`permission_risk.write`**), so operators do not end up with **vnext rows without matrix rows** because matrix errors were swallowed. Historical sessions may still show that skew from older behavior.
An unavailable matrix table raises a persistence error when a profile is available, even when the observed permission set is empty; schema absence is not a valid zero-row result. An unavailable profile (`None`) leaves existing matrix rows unchanged, while an explicit empty profile replaces them with an empty set.

## `apk_id` on `static_permission_matrix`

Rows use **`apk_id` only when** report/metadata provides a real APK repository id (`apk_id` / `apkId` / `android_apk_id`). **`static_run_id` and `run_id` are not substituted** for `apk_id` — they are different keys and break linkage semantics.

## Recorded permission input

A present report permission section is used as recorded, even when it contains
no requests or SDK fields are missing. APK re-extraction is a fallback only when
the permission section is absent. An empty list alone does not establish that
extraction completed; inspect the occurrence evidence state separately.

## Permission Intel availability

- **Readiness** (menu or `scripts/db/permission_intel_readiness.py`): DSN resolution, **resolved database name** vs `android_permission_intel`, connectivity, required tables/views, dictionary read probe, governance gate, and **interpretation surfaces** used by the analysis catalog. Writes are **not** auto-probed.
- **Wrong catalog name** (DSN points at another database): **ERROR** in **paper-grade** mode; **EXPERIMENTAL** in non–paper-grade mode (early exit so mispointed DSN is not confused with “Intel tables missing on the right catalog”).
- **Missing / unreachable Intel** downgrades **governance** (paper-grade expectations) but **must not** crash core matrix/vnext persistence.
- **Analysis catalog:** static detectors, matrix guard-strength, and permission
  profiles use the accepted Permission Intel v1 projection. Legacy AOSP/OEM
  dictionaries do not supplement it. A configured but unavailable or empty v1
  projection leaves protection unknown, even if offline YAML was opted in.
  An invalid catalog identity makes the v1 catalog unavailable for that load;
  it is not coerced into a permission name or silently dropped.
  When Intel is not configured, `SCYTALEDROID_PERMISSION_OFFLINE_YAML=1`
  explicitly enables non-authoritative YAML. Without that opt-in, protection
  remains unknown. Catalog source status and version are recorded in the result.
  A v1 row whose identity is missing, unaccepted or retired, or whose source
  provenance is not `PRESENT`, retains an explicit unknown protection state.
  Feature-conditioned or unresolved conflicting declarations likewise retain
  their declared protection as evidence while scalar protection remains unknown.
  This check does not establish source completeness or resolve declaration
  conflicts. Analysis catalog lookups use exact permission spelling.
  Missing interpretation views are a **WARN**, not a paper-grade failure.
  The exact-name lookup exposes a disposition for each input, preserving raw
  spelling and explaining unqueryable or unmatched names. An invalid input is
  omitted from the SQL query without blocking other queryable names; only an
  exact returned identity is a match. The rows-only API returns matched rows.
  Legacy interpretation batches bind each row to the exact requested spelling;
  sibling case variants do not share authority, anomaly, or dictionary facts.

## Persistence audit JSON (historical runs)

Audits captured **before** `persistence_warnings` existed will show **no** duplicate-skip rollup — that is normal; **do not rewrite** historical JSON. The post-run / insights tools call this out when the artifact has rows but no warning payloads.

## Operator commands

- **Post-run summary** (includes permission insights when DB enabled):  
  `PYTHONPATH=. python scripts/static_analysis/post_run_session_summary.py <session_stamp>`
- **Permission insights only**:  
  `PYTHONPATH=. python scripts/static_analysis/permission_session_insights.py <session_stamp>`
- **Per-app permission drilldown** (matrix / vnext / audit / optional report JSON):  
  `PYTHONPATH=. python scripts/static_analysis/permission_app_drilldown.py --session-stamp <stamp> --package <pkg>`  
  or `--static-run-id <id> [--report path/to/report.json]`
- **Replay persistence from a saved report** (default dry-run; add `--live` for real writes):  
  `PYTHONPATH=. python scripts/static_analysis/replay_persist_run_summary.py --report <path> [--live --session-stamp …]`
- **Permission name casing audit** (read-only; core + optional Intel):  
  `PYTHONPATH=. python scripts/db/audit_permission_name_casing.py [--intel] [--probe-json] [--discover]`
- **`--skip-db`** on the post-run script skips DB-backed sections (including insights).
- **Intel readiness**:  
  `PYTHONPATH=. python scripts/db/permission_intel_readiness.py`  
  `PYTHONPATH=. python scripts/db/permission_intel_readiness.py --paper-grade`

## Matrix ↔ vnext skew (session insights)

For a session, skew between matrix row counts and vnext row counts is classified heuristically:

- **EXPECTED_A** — Non-`COMPLETED` status (e.g. `FAILED` after partial persistence) or other runs where skew is common.
- **SUSPICIOUS_B** — `COMPLETED` with matrix rows but **no** vnext rows.
- **SUSPICIOUS_C** — `COMPLETED` with vnext rows but **no** matrix rows.

Per-app drilldown is implemented via `scripts/static_analysis/permission_app_drilldown.py` (raw counts from optional report JSON; canonical rows from `static_permission_matrix` / `static_permission_risk_vnext`).

## Gaps / TODO (explicit)

Not fully modeled as first-class per-permission columns in core tables today:

- `permission_name_original` vs canonical everywhere (matrix keeps first spelling; vnext stores lowercase).
- Per-run **AOSP / OEM / custom / unknown** rollups with Intel row citations in SQL (flags exist on profiles when detector + Intel supplied them).
- **Confidence scores** — do not invent; use Intel dictionary + governance snapshots when present.

Extend this document when adding persistence fields or session rollups.
