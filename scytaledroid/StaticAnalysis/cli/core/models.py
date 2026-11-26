"""Shared data models for static analysis CLI modules."""

from __future__ import annotations

import os
import uuid
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from ...core import StaticAnalysisReport
from ...core.repository import ArtifactGroup
from ...core.version import DEFAULT_ANALYSIS_VERSION
from ...session import make_session_stamp


@dataclass(frozen=True)
class ScopeSelection:
    """Represents the scope of a static-analysis run."""

    scope: str
    label: str
    groups: tuple[ArtifactGroup, ...]
    #: Captures skipped when choosing newest harvest per package (profile/all flows).
    older_captures_excluded: int = 0
    #: Short operator-facing rule, e.g. newest capture per package.
    selection_rule_summary: str | None = None


def _env_flag(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    value = value.strip().lower()
    return value in {"1", "true", "yes", "on"}


def _default_https_risk() -> bool:
    return _env_flag("SCYTALEDROID_STRINGS_INCLUDE_HTTPS_RISK", False)


def _default_permission_refresh() -> bool:
    # Default to enabled so permission audits and matrices populate automatically.
    return _env_flag("SCYTALEDROID_STATIC_REFRESH_PERMISSION_SNAPSHOT", True)


def _default_run_signature_version() -> str:
    return os.getenv("SCYTALEDROID_RUN_SIGNATURE_VERSION") or "v1"


def _default_persistence_ready() -> bool:
    return _env_flag("SCYTALEDROID_PERSISTENCE_READY", True)


def _default_paper_grade_requested() -> bool:
    return _env_flag("SCYTALEDROID_CANONICAL_GRADE", True)


def _default_strict_persistence() -> bool:
    return _env_flag("SCYTALEDROID_STRICT_PERSISTENCE", False)


def _default_run_map_overwrite() -> bool:
    return _env_flag("SCYTALEDROID_RUN_MAP_OVERWRITE", False)


def _default_show_splits() -> bool:
    return _env_flag("SCYTALEDROID_STATIC_SHOW_SPLITS", False)


def _default_scan_splits() -> bool:
    # Default to scanning split artifacts in interactive mode. Batch dataset runs can override.
    return _env_flag("SCYTALEDROID_STATIC_SCAN_SPLITS", True)


def _default_long_string_length() -> int:
    try:
        value = int(os.getenv("SCYTALEDROID_STRINGS_LONG_STRING_LENGTH", "256").strip())
        return value if value > 0 else 256
    except Exception:
        return 256


def _default_low_entropy_threshold() -> float:
    try:
        value = float(os.getenv("SCYTALEDROID_STRINGS_LOW_ENTROPY_THRESHOLD", "3.2").strip())
        return value if value > 0 else 3.2
    except Exception:
        return 3.2


def _default_string_debug() -> bool:
    return _env_flag("SCYTALEDROID_STRINGS_DEBUG", False)


def _default_skip_resources_on_warn() -> bool:
    return _env_flag("SCYTALEDROID_STRINGS_SKIP_RES_ON_ARSC_WARN", False)


def _default_perm_snapshot_compact() -> bool | None:
    value = os.getenv("SCYTALEDROID_PERM_SNAPSHOT_COMPACT")
    if value is None:
        return None
    return value.strip().lower() not in {"0", "false", "no"}


def _default_progress_every() -> int:
    try:
        value = int(os.getenv("SCYTALEDROID_STATIC_PROGRESS_EVERY", "5").strip())
        return value if value > 0 else 5
    except Exception:
        return 5


def _default_execution_id() -> str:
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{timestamp}-{uuid.uuid4().hex[:8]}"


@dataclass(frozen=True)
class RunParameters:
    """User-facing configuration for an analysis run."""

    profile: str
    scope: str
    scope_label: str
    analysis_version: str = field(
        default_factory=lambda: (
            os.getenv("SCYTALEDROID_PIPELINE_VERSION") or DEFAULT_ANALYSIS_VERSION
        )
    )
    catalog_versions: str | None = field(
        default_factory=lambda: os.getenv("SCYTALEDROID_CATALOG_VERSIONS")
    )
    config_hash: str | None = field(default_factory=lambda: os.getenv("SCYTALEDROID_CONFIG_HASH"))
    study_tag: str | None = field(default_factory=lambda: os.getenv("SCYTALEDROID_STUDY_TAG"))
    run_signature_version: str = field(default_factory=_default_run_signature_version)
    persistence_ready: bool = field(default_factory=_default_persistence_ready)
    paper_grade_requested: bool = field(default_factory=_default_paper_grade_requested)
    strict_persistence: bool = field(default_factory=_default_strict_persistence)
    run_map_overwrite: bool = field(default_factory=_default_run_map_overwrite)
    show_split_summaries: bool = field(default_factory=_default_show_splits)
    scan_splits: bool = field(default_factory=_default_scan_splits)
    progress_every: int = field(default_factory=_default_progress_every)
    selected_tests: tuple[str, ...] = tuple()
    evidence_lines: int = 2
    finding_limit: int = 25
    secrets_entropy: float = 4.8
    secrets_hits_per_bucket: int = 40
    secrets_scope: str = "both"
    strings_mode: str = "both"
    string_max_samples: int = 2
    string_min_entropy: float = 4.8
    string_cleartext_only: bool = False
    string_include_https_risk: bool = field(default_factory=_default_https_risk)
    string_long_string_length: int = field(default_factory=_default_long_string_length)
    string_low_entropy_threshold: float = field(default_factory=_default_low_entropy_threshold)
    string_debug: bool = field(default_factory=_default_string_debug)
    string_skip_resources_on_warn: bool = field(default_factory=_default_skip_resources_on_warn)
    reuse_cache: bool = False
    log_level: str = "info"
    trace_detectors: tuple[str, ...] = tuple()
    dry_run: bool = False
    session_stamp: str | None = field(default_factory=make_session_stamp)
    verbose_output: bool = False
    artifact_detail: bool = False
    execution_id: str = field(default_factory=_default_execution_id)
    permission_snapshot_refresh: bool = field(default_factory=_default_permission_refresh)
    perm_snapshot_compact: bool | None = field(default_factory=_default_perm_snapshot_compact)
    session_label: str | None = None
    canonical_action: str | None = None

    @property
    def profile_label(self) -> str:
        return {
            "metadata": "Metadata",
            "permissions": "Permissions",
            "lightweight": "Lightweight",
            "full": "Full",
            "strings": "Strings",
            "webview": "WebView",
            "nsc": "Network surface",
            "ipc": "IPC",
            "crypto": "Crypto",
            "sdk": "SDK",
            "split": "Split-APK composition",
        }.get(self.profile, self.profile.title())

    @property
    def secrets_scope_canonical(self) -> str:
        mapping = {
            "resources": "resources-only",
            "resources-only": "resources-only",
            "dex": "dex-only",
            "dex-only": "dex-only",
            "both": "both",
        }
        return mapping.get((self.secrets_scope or "").lower(), "both")

    @property
    def secrets_scope_label(self) -> str:
        token = self.secrets_scope_canonical
        return {
            "resources-only": "Resources only",
            "dex-only": "DEX only",
            "both": "Resources + DEX",
        }.get(token, "Resources + DEX")


@dataclass
class ArtifactOutcome:
    label: str
    report: StaticAnalysisReport | None
    severity: Counter[str]
    duration_seconds: float
    saved_path: str | None
    started_at: datetime
    finished_at: datetime
    metadata: Mapping[str, object] | None = None
    is_base: bool = False

    def load_report(self) -> StaticAnalysisReport | None:
        """Return the live report or reload its persisted JSON without retaining it.

        Large cohort runs release completed in-memory reports after each package.
        Keeping the reload transient bounds memory while preserving the existing
        post-scan rendering and persistence behavior.
        """

        if self.report is not None:
            return self.report
        if not self.saved_path:
            return None
        from ...persistence.reports import load_report

        return load_report(Path(self.saved_path))

    def release_persisted_report(self) -> bool:
        """Release a report only after its durable JSON path exists."""

        if self.report is None or not self.saved_path or not Path(self.saved_path).is_file():
            return False
        self.report = None
        return True


@dataclass
class AppRunResult:
    package_name: str
    category: str
    artifacts: list[ArtifactOutcome] = field(default_factory=list)
    signer: str | None = None
    static_run_id: int | None = None
    app_label: str | None = None
    version_name: str | None = None
    version_code: int | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    discovered_artifacts: int = 0
    executed_artifacts: int = 0
    persisted_artifacts: int = 0
    failed_artifacts: int = 0
    persistence_skipped: int = 0
    duration_seconds: float = 0.0
    identity_valid: bool | None = None
    identity_error_reason: str | None = None
    base_apk_sha256: str | None = None
    artifact_set_hash: str | None = None
    artifact_set_hash_version: str | None = None
    apk_set_id: int | None = None
    run_signature: str | None = None
    run_signature_version: str | None = None
    static_handoff_hash: str | None = None
    dynamic_plan_path: str | None = None
    persistence_retry_count: int = 0
    persistence_db_disconnect: bool = False
    persistence_exception_class: str | None = None
    persistence_exception_message: str | None = None
    persistence_sql_errno: int | None = None
    persistence_sqlstate: str | None = None
    persistence_failing_table: str | None = None
    persistence_writer: str | None = None
    persistence_transaction_state: str | None = None
    persistence_failure_stage: str | None = None
    persistence_warnings: list[dict[str, str]] = field(default_factory=list)
    #: Last successful ``persist_run_summary`` finding counts for DB reconciliation / ``run_health``.
    persistence_runtime_findings: int | None = None
    persistence_persisted_findings: int | None = None
    persistence_findings_capped_total: int | None = None
    persistence_findings_capped_by_detector: dict[str, int] | None = None
    persistence_runtime_p0_findings: int | None = None
    persistence_persisted_p0_findings: int | None = None
    persistence_capped_p0_findings: int | None = None
    harvest_manifest_path: str | None = None
    harvest_capture_status: str | None = None
    harvest_persistence_status: str | None = None
    harvest_research_status: str | None = None
    harvest_matches_planned_artifacts: bool | None = None
    harvest_observed_hashes_complete: bool | None = None
    research_usable: bool | None = None
    exploratory_only: bool = False
    research_block_reasons: tuple[str, ...] = tuple()
    base_string_data: Mapping[str, object] | None = None
    #: ``complete`` | ``partial`` | ``failed`` | ``skipped`` (set after per-app scan).
    final_status: str | None = None
    #: True after this package's canonical DB transaction committed COMPLETED.
    canonical_persist_committed: bool = False
    canonical_persist_committed_at_monotonic: float | None = None

    def severity_totals(self) -> Counter[str]:
        totals: Counter[str] = Counter()
        for artifact in self.artifacts:
            totals.update(artifact.severity)
        return totals

    def base_artifact_outcome(self) -> ArtifactOutcome | None:
        from ..views.view_sections import extract_integrity_profiles  # localized import

        for artifact in self.artifacts:
            if artifact.is_base:
                return artifact
        for artifact in self.artifacts:
            report = artifact.load_report()
            if report is None:
                continue
            _, _, artifact_profile, _ = extract_integrity_profiles(report)
            role = str((artifact_profile or {}).get("role") or "").lower()
            if role == "base":
                return artifact
        return self.artifacts[0] if self.artifacts else None

    def base_report(self) -> StaticAnalysisReport | None:
        base_artifact = self.base_artifact_outcome()
        return base_artifact.load_report() if base_artifact else None

    def release_persisted_reports(self) -> int:
        """Drop durable report object graphs and return the number released."""

        return sum(1 for artifact in self.artifacts if artifact.release_persisted_report())


@dataclass
class RunOutcome:
    results: list[AppRunResult]
    started_at: datetime
    finished_at: datetime
    scope: ScopeSelection
    base_dir: Path
    warnings: list[str] = field(default_factory=list)
    failures: list[str] = field(default_factory=list)
    persistence_failed: bool = False
    compat_export_failed: bool = False
    canonical_failed: bool = False
    paper_grade_status: str = "ok"
    audit_notes: list[dict[str, str]] = field(default_factory=list)
    aborted: bool = False
    abort_reason: str | None = None
    abort_signal: str | None = None
    completed_artifacts: int = 0
    total_artifacts: int = 0
    dry_run_skipped: int = 0
    return_to_main_menu: bool = False
    deferred_diagnostics: dict[str, object] = field(default_factory=dict)
    #: Session-level rollup of ``AppRunResult.final_status`` values (``complete``, ``partial``, ...).
    run_aggregate_status: str | None = None
    #: Absolute or relative path to ``run_health.json`` when emitted by the CLI finalize path.
    run_health_json_path: str | None = None
    #: Session-level diagnostics (e.g. artifact phase wall times) for tooling / logs.
    #: Typical keys: ``artifact_phase_timings_s`` (``analyze_apk_wall_s``, ``persist_wall_s``),
    #: ``artifact_concurrency_cap`` (peak concurrent ``analyze_apk`` calls; 1 by contract),
    #: ``post_run_grain`` (compact DB + archive counters when the post-run grain summary runs).
    session_metrics: dict[str, object] = field(default_factory=dict)

    @property
    def duration_seconds(self) -> float:
        return (self.finished_at - self.started_at).total_seconds()


__all__ = ["ScopeSelection", "RunParameters", "ArtifactOutcome", "AppRunResult", "RunOutcome"]
