"""Shared context and configuration models for static-analysis detectors."""

from __future__ import annotations

from collections.abc import Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING
from xml.etree.ElementTree import Element

from .version import DEFAULT_ANALYSIS_VERSION

if TYPE_CHECKING:  # pragma: no cover - type checking imports only
    from scytaledroid.StaticAnalysis._androguard import APK

    from ..modules.network_security.models import NetworkSecurityPolicy
    from ..modules.permissions import PermissionCatalog
    from ..modules.string_analysis.extractor import StringIndex
    from .findings import DetectorResult
    from .models import (
        ComponentSummary,
        ManifestFlags,
        ManifestSummary,
        PermissionSummary,
    )


@dataclass(frozen=True)
class SecretsSamplerConfig:
    """Tuning knobs for the secrets detector sampler."""

    entropy_threshold: float = 4.8
    hits_per_bucket: int = 40
    scope: str = "both"


@dataclass(frozen=True)
class AnalysisConfig:
    """Configuration flags controlling a static-analysis run."""

    profile: str = "quick"
    verbosity: str = "summary"
    persistence_mode: str = "json_only"
    analysis_version: str = DEFAULT_ANALYSIS_VERSION
    enabled_detectors: Sequence[str | None] = None
    enable_string_index: bool = True
    #: When false, string indexing skips ``res`` table strings (dex/assets only; faster on large APKs).
    string_index_include_resources: bool = True
    #: Split-member indexing policy. Base APKs always keep the full-fidelity path.
    split_member_string_index_policy: str = "lightweight"
    post_run_string_mode: str = "both"
    post_run_string_min_entropy: float = 4.8
    post_run_string_max_samples: int | None = None
    post_run_string_cleartext_only: bool = False
    post_run_string_include_https_risk: bool | None = None
    secrets_sampler: SecretsSamplerConfig | None = None


@dataclass
class DetectorContext:
    """Aggregated context passed to detectors during analysis."""

    apk_path: Path
    apk: APK
    manifest_root: Element
    manifest_summary: ManifestSummary
    manifest_flags: ManifestFlags
    permissions: PermissionSummary
    components: ComponentSummary
    exported_components: ComponentSummary
    features: Sequence[str]
    libraries: Sequence[str]
    signatures: Sequence[str]
    metadata: Mapping[str, object]
    hashes: Mapping[str, str]
    string_index: StringIndex | None = None
    network_security_policy: NetworkSecurityPolicy | None = None
    permission_catalog: PermissionCatalog | None = None
    intermediate_results: Sequence[DetectorResult] = field(default_factory=tuple)
    config: AnalysisConfig = field(default_factory=AnalysisConfig)
    runtime_state: MutableMapping[str, object] = field(default_factory=dict)
    # Optional hook for callers that want stage-level progress without changing detector semantics.
    # Expected signature: fn(payload: Mapping[str, object]) -> None
    stage_observer: object | None = None


__all__ = ["AnalysisConfig", "DetectorContext", "SecretsSamplerConfig"]
