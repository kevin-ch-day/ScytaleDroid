"""File: scytaledroid/StaticAnalysis/engine/strings.py

Lightweight helpers for extracting and summarising string-analysis signals.
"""

from __future__ import annotations

import io
import math
import re
from collections import Counter, defaultdict
from collections.abc import Mapping, MutableMapping
from contextlib import redirect_stderr, redirect_stdout

from scytaledroid.StaticAnalysis._androguard import open_apk_safely
from scytaledroid.Utils.LoggingUtils import logging_engine

from ..modules.string_analysis import (
    BUCKET_ORDER,
    StringHit,
    apply_pair_enrichment,
    build_aggregates,
    build_bucket_overview,
    build_string_index,
    enrich_hit,
    has_strong_secret_signal,
    should_skip_split_regex_work,
)
from ..modules.string_analysis.allowlist import DEFAULT_POLICY_ROOT, load_noise_policy
from ..modules.string_analysis.constants import (
    CONTENT_URI_PATTERN,
    DOCUMENTARY_ROOTS,
    FILE_URI_PATTERN,
)
from ..modules.string_analysis.origins import is_code_origin, is_resource_origin
from ..modules.string_analysis.selection import select_samples
from .strings_capture import (
    _extract_bounds_warnings,
    _run_with_fd_capture,
    _summarize_bounds_warnings,
)
from .strings_detectors import (
    _classify_analytics,
    _classify_token,
    _detect_cloud_refs,
    _detect_endpoints,
)
from .strings_helpers import (
    _detect_jwt,
    _entropy_bucket,
    _mask_value,
    _normalise_src,
    _short_hash,
    _source_type_for,
)
from .strings_runtime import get_config

_SECRET_TOKEN_CHAR_PATTERN = re.compile(r"^[A-Za-z0-9_:/+=.@$,\-]+$")
_SCRIPT_BLOB_HINTS = (
    "function(",
    "=>{",
    "module.exports",
    "object.defineproperty",
    "sourceMappingURL".lower(),
    "webpack",
    "__esmodule",
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    frequency: MutableMapping[str, int] = {}
    for char in value:
        frequency[char] = frequency.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in frequency.values())


def _should_skip_regex(value: str) -> bool:
    config = get_config()
    length = len(value)
    min_length = config.long_string_length
    min_entropy = config.low_entropy_threshold
    if length < min_length:
        return False
    return _shannon_entropy(value) < min_entropy


def _noise_tag(value: str, source: str | None, policy) -> str | None:
    lowered = value.strip().lower()
    if not lowered:
        return None
    source_lower = source.replace("\\", "/").lower() if source else ""
    value_contains = policy.substring_groups.get("noise.value_contains")
    if value_contains and any(token in lowered for token in value_contains):
        return "noise_config"
    source_prefix = policy.source_prefix_groups.get("noise.source_prefix")
    if source_prefix and any(source_lower.startswith(prefix) for prefix in source_prefix):
        return "noise_config"
    source_exact = policy.source_exact_groups.get("noise.source_exact")
    if source_exact and source_lower in source_exact:
        return "noise_config"
    return None


def _source_in_policy_prefix_group(
    source: str | None,
    policy,
    group_name: str,
) -> bool:
    if not source:
        return False
    prefixes = policy.source_prefix_groups.get(group_name)
    if not prefixes:
        return False
    source_lower = source.replace("\\", "/").lower()
    return any(source_lower.startswith(prefix) for prefix in prefixes)


def _source_in_policy_exact_group(
    source: str | None,
    policy,
    group_name: str,
) -> bool:
    if not source:
        return False
    exacts = policy.source_exact_groups.get(group_name)
    if not exacts:
        return False
    source_lower = source.replace("\\", "/").lower()
    return source_lower in exacts


def _is_doc_like_network_source(source: str | None, policy) -> bool:
    """Return whether *source* is a documentary/static-noise path for endpoint inventory.

    The coarse ``noise`` gate intentionally treats many asset/resource origins as
    low-value for expensive secret/regex work. For dynamic-plan bridge purposes we
    still want endpoint roots from runtime-ish config/bundle sources, while keeping
    obvious documentation/legal/media asset paths suppressed.
    """

    return _source_in_policy_prefix_group(
        source,
        policy,
        "sources.doc_like_paths.prefix",
    ) or _source_in_policy_exact_group(
        source,
        policy,
        "sources.doc_like_paths.exact",
    )


def _looks_script_blob(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return False
    lowered = stripped.lower()
    if any(marker in lowered for marker in _SCRIPT_BLOB_HINTS):
        return True
    punctuation = sum(1 for char in stripped if not char.isalnum() and not char.isspace())
    whitespace = sum(1 for char in stripped if char.isspace())
    length = len(stripped)
    if length >= 256 and whitespace > 0:
        return True
    if length >= 128 and punctuation / max(length, 1) > 0.22:
        return True
    return False


def _looks_secret_shaped(value: str) -> bool:
    stripped = value.strip()
    if len(stripped) < 16:
        return False
    if len(stripped) > 512:
        return False
    if any(char.isspace() for char in stripped):
        return False
    if not _SECRET_TOKEN_CHAR_PATTERN.fullmatch(stripped):
        return False
    alnum = sum(1 for char in stripped if char.isalnum())
    if alnum < 12:
        return False
    allowed = sum(1 for char in stripped if char.isalnum() or char in "_:/+=.@$,-")
    return allowed / len(stripped) >= 0.9


def _looks_split_native_entropy_noise(
    *,
    src: str,
    source_type: str | None,
    artifact_context: Mapping[str, object] | None,
) -> bool:
    if not artifact_context or not bool(artifact_context.get("is_split_member")):
        return False
    if source_type not in {"asset", "native"}:
        return False
    lowered_src = str(src or "").strip().lower()
    return lowered_src.startswith("lib/")


def _string_warning_log_context(
    artifact_context: Mapping[str, object] | None,
) -> dict[str, object]:
    if not artifact_context:
        return {}
    keys = (
        "execution_id",
        "session_stamp",
        "session_label",
        "run_id",
        "package_name",
        "normalized_package_name",
        "sha256",
        "base_apk_sha256",
        "artifact_role",
        "artifact_index",
        "artifact_total",
        "is_split_member",
    )
    return {key: artifact_context[key] for key in keys if artifact_context.get(key) is not None}


def _should_emit_high_entropy_hit(
    value: str,
    *,
    src: str,
    source_type: str | None,
    artifact_context: Mapping[str, object] | None = None,
) -> bool:
    stripped = value.strip()
    if not stripped:
        return False
    if _looks_split_native_entropy_noise(
        src=src,
        source_type=source_type,
        artifact_context=artifact_context,
    ):
        return False
    if _looks_script_blob(stripped):
        return False
    if not _looks_secret_shaped(stripped):
        return False
    return True


def _analyse_strings_from_index(
    index,
    *,
    mode: str,
    min_entropy: float,
    max_samples: int | None,
    cleartext_only: bool,
    include_https_risk: bool | None,
    artifact_context: Mapping[str, object] | None = None,
    warnings: list[str] | None = None,
    resource_strings_skipped: bool = False,
) -> Mapping[str, object]:
    bounds_warnings = list(warnings or [])
    config = get_config()
    if include_https_risk is None:
        include_https_risk = bool(config.include_https_risk)

    entries = sorted(
        index.strings,
        key=lambda entry: (
            0 if is_code_origin(entry.origin_type) else 1,
            entry.origin,
            entry.value,
        ),
    )

    if mode == "dex":
        entries = [entry for entry in entries if is_code_origin(entry.origin_type)]
    elif mode == "resources":
        entries = [
            entry
            for entry in entries
            if is_resource_origin(entry.origin_type) or entry.origin_type == "asset"
        ]

    counts: dict[str, int] = {bucket: 0 for bucket in BUCKET_ORDER}
    counts.setdefault("trailing_punct_trimmed", 0)
    extra_counts: Counter[str] = Counter()
    source_read_failures = {
        str(kind): int(count)
        for kind, count in (getattr(index, "source_read_failures", {}) or {}).items()
        if int(count) > 0
    }
    extra_counts.update(
        {f"source_{kind}": count for kind, count in source_read_failures.items()}
    )
    samples: dict[str, list[StringHit]] = defaultdict(list)
    noise_counts: Counter[str] = Counter()
    regex_skipped = 0
    noise_recovered_token_hashes: list[dict[str, object]] = []

    policy_file = (
        DEFAULT_POLICY_ROOT / "noise.toml" if DEFAULT_POLICY_ROOT.is_dir() else DEFAULT_POLICY_ROOT
    )
    try:
        if not policy_file.is_file():
            raise FileNotFoundError("string noise policy unavailable")
        policy = load_noise_policy(DEFAULT_POLICY_ROOT)
    except Exception as exc:
        return {
            "analysis_status": "unavailable",
            "error_stage": "load_noise_policy",
            "error_type": type(exc).__name__,
            "counts": {},
            "samples": {},
            "aggregates": {},
            "warnings": bounds_warnings,
        }

    endpoint_totals: Counter[str] = Counter()
    endpoint_by_root: MutableMapping[str, Counter[str]] = defaultdict(Counter)
    endpoint_cleartext: list[StringHit] = []
    domain_sources: MutableMapping[str, set[str]] = defaultdict(set)
    analytics_vendor_ids: MutableMapping[str, MutableMapping[str, set[str]]] = defaultdict(
        lambda: defaultdict(set)
    )
    cloud_hits: list[tuple[StringHit, str | None]] = []
    api_key_hits: list[StringHit] = []
    entropy_high_samples: list[StringHit] = []
    package_name = str((artifact_context or {}).get("package_name") or "").strip() or None

    for entry in entries:
        value = entry.value
        src = _normalise_src(entry.origin, entry.origin_type, entry.sha256)
        source_type = _source_type_for(entry.origin_type)
        noise_tag = _noise_tag(value, entry.origin, policy)
        doc_like_network_source = _is_doc_like_network_source(entry.origin, policy)
        low_signal_regex = _should_skip_regex(value)
        endpoint_skip = low_signal_regex
        if not endpoint_skip and should_skip_split_regex_work(
            entry,
            artifact_context=artifact_context,
        ):
            endpoint_skip = True
            extra_counts["split_exploratory_regex_skipped"] += 1
        if not endpoint_skip and noise_tag and doc_like_network_source:
            endpoint_skip = True
        if endpoint_skip:
            regex_skipped += 1
        if noise_tag:
            noise_counts[noise_tag] += 1
        skip_regex = endpoint_skip or bool(noise_tag)
        token_noise_override = bool(
            noise_tag and not endpoint_skip and has_strong_secret_signal(entry)
        )
        if not endpoint_skip and (not noise_tag or token_noise_override):
            token_candidates = tuple(
                _classify_token(value, context=f"{entry.context or ''} {entry.origin}")
            )
        else:
            token_candidates = ()
        if token_noise_override:
            for token in token_candidates:
                extra_counts["api_key_candidates_recovered_from_noise"] += 1
                if len(noise_recovered_token_hashes) < 32:
                    noise_recovered_token_hashes.append(
                        {
                            "value_sha256": entry.sha256,
                            "source": entry.origin,
                            "source_sha256": entry.source_sha256,
                            "byte_offset": entry.byte_offset,
                            "token_type": token.token_type,
                        }
                    )

        if not endpoint_skip:
            for endpoint in _detect_endpoints(value):
                sample_hash = _short_hash(endpoint.url)
                if endpoint.root_domain:
                    domain_sources[endpoint.root_domain].add(source_type or "unknown")
                if endpoint.trimmed:
                    extra_counts["trailing_punct_trimmed"] += 1
                hit = StringHit(
                    bucket="endpoints",
                    value=endpoint.url,
                    src=src,
                    tag=endpoint.scheme,
                    sha256=entry.sha256,
                    masked=None,
                    finding_type="endpoint",
                    provider=None,
                    risk_tag=endpoint.risk_tag,
                    confidence="high",
                    scheme=endpoint.scheme,
                    root_domain=endpoint.root_domain,
                    resource_name=None,
                    source_type=source_type,
                    sample_hash=sample_hash,
                )
                hit = enrich_hit(hit, context=entry.context, package_name=package_name)
                samples["endpoints"].append(hit)
                counts["endpoints"] += 1
                endpoint_totals.update(endpoint.categories)
                if endpoint.root_domain:
                    endpoint_by_root[endpoint.root_domain].update({endpoint.scheme or "other": 1})
                if (
                    "http_cleartext" in endpoint.categories
                    and endpoint.risk_tag == "http_cleartext"
                ):
                    if endpoint.root_domain and endpoint.root_domain.lower() in DOCUMENTARY_ROOTS:
                        continue
                    confidence = "high"
                    if endpoint.root_domain:
                        sources = domain_sources.get(endpoint.root_domain, set())
                        if "dex" not in sources:
                            confidence = "low"
                    clear_hit = StringHit(
                        bucket="http_cleartext",
                        value=endpoint.url,
                        src=src,
                        tag=endpoint.scheme,
                        sha256=entry.sha256,
                        masked=None,
                        finding_type="endpoint",
                        provider=None,
                        risk_tag=endpoint.risk_tag,
                        confidence=confidence,
                        scheme=endpoint.scheme,
                        root_domain=endpoint.root_domain,
                        resource_name=None,
                        source_type=source_type,
                        sample_hash=sample_hash,
                    )
                    clear_hit = enrich_hit(
                        clear_hit,
                        context=entry.context,
                        package_name=package_name,
                    )
                    samples["http_cleartext"].append(clear_hit)
                    counts["http_cleartext"] += 1
                    endpoint_cleartext.append(clear_hit)
                    if confidence != "low":
                        extra_counts["http_cleartext"] += 1
                if endpoint.scheme == "https":
                    extra_counts["https"] += 1
                if "ip_private" in endpoint.categories:
                    extra_counts["ip_private"] += 1
                if "ip_public" in endpoint.categories:
                    extra_counts["ip_public"] += 1
                if "localhost" in endpoint.categories:
                    extra_counts["localhost"] += 1
                if endpoint.scheme in {"ws", "wss"}:
                    extra_counts[endpoint.scheme] += 1

        if not skip_regex and (CONTENT_URI_PATTERN.search(value) or FILE_URI_PATTERN.search(value)):
            tag = "content" if value.lower().startswith("content://") else "file"
            hit = StringHit(
                bucket="uris",
                value=value,
                src=src,
                tag=tag,
                sha256=entry.sha256,
                masked=None,
                finding_type="endpoint",
                provider=None,
                risk_tag=None,
                confidence="medium",
                scheme=tag,
                root_domain=None,
                resource_name=None,
                source_type=source_type,
                sample_hash=_short_hash(value),
            )
            hit = enrich_hit(hit, context=entry.context, package_name=package_name)
            samples["uris"].append(hit)
            counts["uris"] += 1
            extra_counts[tag] += 1

        if not skip_regex:
            for cloud in _detect_cloud_refs(value):
                hit = StringHit(
                    bucket="cloud_refs",
                    value=cloud.raw,
                    src=src,
                    tag=cloud.service or cloud.provider,
                    sha256=entry.sha256,
                    masked=None,
                    finding_type="cloud_ref",
                    provider=cloud.provider,
                    risk_tag="prod_domain",
                    confidence="medium",
                    scheme=None,
                    root_domain=None,
                    resource_name=cloud.resource,
                    source_type=source_type,
                    sample_hash=_short_hash(cloud.raw),
                )
                hit = enrich_hit(hit, context=entry.context, package_name=package_name)
                samples["cloud_refs"].append(hit)
                counts["cloud_refs"] += 1
                cloud_hits.append((hit, cloud.region))

        if token_candidates:
            for token in token_candidates:
                masked = _mask_value(token.value)
                hit = StringHit(
                    bucket="api_keys",
                    value=token.value,
                    src=src,
                    tag=token.token_type,
                    sha256=entry.sha256,
                    masked=masked,
                    finding_type="api_key",
                    provider=token.provider,
                    risk_tag="token_candidate_noise_override"
                    if token_noise_override
                    else "token_candidate",
                    confidence=token.confidence,
                    scheme=None,
                    root_domain=None,
                    resource_name=None,
                    source_type=source_type,
                    sample_hash=_short_hash(token.value),
                )
                hit = enrich_hit(hit, context=entry.context, package_name=package_name)
                samples["api_keys"].append(hit)
                counts["api_keys"] += 1
                api_key_hits.append(hit)

        if not skip_regex:
            for analytic in _classify_analytics(value):
                hit = StringHit(
                    bucket="analytics_ids",
                    value=analytic.identifier,
                    src=src,
                    tag=analytic.vendor,
                    sha256=entry.sha256,
                    masked=None,
                    finding_type="analytics_id",
                    provider=analytic.vendor,
                    risk_tag="prod_domain",
                    confidence="medium",
                    scheme=None,
                    root_domain=None,
                    resource_name=None,
                    source_type=source_type,
                    sample_hash=_short_hash(analytic.identifier),
                )
                hit = enrich_hit(hit, context=entry.context, package_name=package_name)
                samples["analytics_ids"].append(hit)
                counts["analytics_ids"] += 1
                analytics_vendor_ids[analytic.vendor][src].add(analytic.identifier)

        bucket, entropy_value = _entropy_bucket(value, minimum=min_entropy)
        if bucket:
            if not _should_emit_high_entropy_hit(
                value,
                src=entry.origin,
                source_type=source_type,
                artifact_context=artifact_context,
            ):
                extra_counts["entropy_suppressed_noise"] += 1
                continue
            hit = StringHit(
                bucket="high_entropy",
                value=value,
                src=src,
                tag=f"entropy_{bucket}",
                sha256=entry.sha256,
                masked=_mask_value(value),
                finding_type="secret_entropy",
                provider=None,
                risk_tag="token_candidate",
                confidence="high" if bucket == "high" else "medium",
                scheme=None,
                root_domain=None,
                resource_name=None,
                source_type=source_type,
                sample_hash=_short_hash(value),
            )
            hit = enrich_hit(hit, context=entry.context, package_name=package_name)
            samples["high_entropy"].append(hit)
            counts["high_entropy"] += 1
            extra_counts[f"entropy_{bucket}"] += 1
            if bucket == "high":
                entropy_high_samples.append(hit)

        if not skip_regex and _detect_jwt(value):
            hit = StringHit(
                bucket="api_keys",
                value=value,
                src=src,
                tag="jwt",
                sha256=entry.sha256,
                masked=_mask_value(value),
                finding_type="jwt_candidate",
                provider=None,
                risk_tag="token_candidate",
                confidence="medium",
                scheme=None,
                root_domain=None,
                resource_name=None,
                source_type=source_type,
                sample_hash=_short_hash(value),
            )
            hit = enrich_hit(hit, context=entry.context, package_name=package_name)
            samples["api_keys"].append(hit)
            counts["api_keys"] += 1
            extra_counts["jwt_candidate"] += 1

    enriched_sample_hits, pair_matches = apply_pair_enrichment(samples)
    samples = defaultdict(
        list, {bucket: list(hits) for bucket, hits in enriched_sample_hits.items()}
    )
    entropy_high_samples = [
        hit for hit in samples.get("high_entropy", []) if hit.tag == "entropy_high"
    ]
    api_key_hits = list(samples.get("api_keys", []))
    endpoint_cleartext = list(samples.get("http_cleartext", []))

    raw_samples: dict[str, list[StringHit]] = {
        bucket: list(samples.get(bucket, [])) for bucket in BUCKET_ORDER if samples.get(bucket)
    }

    ordered_samples: dict[str, list[Mapping[str, object]]] = {}
    for bucket in BUCKET_ORDER:
        hits = samples.get(bucket)
        if not hits:
            continue
        unique: MutableMapping[str, StringHit] = {}
        for hit in hits:
            key = f"{hit.value}|{hit.src}|{hit.tag}"
            unique.setdefault(key, hit)
        ordered = sorted(unique.values(), key=lambda item: (item.value, item.src, item.tag or ""))
        ordered_samples[bucket] = [
            {
                "value": hit.value,
                "value_masked": hit.masked,
                "src": hit.src,
                "tag": hit.tag,
                "sha256": hit.sha256,
                "finding_type": hit.finding_type,
                "provider": hit.provider,
                "risk_tag": hit.risk_tag,
                "confidence": hit.confidence,
                "scheme": hit.scheme,
                "root_domain": hit.root_domain,
                "resource_name": hit.resource_name,
                "source_type": hit.source_type,
                "sample_hash": hit.sample_hash,
                "xref_context": hit.xref_context,
                "api_context": hit.api_context,
                "posture": hit.posture,
                "ownership_class": hit.ownership_class,
                "pair_group": hit.pair_group,
                "verification_status": hit.verification_status,
                "dynamic_corroboration": hit.dynamic_corroboration,
            }
            for hit in ordered
        ]

    structured = build_bucket_overview(raw_samples, counts)

    aggregates = build_aggregates(
        endpoint_totals=endpoint_totals,
        endpoint_by_root=endpoint_by_root,
        domain_sources=domain_sources,
        endpoint_cleartext=endpoint_cleartext,
        api_key_hits=api_key_hits,
        cloud_hits=cloud_hits,
        analytics_vendor_ids=analytics_vendor_ids,
        entropy_high_samples=entropy_high_samples,
        sample_hits=raw_samples,
        pair_matches=pair_matches,
    )

    counts["trailing_punct_trimmed"] = extra_counts.get("trailing_punct_trimmed", 0)
    max_selected = max_samples if isinstance(max_samples, int) and max_samples > 0 else 2
    selected_samples, selection_params = select_samples(
        ordered_samples,
        max_samples=max_selected,
        min_entropy=min_entropy,
    )

    return {
        "counts": counts,
        "samples": ordered_samples,
        "selected_samples": selected_samples,
        "selection_params": selection_params,
        "extra_counts": dict(extra_counts),
        "regex_skipped": regex_skipped,
        "noise_counts": dict(noise_counts),
        "noise_recovered_token_hashes": noise_recovered_token_hashes,
        "aggregates": aggregates,
        "structured": structured,
        "warnings": bounds_warnings,
        "resource_strings_skipped": bool(resource_strings_skipped),
        "options": {
            "max_samples": max_samples,
            "cleartext_only": cleartext_only,
            "min_entropy": min_entropy,
            "mode": mode,
            "https_in_risk": include_https_risk,
        },
        "analysis_status": (
            "partial" if resource_strings_skipped or bounds_warnings or source_read_failures else "complete"
        ),
    }


def analyse_strings(
    apk_path: str,
    *,
    mode: str = "both",
    min_entropy: float = 4.8,
    max_samples: int | None = None,
    cleartext_only: bool = False,
    include_https_risk: bool | None = None,
    artifact_context: Mapping[str, object] | None = None,
) -> Mapping[str, object]:
    """Return baseline string buckets for the APK at *apk_path*."""

    try:
        apk, initial_warnings = open_apk_safely(apk_path)
    except Exception as exc:
        return {
            "analysis_status": "unavailable",
            "error_stage": "open_apk",
            "error_type": type(exc).__name__,
            "counts": {},
            "samples": {},
            "aggregates": {},
        }

    bounds_warnings: list[str] = []
    if initial_warnings:
        bounds_warnings.extend(initial_warnings)
    config = get_config()
    skip_resources_on_warn = bool(config.skip_resources_on_arsc_warn)
    include_resources = not (skip_resources_on_warn and bool(initial_warnings))
    try:
        buffer = io.StringIO()
        with redirect_stdout(buffer), redirect_stderr(buffer):
            index, fd_output = _run_with_fd_capture(
                lambda: build_string_index(
                    apk,
                    include_resources=include_resources,
                    is_split_member=bool(
                        artifact_context and artifact_context.get("is_split_member")
                    ),
                    split_member_policy="lightweight",
                    log_context=_string_warning_log_context(artifact_context),
                )
            )
        captured = buffer.getvalue() + fd_output
        bounds_warnings.extend(
            str(line)
            for line in (getattr(index, "resource_bounds_warnings", ()) or ())
            if str(line).strip()
        )
        bounds_warnings.extend(_extract_bounds_warnings(captured))
        if bounds_warnings:
            deduped = list(dict.fromkeys(bounds_warnings))
            summary = _summarize_bounds_warnings(deduped)
            logging_engine.get_error_logger().warning(
                "Resource table parsing emitted bounds warnings",
                extra=logging_engine.ensure_trace(
                    {
                        "event": "strings.resource_bounds_warning",
                        "apk_path": apk_path,
                        "warning_lines": summary["lines"],
                        "count_values": summary["count_values"],
                        **_string_warning_log_context(artifact_context),
                    }
                ),
            )
    except Exception as exc:
        return {
            "analysis_status": "unavailable",
            "error_stage": "build_string_index",
            "error_type": type(exc).__name__,
            "counts": {},
            "samples": {},
            "aggregates": {},
            "warnings": bounds_warnings,
            "resource_strings_skipped": bool(skip_resources_on_warn and initial_warnings),
        }

    return _analyse_strings_from_index(
        index,
        mode=mode,
        min_entropy=min_entropy,
        max_samples=max_samples,
        cleartext_only=cleartext_only,
        include_https_risk=include_https_risk,
        artifact_context=artifact_context,
        warnings=bounds_warnings,
        resource_strings_skipped=bool(skip_resources_on_warn and initial_warnings),
    )


__all__ = ["analyse_strings", "_analyse_strings_from_index"]
