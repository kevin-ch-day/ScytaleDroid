"""Persistence helpers for per-run permission matrices.

Contract (matrix vs ``static_permission_risk_vnext``):
    ``static_permission_matrix.permission_name`` is detector-facing exact text.
    Ambiguous names are rejected before replacement because the deployed SQL
    unique key is case-insensitive. No later spelling is silently discarded.

    ``static_permission_risk_vnext.permission_name`` is the **canonical lowercase**
    identity used for joins and rollups. Any SQL joining matrix → vnext must align
    on ``LOWER(spm.permission_name)`` (with an explicit collation where MariaDB
    requires it) — see ``risk_actions.backfill_static_permission_risk_vnext``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping

from scytaledroid.Database.db_func.static_analysis import static_permission_matrix as matrix_db
from scytaledroid.Utils.LoggingUtils import logging_utils as log

from .permission_identity import validated_permission_profiles
from .utils import require_canonical_schema


def persist_permission_matrix(
    *,
    static_run_id: int | None,
    package_name: str,
    apk_id: int | None,
    permission_profiles: Mapping[str, Mapping[str, object]] | None,
) -> None:
    """Persist permission profile metadata when available.

    Profile names are preflighted before replacement. An unsupported
    exact-name collision aborts persistence.

    """

    require_canonical_schema()
    if static_run_id is None or permission_profiles is None:
        return
    validated = validated_permission_profiles(permission_profiles)
    if not matrix_db.ensure_table():
        raise RuntimeError(
            "static_permission_matrix table missing or unreachable; "
            f"permission evidence not persisted (package={package_name} "
            f"static_run_id={static_run_id})"
        )

    if not permission_profiles:
        matrix_db.replace_for_run(int(static_run_id), ())
        return

    rows: list[dict[str, object]] = []
    for name, profile in validated:
        try:
            raw_perm = name

            tokens = profile.get("tokens") if isinstance(profile, Mapping) else None
            token_payload: str | None = None
            if isinstance(tokens, (list, tuple)):
                token_payload = ",".join(str(token) for token in tokens if token)
            elif isinstance(tokens, str):
                token_payload = tokens

            guard_strength = profile.get("guard_strength")
            catalog_source = profile.get("catalog_source") if isinstance(profile, Mapping) else None
            protection_levels = profile.get("protection_levels") if isinstance(profile, Mapping) else None
            protection = profile.get("protection") if isinstance(profile, Mapping) else None
            group = profile.get("group") if isinstance(profile, Mapping) else None
            background_permission = (
                profile.get("background_permission") if isinstance(profile, Mapping) else None
            )
            authority_class = profile.get("authority_class") if isinstance(profile, Mapping) else None
            feature_dependency = (
                profile.get("feature_dependency") if isinstance(profile, Mapping) else None
            )
            declared_in = profile.get("declared_in") if isinstance(profile, Mapping) else None

            extra_only: dict[str, object] = {}
            if catalog_source:
                extra_only["catalog_source"] = catalog_source
            if protection_levels:
                if isinstance(protection_levels, (list, tuple, set)):
                    extra_only["protection_levels"] = list(protection_levels)
                else:
                    extra_only["protection_levels"] = protection_levels
            if group:
                extra_only["permission_group"] = group
            if background_permission:
                extra_only["background_permission"] = background_permission
            if authority_class:
                extra_only["authority_class"] = authority_class
            if feature_dependency:
                extra_only["feature_dependency"] = feature_dependency
            flags = json.dumps(extra_only, default=str) if extra_only else None

            severity = profile.get("severity") if isinstance(profile, Mapping) else 0
            try:
                severity_val = int(severity)
            except Exception:
                severity_val = 0

            is_flagged_normal = int(bool(profile.get("is_flagged_normal"))) if isinstance(profile, Mapping) else 0

            row = {
                "run_id": int(static_run_id),
                "apk_id": apk_id,
                "package_name": package_name,
                "permission_name": raw_perm,
                "source": profile.get("source"),
                "protection": protection,
                "guard_strength": guard_strength,
                "declared_in": declared_in,
                "tokens": token_payload,
                "severity": severity_val,
                "is_flagged_normal": is_flagged_normal,
                "flags": flags,
                "is_runtime_dangerous": int(bool(profile.get("is_runtime_dangerous"))),
                "is_signature": int(bool(profile.get("is_signature"))),
                "is_privileged": int(bool(profile.get("is_privileged"))),
                "is_special_access": int(bool(profile.get("is_special_access"))),
                "is_custom": int(bool(profile.get("is_custom"))),
            }

            rows.append(row)
        except Exception as exc:  # pragma: no cover - defensive
            log.debug(
                f"Skipping permission matrix row for {package_name}:{name!r}: {exc}",
                category="static_analysis",
            )

    try:
        matrix_db.replace_for_run(int(static_run_id), rows)
    except Exception as exc:
        log.warning(
            f"Failed to persist permission matrix for {package_name}: {exc}",
            category="static_analysis",
        )
        raise


__all__ = ["persist_permission_matrix"]
