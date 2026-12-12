"""Read exact protection results for permission summaries."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from .catalog import load_permission_catalog


def _fetch_protections(
    names: Iterable[str],
    target_sdk: int | None = None,
    *,
    report: object | None = None,
) -> Mapping[str, str | None]:
    """Use recorded results first, then exact catalog definitions.

    ``target_sdk`` is retained for callers, but is not a platform API level.
    A target below a definition's introduction does not make the definition
    unavailable on a newer device. This lookup has no device API evidence.
    """

    del target_sdk

    requested = tuple(dict.fromkeys(names))
    metrics = getattr(report, "detector_metrics", None)
    section = metrics.get("permissions_profile") if isinstance(metrics, Mapping) else None
    profiles = section.get("permission_profiles") if isinstance(section, Mapping) else None
    if isinstance(profiles, Mapping):
        results: dict[str, str | None] = {}
        for name in requested:
            profile = profiles.get(name)
            value = profile.get("protection") if isinstance(profile, Mapping) else None
            results[name] = value if isinstance(value, str) and value != "unknown" else None
        return results

    if report is not None:
        return dict.fromkeys(requested)
    if not requested:
        return {}
    catalog = load_permission_catalog()
    results = {}
    for name in requested:
        descriptor = catalog.describe(name)
        if descriptor is None or descriptor.name != name:
            continue
        results[name] = "|".join(descriptor.protection) or None
    return results


__all__ = ["_fetch_protections"]
