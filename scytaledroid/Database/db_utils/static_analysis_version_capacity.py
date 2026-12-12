"""Check that a custom static analysis version fits the deployed run schema."""

from collections.abc import Callable
from typing import Any


def require_version_fits(run_sql: Callable[..., Any], version: object) -> None:
    """Check deployed capacity for values longer than the canonical 32 characters."""
    if not isinstance(version, str) or len(version) <= 32:
        return
    row = run_sql(
        "SELECT CHARACTER_MAXIMUM_LENGTH FROM information_schema.COLUMNS "
        "WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME='static_analysis_runs' "
        "AND COLUMN_NAME='analysis_version'",
        (), fetch="one", query_name="static_version_capacity.length",
    )
    if not row or row[0] is None:
        raise RuntimeError("cannot verify static analysis version capacity")
    capacity = int(row[0])
    if len(version) > capacity:
        raise RuntimeError(
            f"static analysis version needs {len(version)} characters; database capacity is {capacity}"
        )
