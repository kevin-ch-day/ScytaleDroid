"""Matrix persistence dedupes permissions that collide after lowercase canonicalization.

``static_permission_matrix.permission_name`` keeps **first-seen detector casing**
after ``strip()``; dedupe is by lowercase key only (see ``permission_matrix`` module
docstring). ``static_permission_risk_vnext`` stores lowercase — pairing is via
``LOWER(spm.permission_name)`` in SQL backfill/joins.
"""

from __future__ import annotations

import pytest
from scytaledroid.StaticAnalysis.cli.persistence.permission_matrix import persist_permission_matrix


@pytest.mark.parametrize("profiles", [{"synthetic.permission.EXAMPLE": {}}, {}])
def test_permission_matrix_fails_when_table_missing(monkeypatch, profiles) -> None:
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.matrix_db.ensure_table",
        lambda: False,
    )
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.require_canonical_schema",
        lambda: None,
    )
    replaced = []
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.matrix_db.replace_for_run",
        lambda *args, **kwargs: replaced.append(True),
    )
    with pytest.raises(RuntimeError, match="table missing or unreachable"):
        persist_permission_matrix(
            static_run_id=42, package_name="synthetic.package", apk_id=None,
            permission_profiles=profiles,
        )
    assert not replaced


def test_unavailable_profile_does_not_clear_existing_matrix(monkeypatch) -> None:
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.require_canonical_schema",
        lambda: None,
    )
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.matrix_db.ensure_table",
        lambda: pytest.fail("unavailable profile must not access matrix"),
    )
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.matrix_db.replace_for_run",
        lambda *args, **kwargs: pytest.fail("unavailable profile must not replace matrix"),
    )
    persist_permission_matrix(
        static_run_id=42, package_name="synthetic.package", apk_id=None, permission_profiles=None
    )


def test_explicit_empty_profile_clears_matrix(monkeypatch) -> None:
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.require_canonical_schema",
        lambda: None,
    )
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.matrix_db.ensure_table",
        lambda: True,
    )
    calls = []
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.matrix_db.replace_for_run",
        lambda run_id, rows: calls.append((run_id, rows)),
    )
    persist_permission_matrix(
        static_run_id=42, package_name="synthetic.package", apk_id=None, permission_profiles={}
    )
    assert calls == [(42, ())]






def test_permission_matrix_preserves_recorded_and_unknown_fields(monkeypatch) -> None:
    import json

    from scytaledroid.StaticAnalysis.modules import permissions

    captured: list[dict[str, object]] = []
    monkeypatch.setattr(permissions, "load_permission_catalog", lambda: pytest.fail(
        "persistence must not consult a later catalog"
    ))
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.matrix_db.ensure_table",
        lambda: True,
    )
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.require_canonical_schema",
        lambda: None,
    )
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.matrix_db.replace_for_run",
        lambda _rid, rows: captured.extend(rows),
    )
    persist_permission_matrix(
        static_run_id=11, package_name="synthetic.package", apk_id=None,
        permission_profiles={
            "synthetic.permission.Unknown": {"is_runtime_dangerous": False},
            "synthetic.permission.Known": {
                "source": "framework", "protection": "dangerous", "guard_strength": "dangerous",
                "catalog_source": "permission_intel_v1", "protection_levels": ["dangerous"],
            },
        },
    )
    unknown, known = captured
    assert unknown["protection"] is None
    assert unknown["guard_strength"] is None
    assert unknown["flags"] is None
    assert known["protection"] == "dangerous"
    assert known["guard_strength"] == "dangerous"
    assert json.loads(str(known["flags"])) == {
        "catalog_source": "permission_intel_v1", "protection_levels": ["dangerous"]
    }


def test_permission_matrix_replace_failure_propagates(monkeypatch) -> None:
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.matrix_db.ensure_table",
        lambda: True,
    )
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.require_canonical_schema",
        lambda: None,
    )
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.matrix_db.replace_for_run",
        lambda *_a, **_k: (_ for _ in ()).throw(RuntimeError("matrix insert failed")),
    )
    with pytest.raises(RuntimeError, match="matrix insert failed"):
        persist_permission_matrix(
            static_run_id=9,
            package_name="com.example.app",
            apk_id=None,
            permission_profiles={"android.permission.INTERNET": {"is_runtime_dangerous": False}},
        )


def test_replace_for_run_batches_inserts(monkeypatch) -> None:
    from scytaledroid.Database.db_func.static_analysis import (
        static_permission_matrix as matrix_db,
    )
    from scytaledroid.Database.db_queries.static_analysis import (
        static_permission_matrix as queries,
    )

    captured: dict[str, object] = {}

    def _one(sql, params=None, **_kwargs):
        captured["delete"] = (sql, params)

    def _many(sql, rows, **_kwargs):
        captured["sql"] = sql
        captured["rows"] = list(rows)

    monkeypatch.setattr(matrix_db, "run_sql", _one)
    monkeypatch.setattr(matrix_db, "run_sql_many", _many)

    rows = [
        {key: None for key in queries.INSERT_ROW_KEYS}
        | {"run_id": 9, "permission_name": "android.permission.INTERNET"},
        {key: None for key in queries.INSERT_ROW_KEYS}
        | {"run_id": 9, "permission_name": "android.permission.CAMERA"},
    ]
    assert matrix_db.replace_for_run(9, rows) == 2
    assert captured["delete"][1] == (9,)
    assert captured["sql"] == queries.INSERT_ROWS_MANY
    assert len(captured["rows"]) == 2
    assert captured["rows"][0][queries.INSERT_ROW_KEYS.index("permission_name")] == (
        "android.permission.INTERNET"
    )


@pytest.mark.parametrize(
    "names",
    [("sample.Permission", "sample.permission"), (" sample.permission",), ("",),
     ("sample.é", "sample.e")],
)
def test_matrix_rejects_ambiguous_names_before_replacement(monkeypatch, names) -> None:
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.require_canonical_schema",
        lambda: None,
    )
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.matrix_db.ensure_table",
        lambda: pytest.fail("invalid identities must not reach table setup"),
    )
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.cli.persistence.permission_matrix.matrix_db.replace_for_run",
        lambda *args, **kwargs: pytest.fail("invalid identities must not replace rows"),
    )
    with pytest.raises(ValueError):
        persist_permission_matrix(static_run_id=1, package_name="synthetic.package",
                                  apk_id=None, permission_profiles={name: {} for name in names})
