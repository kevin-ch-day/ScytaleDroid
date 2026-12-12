"""Test object-type refusal without running DEP DDL."""

import pytest
from scytaledroid.StaticAnalysis.cli.persistence import dep_view


@pytest.mark.parametrize("object_type", ["BASE TABLE", "UNEXPECTED"])
def test_unexpected_object_refused_without_ddl(monkeypatch, object_type):
    monkeypatch.setattr(dep_view, "_object_type", lambda _name: object_type)
    monkeypatch.setattr(dep_view.core_q, "run_sql", lambda *args, **kwargs: pytest.fail("unexpected SQL"))
    with pytest.raises(RuntimeError, match="unexpected type"):
        dep_view._require_dep_view_or_absent()


@pytest.mark.parametrize("object_type", [None, "VIEW"])
def test_guard_accepts_absent_or_view(monkeypatch, object_type):
    monkeypatch.setattr(dep_view, "_object_type", lambda _name: object_type)
    monkeypatch.setattr(dep_view.core_q, "run_sql", lambda *args, **kwargs: pytest.fail("unexpected SQL"))
    dep_view._require_dep_view_or_absent()


def test_metadata_failure_is_not_treated_as_absence(monkeypatch):
    def fail_query(*args, **kwargs):
        raise RuntimeError("synthetic metadata failure")

    monkeypatch.setattr(dep_view.core_q, "run_sql", fail_query)
    with pytest.raises(RuntimeError, match="metadata failure"):
        dep_view._require_dep_view_or_absent()
