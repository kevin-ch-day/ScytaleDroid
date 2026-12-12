"""Diagnostic scripts require a deliberately configured database host."""

import importlib

import pytest


@pytest.mark.parametrize(
    "module_name",
    [
        "scripts.operator.diagnose_static_pipeline",
        "scripts.operator.audit_dynamic_network_consistency",
    ],
)
def test_no_implicit_database_host(monkeypatch, module_name):
    module = importlib.import_module(module_name)
    for key in ("SCYTALEDROID_DB_URL", "SCYTALEDROID_DB_HOST"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("SCYTALEDROID_DB_NAME", "synthetic")
    assert module._resolve_db_url() is None
    monkeypatch.setenv("SCYTALEDROID_DB_URL", "mysql:///synthetic")
    monkeypatch.setattr(module.mysql.connector, "connect", lambda **kwargs: pytest.fail("unexpected connection"))
    with pytest.raises(SystemExit, match="explicit host"):
        module._db_connect()


@pytest.mark.parametrize(
    "module_name",
    [
        "scripts.operator.diagnose_static_pipeline",
        "scripts.operator.audit_dynamic_network_consistency",
    ],
)
def test_explicit_database_host(monkeypatch, module_name):
    module = importlib.import_module(module_name)
    monkeypatch.delenv("SCYTALEDROID_DB_URL", raising=False)
    monkeypatch.setenv("SCYTALEDROID_DB_NAME", "synthetic")
    monkeypatch.setenv("SCYTALEDROID_DB_HOST", "explicit.invalid")
    monkeypatch.setattr(module.mysql.connector, "connect", lambda **kwargs: kwargs)
    assert module._db_connect()["host"] == "explicit.invalid"
