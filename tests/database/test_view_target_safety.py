"""Read-only checks for view recreation defaults and connection targets."""

import sys

import pytest


def test_recreation_defaults_to_dry_run(monkeypatch, capsys):
    from scripts.db import recreate_web_consumer_views as tool

    monkeypatch.setattr(tool, "_connect", lambda: pytest.fail("unexpected connection"))
    monkeypatch.setattr(sys, "argv", ["views", "recreate"])
    assert tool.main() == 0
    assert "DDL order" in capsys.readouterr().out


def test_connection_requires_explicit_host(monkeypatch):
    import pymysql
    from scripts.db import recreate_web_consumer_views as tool

    monkeypatch.setattr(tool.db_config, "DB_CONFIG", {"engine": "mysql", "host": "localhost", "user": "test", "database": "synthetic"})
    for key in ("SCYTALEDROID_DB_HOST", "SCYTALEDROID_DB_URL"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(pymysql, "connect", lambda **kwargs: pytest.fail("unexpected connection"))
    with pytest.raises(ValueError, match="explicit database host"):
        tool._connect()
