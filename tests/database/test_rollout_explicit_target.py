"""Safety checks for the rollout verifier's connection target."""

import pytest


def test_rollout_refuses_implicit_localhost(monkeypatch):
    import pymysql
    from scripts.db import verify_static_session_id_rollout as tool
    from scytaledroid.Database.db_core import db_config

    monkeypatch.setattr(db_config, "DB_CONFIG", {"engine": "mysql", "host": "localhost", "database": "synthetic", "user": "test"})
    for key in ("SCYTALEDROID_DB_HOST", "SCYTALEDROID_DB_URL"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(pymysql, "connect", lambda **kw: pytest.fail("unexpected connection"))
    with pytest.raises(ValueError, match="explicit database host"):
        tool._connect()


@pytest.mark.parametrize("target", ["host", "url"])
def test_rollout_uses_explicit_host(monkeypatch, target):
    import pymysql
    from scripts.db import verify_static_session_id_rollout as tool
    from scytaledroid.Database.db_core import db_config

    monkeypatch.setattr(db_config, "DB_CONFIG", {"engine": "mysql", "database": "synthetic", "user": "test"})
    monkeypatch.delenv("SCYTALEDROID_DB_HOST", raising=False)
    monkeypatch.delenv("SCYTALEDROID_DB_URL", raising=False)
    if target == "host":
        monkeypatch.setenv("SCYTALEDROID_DB_HOST", "explicit.invalid")
    else:
        monkeypatch.setenv("SCYTALEDROID_DB_URL", "mysql://user:password@explicit.invalid/synthetic")
    monkeypatch.setattr(pymysql, "connect", lambda **kw: kw)
    assert tool._connect()["host"] == "explicit.invalid"
