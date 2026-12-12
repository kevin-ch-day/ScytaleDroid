"""A copied environment template must not select a database target by default."""

from pathlib import Path


def test_database_template_leaves_targets_unconfigured() -> None:
    template = Path(__file__).resolve().parents[2] / ".env.example"
    values = {}
    for line in template.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip("\"'")
    for key in (
        "SCYTALEDROID_DB_HOST",
        "SCYTALEDROID_DB_NAME",
        "SCYTALEDROID_PERMISSION_INTEL_DB_HOST",
        "SCYTALEDROID_PERMISSION_INTEL_DB_NAME",
    ):
        assert values.get(key) == "", key
