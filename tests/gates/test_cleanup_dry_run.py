"""The cleanup menu must preserve files unless mutation is explicitly enabled."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/clean_project.sh"


@pytest.mark.parametrize(
    ("relative", "answers"),
    [
        ("tests/sentinel.txt", "6\ny\n8\n"),
        ("data/static_analysis/dynamic_plan/example.json", "2\n3\n0\ny\n8\n"),
        ("data/sessions/example/sentinel.txt", "3\n2\n0\ny\n8\n"),
    ],
)
@pytest.mark.parametrize("setting", [None, "1"])
def test_cleanup_defaults_to_dry_run(relative: str, answers: str, setting: str | None, tmp_path: Path) -> None:
    root = tmp_path / "project"
    (root / "scripts").mkdir(parents=True)
    script = root / "scripts/clean_project.sh"
    shutil.copyfile(SCRIPT, script)
    sentinel = root / relative
    sentinel.parent.mkdir(parents=True, exist_ok=True)
    sentinel.write_text("synthetic", encoding="utf-8")
    old = time.time() - 172800
    os.utime(sentinel, (old, old))
    os.utime(sentinel.parent, (old, old))
    env = os.environ.copy()
    env.pop("SCYTALE_CLEAN_DRY_RUN", None)
    if setting is not None:
        env["SCYTALE_CLEAN_DRY_RUN"] = setting
    result = subprocess.run(["bash", str(script)], input=answers, text=True, capture_output=True, env=env, check=False)
    assert result.returncode == 0, result.stderr
    assert sentinel.read_text(encoding="utf-8") == "synthetic"


def test_invalid_dry_run_setting_fails_before_cleanup(tmp_path: Path) -> None:
    root = tmp_path / "project"
    (root / "scripts").mkdir(parents=True)
    script = root / "scripts/clean_project.sh"
    shutil.copyfile(SCRIPT, script)
    env = {**os.environ, "SCYTALE_CLEAN_DRY_RUN": "invalid"}
    result = subprocess.run(["bash", str(script)], input="6\ny\n", text=True, capture_output=True, env=env, check=False)
    assert result.returncode == 2
