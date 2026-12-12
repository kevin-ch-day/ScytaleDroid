from pathlib import Path

import pytest
from scytaledroid.DeviceAnalysis.services import artifact_store


@pytest.fixture(autouse=True)
def local_root(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(artifact_store, "apk_store_root", lambda: tmp_path)


@pytest.mark.parametrize("digest", ["../../outside", "g" * 64, "a" * 63])
def test_canonical_path_rejects_invalid_digest(digest: str) -> None:
    with pytest.raises(ValueError):
        artifact_store.canonical_apk_path(digest)


@pytest.mark.parametrize("suffix", ["/../../outside", ".apk/../../outside", r".apk\outside", ".apk\x00x"])
def test_canonical_path_rejects_path_separators_in_suffix(suffix: str) -> None:
    with pytest.raises(ValueError):
        artifact_store.canonical_apk_path("a" * 64, suffix=suffix)


def test_canonical_path_preserves_valid_digest_normalization(tmp_path: Path) -> None:
    result = artifact_store.canonical_apk_path("A" * 64, suffix="apk")
    assert result == tmp_path / "aa" / ("a" * 64 + ".apk")
