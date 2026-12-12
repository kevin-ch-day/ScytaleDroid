"""Exact permission identities survive the preflight or fail explicitly."""

import pytest
from scytaledroid.StaticAnalysis.cli.persistence.permission_identity import (
    validated_permission_profiles,
)


@pytest.mark.parametrize("names", [("sample.Permission", "sample.permission"), ("sample.é", "sample.e"), ("sample.Key", "sample.Key")])
def test_colliding_names_are_not_silently_deduplicated(names):
    with pytest.raises(ValueError, match="collide"):
        validated_permission_profiles({name: {} for name in names})


@pytest.mark.parametrize("name", ["", " sample.Name", "sample.Name\n", "a" * 256, "a\ud800"])
def test_unrepresentable_name_is_rejected(name):
    with pytest.raises(ValueError):
        validated_permission_profiles({name: {}})


def test_distinct_exact_names_stay_distinct():
    names = ("sample.Permission", "sample.permission2")
    assert tuple(name for name, _ in validated_permission_profiles({name: {} for name in names})) == names
