"""Portable pack controls and Scytale registry binding."""

import base64
import hashlib
from pathlib import Path
from types import SimpleNamespace

from scytaledroid.StaticAnalysis.core.context import AnalysisConfig
from scytaledroid.StaticAnalysis.core.findings import Badge, SeverityLevel
from scytaledroid.StaticAnalysis.detectors.secrets import SecretsDetector
from scytaledroid.StaticAnalysis.modules.string_analysis.constants import (
    AWS_ACCESS_KEY_PATTERN,
    GOOGLE_API_KEY_PATTERN,
)
from scytaledroid.StaticAnalysis.modules.string_analysis.indexing.models import (
    IndexedString,
    StringIndex,
)
from scytaledroid.StaticAnalysis.modules.string_analysis.matcher import StringMatcher
from scytaledroid.StaticAnalysis.modules.string_analysis.patterns import lookup_pattern
from scytaledroid.StaticAnalysis.modules.string_analysis.portable_rules import (
    control_results,
    pattern_for,
    rule_pack_sha256,
    scan,
)


def test_pack_controls_and_producer_identity():
    for control_id, observed, expected, truncated in control_results():
        assert observed == expected, control_id
        assert not truncated, control_id
    assert len(rule_pack_sha256()) == 64


def test_both_scytale_string_paths_use_pack_patterns():
    for rule_id in ("google_api_key", "aws_access_key", "aws_session_token"):
        assert lookup_pattern(rule_id).pattern is pattern_for(rule_id)
    assert GOOGLE_API_KEY_PATTERN is pattern_for("google_api_key")
    for prefix in ("AKIA", "ASIA"):
        value = prefix + "A" * 16
        assert AWS_ACCESS_KEY_PATTERN.fullmatch(value)
        assert scan(value)[0][0]["rule_id"] in ("aws_access_key", "aws_session_token")


def test_matcher_rejects_token_prefix_fragment_from_longer_value():
    value = "AIza" + "0" * 35
    index = StringIndex(
        strings=(
            IndexedString(value=value, origin="classes.dex", origin_type="code"),
            IndexedString(value=value + "x", origin="classes2.dex", origin_type="code"),
        )
    )
    batch = StringMatcher(index, patterns=(lookup_pattern("google_api_key"),)).match()
    assert batch.accepted_total == 1


def test_low_context_shared_shape_remains_visible_without_risk_grade():
    tail = base64.urlsafe_b64encode(hashlib.sha256(b"portable control").digest()).decode()[:35]
    index = StringIndex(
        strings=(
            IndexedString(
                value="AIza" + tail,
                origin="resources.arsc",
                origin_type="resource",
            ),
        )
    )
    ctx = SimpleNamespace(
        apk_path=Path("/tmp/synthetic.apk"),
        string_index=index,
        metadata={},
        config=AnalysisConfig(),
    )
    result = SecretsDetector().run(ctx)
    assert result.metrics["secret_types"]["google_api_key"]["accepted_after_validation"] == 1
    assert result.status is Badge.INFO
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.severity_gate is SeverityLevel.NOTE
    assert finding.metrics["confidence"] == "low"
    assert finding.metrics["portable_pattern_pack_sha256"] == rule_pack_sha256()
