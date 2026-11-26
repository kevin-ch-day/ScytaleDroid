from __future__ import annotations

import inspect
from types import SimpleNamespace

from scytaledroid.StaticAnalysis.cli.execution import analytics
from scytaledroid.StaticAnalysis.cli.execution.analytics import static_exposure_grade
from scytaledroid.StaticAnalysis.core.findings import Badge, Finding, MasvsCategory, SeverityLevel
from scytaledroid.StaticAnalysis.detectors.correlation.models import NetworkDiff, NetworkSnapshot
from scytaledroid.StaticAnalysis.detectors.correlation.scoring import risk_finding, risk_score
from scytaledroid.StaticAnalysis.reporting.html import render_html_report
from scytaledroid.StaticAnalysis.reporting.view import _collect_secret_rows
from scytaledroid.StaticAnalysis.risk import compute_risk_assessment
from scytaledroid.StaticAnalysis.risk.scoring import RiskConfig, _secret_factor


def test_static_exposure_grade_is_named_separately_from_permission_grades() -> None:
    assert static_exposure_grade(1.0) == "Minimal"
    assert static_exposure_grade(3.0) == "Low"
    assert static_exposure_grade(5.5) == "Moderate"
    assert static_exposure_grade(7.5) == "Elevated"
    assert static_exposure_grade(9.0) == "High"


def test_broader_static_composite_no_longer_uses_permission_grade_helper() -> None:
    source = inspect.getsource(analytics._build_static_risk_row)  # noqa: SLF001 - contract test
    assert "permission_risk_grade(score_0_10)" not in source
    assert "static_exposure_grade(score_0_10)" in source


def test_html_report_labels_risk_as_heuristic_indicator_surface() -> None:
    html = render_html_report(
        {
            "app": {
                "name": "Example",
                "package": "com.example.app",
                "version_name": "1.0",
                "version_code": "1",
                "main_activity": "Main",
            },
            "identity": {
                "size_human": "1 B",
                "size_bytes": 1,
                "hashes": {"md5": "m", "sha1": "s", "sha256": "z"},
            },
            "result": {"badge": "OK", "badge_class": "ok", "p0": 0, "p1": 0, "p2": 0},
            "topology": {
                "modules": {"base": True, "config": []},
                "dex_count": 1,
                "resource_asset_count": 0,
            },
            "permissions": [],
            "indicators": {"hosts": [], "ips": [], "ws": [], "interesting": []},
            "network": {
                "host_hashes_csv": "—",
                "http_count": 0,
                "https_count": 0,
                "ws_count": 0,
                "uses_cleartext": False,
                "nsc": "—",
                "pinning": "—",
            },
            "secrets": [],
            "risk": {
                "title": "Selected static risk indicators",
                "score": 25,
                "band": "Low",
                "top_factors": ["cleartext traffic"],
                "surface_kind": "heuristic_static_indicator_summary",
                "is_canonical_app_risk": False,
            },
            "run": {
                "timestamp_utc": "2026-06-12 12:00",
                "profile": "full",
                "verbosity": "summary",
                "evidence_limit": 2,
                "toolchain": {},
                "parser_provenance": {
                    "manifest_source": "androguard",
                    "manifest_semantics_source": "androguard",
                    "resource_open_source": "aapt2_metadata_fallback",
                    "resource_bounds_warning_count": 1,
                    "resource_bounds_warning_severity": "minor",
                    "resource_parse_state": "minor",
                    "label_source": "aapt2",
                    "string_index_source": "androguard",
                },
                "seed": "abc",
                "version": "test",
            },
        }
    )

    assert "Selected static risk indicators" in html
    assert "Heuristic surface: heuristic_static_indicator_summary" in html
    assert "Permission band" in html
    assert "Parser provenance" in html
    assert "resources=aapt2_metadata_fallback" in html
    assert "bounds=1/minor" in html
    assert "resource-parse=minor" in html
    assert "<th>Risk</th>" not in html
    assert "<h2>Risk</h2>" not in html


def test_correlation_priority_finding_is_marked_synthetic_not_canonical() -> None:
    finding = risk_finding({"score": 180, "grade": "High"})

    assert finding.title == "Correlation priority — High"
    assert "synthetic prioritization signal" in finding.because
    assert finding.metrics["surface_kind"] == "correlation_priority"
    assert finding.metrics["finding_kind"] == "synthetic_prioritization"
    assert finding.metrics["is_canonical_app_risk"] is False


def test_correlation_priority_excludes_config_observations_from_risk_weight() -> None:
    observation = Finding(
        finding_id="storage_allow_backup",
        title="Android backup permitted",
        severity_gate=SeverityLevel.P2,
        category_masvs=MasvsCategory.STORAGE,
        status=Badge.INFO,
        because="Configuration observation only.",
    )
    context = SimpleNamespace(
        intermediate_results=(
            SimpleNamespace(
                detector_id="storage_backup",
                metrics={
                    "allow_backup": True,
                    "legacy_external_storage": True,
                    "sensitive_keys": 0,
                },
                findings=(observation,),
            ),
        ),
        permissions=SimpleNamespace(dangerous=()),
        manifest_flags=SimpleNamespace(uses_cleartext_traffic=False),
        manifest_summary=SimpleNamespace(target_sdk="35"),
        exported_components=SimpleNamespace(total=lambda: 0),
        metadata={},
    )
    network = NetworkSnapshot(
        base_cleartext=None,
        debug_cleartext=None,
        trust_user_certs=False,
        cleartext_domains=(),
        pinned_domains=(),
        http_hosts=(),
        https_hosts=(),
    )
    profile = risk_score(context, (), NetworkDiff(), network, {})
    assert profile["method_version"] == "correlation_priority_v3"
    assert profile["factors"]["storage"] == 0
    assert profile["factors"]["findings"] == 0


def test_correlation_priority_records_secret_candidates_without_scoring_them() -> None:
    context = SimpleNamespace(
        intermediate_results=(
            SimpleNamespace(
                detector_id="secrets_credentials",
                metrics={
                    "secret_types": {
                        "google_api_key": {
                            "found": 100,
                            "accepted_after_validation": 2,
                        }
                    }
                },
                findings=(),
            ),
        ),
        permissions=SimpleNamespace(dangerous=()),
        manifest_flags=SimpleNamespace(uses_cleartext_traffic=False),
        manifest_summary=SimpleNamespace(target_sdk="35"),
        exported_components=SimpleNamespace(total=lambda: 0),
        metadata={},
    )
    network = NetworkSnapshot(
        base_cleartext=None,
        debug_cleartext=None,
        trust_user_certs=False,
        cleartext_domains=(),
        pinned_domains=(),
        http_hosts=(),
        https_hosts=(),
    )
    profile = risk_score(context, (), NetworkDiff(), network, {})
    assert profile["credential_shaped_candidates"] == 2
    assert profile["factors"]["secrets"] == 0


def test_note_level_secret_candidate_remains_visible_without_risk_weight() -> None:
    candidate = Finding(
        finding_id="secret_google_api_key",
        title="Google API key candidate",
        severity_gate=SeverityLevel.NOTE,
        category_masvs=MasvsCategory.PRIVACY,
        status=Badge.INFO,
        because="Lexical candidate.",
        tags=("secret",),
        metrics={"pattern": "google_api_key"},
    )
    rows = _collect_secret_rows(SimpleNamespace(findings=(candidate,)))
    assert len(rows) == 1
    assert rows[0]["claim_level"] == "candidate"
    assert _secret_factor(rows, config=RiskConfig())[0] == 0


def test_composite_risk_scoring_prefers_permission_band_field() -> None:
    report = SimpleNamespace(
        manifest_flags=SimpleNamespace(uses_cleartext_traffic=False),
        permissions=SimpleNamespace(declared=set()),
    )

    assessment = compute_risk_assessment(
        permissions=[
            {"name": "android.permission.CAMERA", "band": "High"},
            {"name": "android.permission.INTERNET", "risk": "Low"},
        ],
        secrets=[],
        network={},
        report=report,
    )

    assert assessment.score == 5
    assert assessment.band == "Low"
    assert assessment.factors[0].label == "high-risk permissions"


def test_composite_risk_counts_iss_medium_and_health_permissions() -> None:
    report = SimpleNamespace(
        manifest_flags=SimpleNamespace(uses_cleartext_traffic=False),
        permissions=SimpleNamespace(declared=set()),
    )
    camera = compute_risk_assessment(
        permissions=[{"name": "android.permission.CAMERA", "band": "Medium", "weight": 73}],
        secrets=[],
        network={},
        report=report,
    )
    assert camera.score == 3
    health = compute_risk_assessment(
        permissions=[
            {"name": "android.permission.health.READ_HEART_RATE", "band": "Low", "weight": 70}
        ],
        secrets=[],
        network={},
        report=report,
    )
    assert health.score == 5


def test_composite_risk_secrets_and_permissions_use_noisy_or_not_linear_cap() -> None:
    report = SimpleNamespace(
        manifest_flags=SimpleNamespace(uses_cleartext_traffic=False),
        permissions=SimpleNamespace(declared=set()),
    )
    many_high = compute_risk_assessment(
        permissions=[{"name": f"android.permission.P{i}", "band": "High"} for i in range(8)],
        secrets=[],
        network={},
        report=report,
    )
    assert many_high.score < 20
    assert many_high.score > 5
    two_p0 = compute_risk_assessment(
        permissions=[],
        secrets=[{"severity": "P0"}, {"severity": "P0"}],
        network={},
        report=report,
    )
    assert two_p0.score < 90
    assert two_p0.score > 45
