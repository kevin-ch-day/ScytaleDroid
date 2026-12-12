"""String error, policy, and candidate presentation boundaries."""

import base64
import hashlib
import re
from pathlib import Path
from types import SimpleNamespace

from scytaledroid.StaticAnalysis.cli.core.models import RunParameters
from scytaledroid.StaticAnalysis.cli.execution.string_analysis_payload import (
    empty_string_analysis_payload,
    merge_string_analysis_payloads,
)
from scytaledroid.StaticAnalysis.cli.views.renderers.summary_render import render_app_result
from scytaledroid.StaticAnalysis.core.context import AnalysisConfig
from scytaledroid.StaticAnalysis.core.context_builders import derive_run_id
from scytaledroid.StaticAnalysis.core.findings import Badge, SeverityLevel
from scytaledroid.StaticAnalysis.core.models import ManifestSummary, StaticAnalysisReport
from scytaledroid.StaticAnalysis.core.version import DEFAULT_ANALYSIS_VERSION
from scytaledroid.StaticAnalysis.detectors.secrets import SecretsDetector
from scytaledroid.StaticAnalysis.engine import strings as engine
from scytaledroid.StaticAnalysis.engine.strings_detectors import _classify_token
from scytaledroid.StaticAnalysis.modules.string_analysis.allowlist import (
    DEFAULT_POLICY_ROOT,
    load_noise_policy,
)
from scytaledroid.StaticAnalysis.modules.string_analysis.indexing.models import (
    IndexedString,
    StringIndex,
)
from scytaledroid.StaticAnalysis.modules.string_analysis.matcher import StringMatcher
from scytaledroid.StaticAnalysis.modules.string_analysis.patterns.base import StringPattern


def test_default_noise_policy_is_cwd_independent(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert DEFAULT_POLICY_ROOT.is_absolute()
    assert DEFAULT_POLICY_ROOT.is_dir()
    assert load_noise_policy(DEFAULT_POLICY_ROOT).rules


def test_default_analysis_version_fits_canonical_run_column() -> None:
    # canonical/schema.py defines static_analysis_runs.analysis_version as VARCHAR(32).
    assert len(DEFAULT_ANALYSIS_VERSION) <= 32


def test_changed_static_method_uses_distinct_run_identity(monkeypatch) -> None:
    monkeypatch.delenv("SCYTALEDROID_PIPELINE_VERSION", raising=False)
    assert AnalysisConfig().analysis_version == DEFAULT_ANALYSIS_VERSION
    assert (
        RunParameters(profile="full", scope="all", scope_label="All apps").analysis_version
        == DEFAULT_ANALYSIS_VERSION
    )
    old = derive_run_id("a" * 64, AnalysisConfig(analysis_version="2.0.0-alpha"))
    new = derive_run_id("a" * 64, AnalysisConfig())
    assert old != new


def test_missing_policy_is_unavailable_not_unbound(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(engine, "DEFAULT_POLICY_ROOT", tmp_path / "missing")
    payload = engine._analyse_strings_from_index(
        StringIndex(),
        mode="both",
        min_entropy=4.8,
        max_samples=2,
        cleartext_only=False,
        include_https_risk=False,
    )
    assert payload["analysis_status"] == "unavailable"
    assert payload["error_stage"] == "load_noise_policy"
    assert payload["counts"] == {}


def test_aws_secret_attribution_requires_exact_shape_and_context() -> None:
    candidate = base64.b64encode(hashlib.sha512(b"synthetic fixture 4").digest()).decode()[:40]
    assert len(candidate) == 40
    assert list(_classify_token(candidate)) == []
    assert list(_classify_token(candidate + "AB", context="aws_secret_access_key")) == []
    contextual = list(_classify_token(candidate, context="aws_secret_access_key"))
    assert len(contextual) == 1
    assert contextual[0].token_type == "aws_secret"


def test_matcher_preserves_equal_values_from_distinct_provenance() -> None:
    value = "AIza" + "0123456789abcdefghijklmnopqrstuvwxy"
    index = StringIndex(
        strings=(
            IndexedString(value=value, origin="classes.dex", origin_type="code", byte_offset=10),
            IndexedString(value=value, origin="classes.dex", origin_type="code", byte_offset=20),
            IndexedString(
                value=value, origin="assets/config.json", origin_type="asset", byte_offset=10
            ),
            IndexedString(
                value=value,
                origin="classes.dex",
                origin_type="code",
                byte_offset=10,
                dex_id=2,
            ),
            IndexedString(
                value=value,
                origin="res/values/strings.xml",
                origin_type="resource",
                byte_offset=10,
                locale_qualifier="fr",
            ),
            IndexedString(
                value=value,
                origin="res/values/strings.xml",
                origin_type="resource",
                byte_offset=10,
                locale_qualifier="en",
            ),
        )
    )
    pattern = StringPattern(
        name="google_api_key",
        description="Google API key candidate",
        pattern=re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    )
    batch = StringMatcher(index, patterns=(pattern,)).match()
    assert batch.accepted_total == 6
    assert batch.groups["google_api_key"].candidate_count == 6
    assert batch.groups["google_api_key"].raw_match_count == 6


def test_missing_string_index_is_error_not_clean_secret_result() -> None:
    ctx = SimpleNamespace(
        apk_path=Path("/tmp/fixture.apk"),
        string_index=None,
        metadata={"string_index_error": "decoder failed"},
        config=AnalysisConfig(),
    )
    result = SecretsDetector().run(ctx)
    assert result.status is Badge.ERROR
    assert result.metrics["analysis_status"] == "unavailable"
    assert result.metrics["reason_code"] == "string_index_failed"


def test_lightweight_empty_split_is_partial_not_clean() -> None:
    ctx = SimpleNamespace(
        apk_path=Path("/tmp/fixture.apk"),
        string_index=StringIndex(),
        metadata={"string_index_mode": "split_lightweight"},
        config=AnalysisConfig(),
    )
    result = SecretsDetector().run(ctx)
    assert result.status is Badge.INFO
    assert result.metrics["analysis_status"] == "partial"


def test_all_prefiltered_split_entries_report_partial_coverage() -> None:
    ctx = SimpleNamespace(
        apk_path=Path("/tmp/fixture.apk"),
        string_index=StringIndex(
            strings=(
                IndexedString(
                    value="QWERTYUIOPASDFGHJKLZXCVBNM1234567890qwertyuiopasdfghjklzxcvbnm",
                    origin="lib/arm64-v8a/libnoise.so",
                    origin_type="native",
                    confidence="low",
                ),
            )
        ),
        metadata={"is_split_member": True, "string_index_mode": "split_lightweight"},
        config=AnalysisConfig(),
    )
    result = SecretsDetector().run(ctx)
    assert result.status is Badge.INFO
    assert result.metrics["analysis_status"] == "partial"
    assert result.metrics["prefilter_skipped_entries"] == 1
    assert result.metrics["validated_strings"] == 0


def test_lexical_secret_finding_stays_informational() -> None:
    index = StringIndex(
        strings=(
            IndexedString(
                value="AIza" + "0123456789abcdefghijklmnopqrstuvwxy",
                origin="classes.dex",
                origin_type="code",
                context="authorization setup",
            ),
        )
    )
    ctx = SimpleNamespace(
        apk_path=Path("/tmp/fixture.apk"),
        string_index=index,
        metadata={},
        config=AnalysisConfig(),
    )
    result = SecretsDetector().run(ctx)
    assert result.status is Badge.INFO
    assert result.findings
    assert all(
        f.severity_gate is SeverityLevel.NOTE and f.status is Badge.INFO for f in result.findings
    )
    assert all(f.metrics["claim_level"] == "candidate" for f in result.findings)
    assert all(f.metrics["usage_correlated"] is False for f in result.findings)


def test_device_path_does_not_look_like_dev_fixture() -> None:
    value = "AIza" + "0123456789abcdefghijklmnopqrstuvwxy"
    index = StringIndex(
        strings=(
            IndexedString(
                value=value,
                origin="assets/device/config.json",
                origin_type="asset",
                context="authorization",
            ),
        )
    )
    ctx = SimpleNamespace(
        apk_path=Path("/tmp/fixture.apk"),
        string_index=index,
        metadata={},
        config=AnalysisConfig(),
    )
    result = SecretsDetector().run(ctx)
    assert result.metrics["secret_types"]["google_api_key"]["accepted_after_validation"] == 1


def test_rejected_dev_fixture_retains_reason_count() -> None:
    value = "AIza" + "0123456789abcdefghijklmnopqrstuvwxy"
    index = StringIndex(
        strings=(IndexedString(value=value, origin="assets/dev/config.json", origin_type="asset"),)
    )
    ctx = SimpleNamespace(
        apk_path=Path("/tmp/fixture.apk"),
        string_index=index,
        metadata={},
        config=AnalysisConfig(),
    )
    result = SecretsDetector().run(ctx)
    metrics = result.metrics["secret_types"]["google_api_key"]
    assert metrics["accepted_after_validation"] == 0
    assert metrics["validator_dropped"] == 1
    assert metrics["suppressed_reason_counts"] == {"debug_origin": 1}


def test_opaque_token_containing_test_is_not_placeholder() -> None:
    value = "AIza" + "ABCDEFGHIJ" + "test" + "klmnopqrstuvwxyz01234"
    assert len(value) == 39
    index = StringIndex(
        strings=(
            IndexedString(
                value=value, origin="classes.dex", origin_type="code", context="authorization"
            ),
        )
    )
    ctx = SimpleNamespace(
        apk_path=Path("/tmp/fixture.apk"),
        string_index=index,
        metadata={},
        config=AnalysisConfig(),
    )
    result = SecretsDetector().run(ctx)
    assert result.metrics["secret_types"]["google_api_key"]["accepted_after_validation"] == 1


def test_aws_secret_validator_reports_its_actual_check() -> None:
    value = base64.b64encode(hashlib.sha512(b"synthetic length control").digest()).decode()[:40]
    index = StringIndex(
        strings=(
            IndexedString(
                value="aws_secret_access_key=" + value,
                origin="classes.dex",
                origin_type="code",
            ),
        )
    )
    ctx = SimpleNamespace(
        apk_path=Path("/tmp/fixture.apk"),
        string_index=index,
        metadata={},
        config=AnalysisConfig(),
    )
    result = SecretsDetector().run(ctx)
    metrics = result.metrics["secret_types"]["aws_secret_access_key"]
    assert metrics["accepted_after_validation"] == 1
    assert metrics["validator_hits"] == ("aws_secret_length",)


def test_apk_open_failure_is_unavailable_not_zero_counts(monkeypatch) -> None:
    def fail(_path):
        raise ValueError("malformed APK")

    monkeypatch.setattr(engine, "open_apk_safely", fail)
    payload = engine.analyse_strings("/not/an/apk")
    assert payload["analysis_status"] == "unavailable"
    assert payload["error_stage"] == "open_apk"
    assert payload["error_type"] == "ValueError"
    assert payload["counts"] == {}


def test_index_failure_is_unavailable_not_zero_counts(monkeypatch) -> None:
    monkeypatch.setattr(engine, "open_apk_safely", lambda _path: (object(), []))

    def fail(*_args, **_kwargs):
        raise MemoryError()

    monkeypatch.setattr(engine, "build_string_index", fail)
    payload = engine.analyse_strings("/not/an/apk")
    assert payload["analysis_status"] == "unavailable"
    assert payload["error_stage"] == "build_string_index"
    assert payload["error_type"] == "MemoryError"
    assert payload["counts"] == {}


def test_entry_inventory_failure_is_unavailable(monkeypatch) -> None:
    class FailingApk:
        def get_files(self):
            raise RuntimeError("ZIP directory unavailable")

    monkeypatch.setattr(engine, "open_apk_safely", lambda _path: (FailingApk(), []))
    payload = engine.analyse_strings("/not/an/apk")
    assert payload["analysis_status"] == "unavailable"
    assert payload["error_stage"] == "build_string_index"
    assert payload["error_type"] == "RuntimeError"
    assert payload["counts"] == {}


def test_entry_read_failure_marks_string_result_partial(monkeypatch) -> None:
    class PartialApk:
        def get_files(self):
            return ("assets/config.txt", "assets/unreadable.txt")

        def get_file(self, name):
            if name == "assets/unreadable.txt":
                raise OSError("unreadable entry")
            return b"https://api.example.test/v1"

    monkeypatch.setattr(engine, "open_apk_safely", lambda _path: (PartialApk(), []))
    payload = engine.analyse_strings("/not/an/apk")
    assert payload["analysis_status"] == "partial"
    assert payload["extra_counts"]["source_entry_read_error"] == 1
    assert payload["counts"]["endpoints"] >= 1


def test_entry_memory_failure_is_unavailable(monkeypatch) -> None:
    class ExhaustedApk:
        def get_files(self):
            return ("classes.dex",)

        def get_file(self, _name):
            raise MemoryError()

    monkeypatch.setattr(engine, "open_apk_safely", lambda _path: (ExhaustedApk(), []))
    payload = engine.analyse_strings("/not/an/apk")
    assert payload["analysis_status"] == "unavailable"
    assert payload["error_stage"] == "build_string_index"
    assert payload["error_type"] == "MemoryError"


def test_resource_table_error_marks_result_partial(monkeypatch) -> None:
    class PartialResourcesApk:
        def get_files(self):
            return ("resources.arsc",)

        def get_file(self, _name):
            return b"\x00" * 64

        def get_android_resources(self):
            raise ValueError("resource table invalid")

    monkeypatch.setattr(engine, "open_apk_safely", lambda _path: (PartialResourcesApk(), []))
    payload = engine.analyse_strings("/not/an/apk")
    assert payload["analysis_status"] == "partial"
    assert payload["extra_counts"]["source_resource_table_error"] == 1


def test_policy_noise_does_not_hide_shaped_native_token_candidate() -> None:
    synthetic = "AIza" + "0123456789abcdefghijklmnopqrstuvwxy"
    index = StringIndex(
        strings=(
            IndexedString(
                value=synthetic, origin="lib/arm64-v8a/libsynthetic.so", origin_type="native"
            ),
        )
    )
    payload = engine._analyse_strings_from_index(
        index,
        mode="both",
        min_entropy=4.8,
        max_samples=2,
        cleartext_only=False,
        include_https_risk=False,
    )
    assert payload["analysis_status"] == "complete"
    assert payload["counts"]["api_keys"] == 1
    assert payload["extra_counts"]["api_key_candidates_recovered_from_noise"] == 1
    assert (
        payload["selected_samples"]["api_keys"][0]["risk_tag"] == "token_candidate_noise_override"
    )
    assert payload["noise_recovered_token_hashes"] == [
        {
            "value_sha256": index.strings[0].sha256,
            "source": "lib/arm64-v8a/libsynthetic.so",
            "source_sha256": None,
            "byte_offset": None,
            "token_type": "google_api_key",
        }
    ]
    assert synthetic not in str(payload["noise_recovered_token_hashes"])


def test_resource_skip_is_partial_even_with_zero_candidate_counts() -> None:
    payload = engine._analyse_strings_from_index(
        StringIndex(),
        mode="both",
        min_entropy=4.8,
        max_samples=2,
        cleartext_only=False,
        include_https_risk=False,
        resource_strings_skipped=True,
    )
    assert payload["analysis_status"] == "partial"
    assert payload["resource_strings_skipped"] is True


def test_merge_propagates_unavailable_artifact_status() -> None:
    params = RunParameters(profile="strings", scope="all", scope_label="All apps")
    merged = merge_string_analysis_payloads(
        [
            {
                "analysis_status": "complete",
                "counts": {"endpoints": 3},
                "samples": {},
                "aggregates": {},
            },
            {"analysis_status": "unavailable", "counts": {}, "samples": {}, "aggregates": {}},
        ],
        params=params,
    )
    assert merged["analysis_status"] == "partial"
    assert merged["artifact_status_counts"] == {"complete": 1, "unavailable": 1}
    assert merged["counts"]["endpoints"] == 3


def test_lexical_string_preview_is_info_and_unknown_is_visible() -> None:
    report = StaticAnalysisReport(
        file_path="/tmp/app.apk",
        relative_path=None,
        file_name="app.apk",
        file_size=123,
        hashes={},
        manifest=ManifestSummary(
            package_name="com.example.app",
            version_name="1",
            version_code="1",
            min_sdk="23",
            target_sdk="35",
        ),
    )
    _lines, payload, totals = render_app_result(
        report,
        signer=None,
        split_count=1,
        string_data={
            "analysis_status": "partial",
            "counts": {"api_keys": 1, "high_entropy": 1},
            "selected_samples": {
                "api_keys": [{"src": "classes.dex", "value_masked": "redacted"}],
                "high_entropy": [{"src": "classes.dex", "value_masked": "redacted"}],
            },
        },
        duration_seconds=0.1,
    )
    candidates = [x for x in payload["baseline"]["findings"] if x["id"] == "BASE-005"]
    assert candidates
    assert all(x["severity"] == "Info" for x in candidates)
    assert any(x["title"] == "String analysis incomplete" for x in candidates)
    assert totals["Info"] >= 3


def test_incremental_merge_preserves_status_denominators() -> None:
    params = RunParameters(profile="strings", scope="all", scope_label="All apps")
    first = merge_string_analysis_payloads(
        [
            {
                "analysis_status": "complete",
                "counts": {"endpoints": 3},
                "samples": {},
                "aggregates": {},
            },
            {"analysis_status": "unavailable", "counts": {}, "samples": {}, "aggregates": {}},
        ],
        params=params,
    )
    second = merge_string_analysis_payloads(
        [
            first,
            {
                "analysis_status": "complete",
                "counts": {"endpoints": 1},
                "samples": {},
                "aggregates": {},
            },
        ],
        params=params,
    )
    assert second["analysis_status"] == "partial"
    assert second["artifact_status_counts"] == {"complete": 2, "unavailable": 1}
    assert second["artifact_payload_count"] == 3
    assert second["counts"]["endpoints"] == 4


def test_failed_artifact_stays_unavailable_in_merge() -> None:
    params = RunParameters(profile="strings", scope="all", scope_label="All apps")
    merged = merge_string_analysis_payloads(
        [
            empty_string_analysis_payload(),
            {"analysis_status": "complete", "counts": {}, "samples": {}, "aggregates": {}},
        ],
        params=params,
    )
    assert merged["artifact_payload_count"] == 2
    assert merged["artifact_status_counts"] == {"complete": 1, "unavailable": 1}
    assert merged["analysis_status"] == "partial"


def test_zero_payload_aggregate_has_no_artifact_denominator() -> None:
    params = RunParameters(profile="strings", scope="all", scope_label="All apps")
    merged = merge_string_analysis_payloads([], params=params)
    assert merged["artifact_payload_count"] == 0
    assert merged["artifact_status_counts"] == {}
    assert merged["analysis_status"] == "unavailable"
