from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pytest
from scytaledroid.StaticAnalysis.cli.core.models import RunParameters, ScopeSelection
from scytaledroid.StaticAnalysis.cli.execution import analytics, permission_flow
from scytaledroid.StaticAnalysis.cli.persistence import metrics_writer
from scytaledroid.StaticAnalysis.core.repository import ArtifactGroup, RepositoryArtifact
from scytaledroid.StaticAnalysis.modules.permissions import permission_console_rendering
from scytaledroid.StaticAnalysis.modules.permissions.permission_manifest_extract import (
    _extract_declared_permissions,
    _extract_defined_permissions,
)
from scytaledroid.Utils.ops.operation_result import OperationResult


@pytest.fixture(autouse=True)
def _permission_audit_files_in_tmp(tmp_path, monkeypatch):
    # PermissionAuditAccumulator writes snapshots under the relative data/audit/.
    monkeypatch.chdir(tmp_path)


@dataclass
class _FakeManifest:
    package_name: str = "com.example.app"
    app_label: str = "Example"
    version_code: int = 100
    version_name: str = "1.0"
    target_sdk: int = 35
    min_sdk: int = 23


@dataclass
class _FakeReport:
    manifest: _FakeManifest


@dataclass
class _FakeManifestFlags:
    allow_backup: bool | None = False
    request_legacy_external_storage: bool | None = False


@dataclass
class _ConsoleReport:
    manifest: _FakeManifest
    manifest_flags: _FakeManifestFlags
    detector_metrics: dict


@dataclass
class _DeclaredPermissions:
    declared: list[str]
    custom_definitions: dict | None = None


def _make_selection(tmp_path: Path) -> ScopeSelection:
    groups = []
    for idx, package in enumerate(("com.example.a", "com.example.b"), start=1):
        artifact_path = tmp_path / f"{package}__base.apk"
        artifact_path.write_text("stub", encoding="utf-8")
        artifact = RepositoryArtifact(
            path=artifact_path,
            display_path=str(artifact_path),
            metadata={"package_name": package, "version_name": "1.0"},
        )
        groups.append(
            ArtifactGroup(
                group_key=package,
                package_name=package,
                version_display="1.0",
                session_stamp=f"20260123-00000{idx}",
                capture_id=f"20260123-00000{idx}",
                artifacts=(artifact,),
            )
        )
    return ScopeSelection(scope="profile", label="Example profile", groups=tuple(groups))


def test_permission_parity_fallback_generates_without_publishing(tmp_path, monkeypatch):
    params = RunParameters(profile="permissions", scope="all", scope_label="All")
    artifact = object()
    calls: list[dict[str, object]] = []

    def _fake_generate(_artifact, _base_dir, _params, **kwargs):
        calls.append(kwargs)
        return _FakeReport(manifest=_FakeManifest()), None, None, False

    monkeypatch.setattr(permission_flow, "generate_report", _fake_generate)

    report, path, error, skipped = permission_flow._generate_missing_permission_report(
        artifact,
        tmp_path,
        params,
        parity_mode=True,
    )

    assert isinstance(report, _FakeReport)
    assert path is None
    assert error is None
    assert skipped is False
    assert calls == [{"persist_report": False}]


def test_permission_flow_passes_progress_index_to_renderer(tmp_path, monkeypatch):
    selection = _make_selection(tmp_path)
    params = RunParameters(profile="permissions", scope="profile", scope_label="Example profile")
    seen: list[tuple[int, int]] = []

    def _fake_generate_report(_artifact, _base_dir, _params):
        return _FakeReport(manifest=_FakeManifest()), None, None, False

    def _fake_collect_permissions_and_sdk(_path):
        return [("android.permission.CAMERA", "framework")], {}, {"target_sdk": 35}

    def _fake_render_permission_profile(*_args, **kwargs):
        seen.append((int(kwargs.get("index", 0)), int(kwargs.get("total", 0))))
        return {"risk_counts": {"dangerous": 1, "signature": 0}, "V": 0, "score_detail": {"score_raw": 1}}

    monkeypatch.setattr(permission_flow, "generate_report", _fake_generate_report)
    monkeypatch.setattr(permission_flow, "collect_permissions_and_sdk", _fake_collect_permissions_and_sdk)
    monkeypatch.setattr(permission_flow, "render_permission_profile", _fake_render_permission_profile)
    monkeypatch.setattr(permission_flow.PermissionAuditAccumulator, "persist_to_db", lambda *_a, **_k: OperationResult.success())
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.persistence.permissions_db.persist_permissions_to_db",
        lambda *_a, **_k: {"aosp": 1, "oem": 0, "app_defined": 0, "unknown": 0},
    )

    permission_flow.execute_permission_scan(
        selection,
        params,
        persist_detections=True,
        compact_output=False,
    )

    assert seen == [(1, 2), (2, 2)]


def test_permission_flow_profile_scope_defaults_compact_and_aggregates_persist(tmp_path, monkeypatch):
    selection = _make_selection(tmp_path)
    params = RunParameters(profile="permissions", scope="profile", scope_label="Example profile")
    compact_notice_called: list[bool] = []
    persist_messages: list[dict | None] = []

    def _fake_generate_report(_artifact, _base_dir, _params):
        return _FakeReport(manifest=_FakeManifest()), None, None, False

    def _fake_collect_permissions_and_sdk(_path):
        return [("android.permission.CAMERA", "framework")], {}, {"target_sdk": 35}

    def _fake_render_permission_profile(*_args, **_kwargs):
        return {"risk_counts": {"dangerous": 1, "signature": 0}, "V": 0, "score_detail": {"score_raw": 1}}

    monkeypatch.setattr(permission_flow, "generate_report", _fake_generate_report)
    monkeypatch.setattr(permission_flow, "collect_permissions_and_sdk", _fake_collect_permissions_and_sdk)
    monkeypatch.setattr(permission_flow, "render_permission_profile", _fake_render_permission_profile)
    monkeypatch.setattr(permission_flow, "render_compact_notice", lambda: compact_notice_called.append(True))
    monkeypatch.setattr(permission_flow, "render_permission_persisted", lambda counts: persist_messages.append(counts))
    monkeypatch.setattr(permission_flow.PermissionAuditAccumulator, "persist_to_db", lambda *_a, **_k: OperationResult.success())
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.persistence.permissions_db.persist_permissions_to_db",
        lambda *_a, **_k: {"aosp": 1, "oem": 0, "app_defined": 0, "unknown": 0},
    )

    permission_flow.execute_permission_scan(
        selection,
        params,
        persist_detections=True,
        compact_output=None,
    )

    assert compact_notice_called
    assert len(persist_messages) == 1
    assert persist_messages[0] == {"aosp": 2, "oem": 0, "app_defined": 0, "unknown": 0}


def test_permission_flow_reuses_report_permission_metadata_before_apk_reextract(tmp_path, monkeypatch):
    selection = _make_selection(tmp_path)
    params = RunParameters(profile="permissions", scope="profile", scope_label="Example profile")
    seen_sdk: list[dict[str, str | None]] = []

    report = _ConsoleReport(
        manifest=_FakeManifest(target_sdk=35, min_sdk=23),
        manifest_flags=_FakeManifestFlags(allow_backup=False, request_legacy_external_storage=False),
        detector_metrics={},
    )
    report.permissions = _DeclaredPermissions(
        declared=["android.permission.CAMERA"],
        custom_definitions={"com.example.permission.TEST": {"protection": "signature"}},
    )

    def _fake_generate_report(_artifact, _base_dir, _params):
        return report, None, None, False

    def _unexpected_collect(_path):
        raise AssertionError("collect_permissions_and_sdk should not run when report already has permission metadata")

    def _fake_render_permission_profile(*_args, **kwargs):
        seen_sdk.append(dict(kwargs.get("sdk") or {}))
        return {"risk_counts": {"dangerous": 1, "signature": 0}, "V": 0, "score_detail": {"score_raw": 1}}

    monkeypatch.setattr(permission_flow, "generate_report", _fake_generate_report)
    monkeypatch.setattr(permission_flow, "collect_permissions_and_sdk", _unexpected_collect)
    monkeypatch.setattr(permission_flow, "render_permission_profile", _fake_render_permission_profile)
    monkeypatch.setattr(permission_flow.PermissionAuditAccumulator, "persist_to_db", lambda *_a, **_k: OperationResult.success())
    monkeypatch.setattr(
        "scytaledroid.StaticAnalysis.persistence.permissions_db.persist_permissions_to_db",
        lambda *_a, **_k: {"aosp": 1, "oem": 0, "app_defined": 0, "unknown": 0},
    )

    permission_flow.execute_permission_scan(
        selection,
        params,
        persist_detections=True,
        compact_output=False,
    )

    assert seen_sdk
    assert seen_sdk[0]["min"] == 23
    assert seen_sdk[0]["target"] == 35


def test_permission_postcard_uses_detector_penalty_inputs(monkeypatch):
    from scytaledroid.StaticAnalysis.risk import permission as risk_mod

    monkeypatch.delenv("SCY_PERMISSION_RISK_TOML", raising=False)
    monkeypatch.setattr(risk_mod, "_LOADED_WEIGHTS", None)
    monkeypatch.setattr(
        permission_console_rendering,
        "_fetch_protections",
        lambda *_a, **_k: {},
    )
    monkeypatch.setattr(
        permission_console_rendering,
        "_classify_permissions",
        lambda *_a, **_k: (
            {"dangerous": 9, "signature": 0},
            {"CAM": 2, "MIC": 2, "CNT": 2, "STR": 2, "OVR": 2, "NOT": 2},
            {"ADS": 2},
            set(),
            set(),
        ),
    )

    report = _ConsoleReport(
        manifest=_FakeManifest(target_sdk=35),
        manifest_flags=_FakeManifestFlags(allow_backup=False, request_legacy_external_storage=False),
        detector_metrics={
            "permissions_profile": {
                "permission_profiles": {
                    "android.permission.RECEIVE_BOOT_COMPLETED": {
                        "is_flagged_normal": True,
                        "flagged_normal_class": "noteworthy_normal",
                    },
                    "android.permission.SYSTEM_ALERT_WINDOW": {
                        "is_runtime_dangerous": True,
                        "guard_strength": "weak",
                    },
                }
            }
        },
    )

    profile = permission_console_rendering.render_permission_postcard(
        "com.example.app",
        "Example",
        [("android.permission.CAMERA", "framework")],
        [],
        sdk={"target_sdk": 35},
        report=report,
        index=1,
        total=1,
        compact=True,
        silent=True,
    )

    detail = profile["score_detail"]
    assert detail["flagged_normal_count"] == 1
    assert detail["noteworthy_normal_count"] == 1
    assert detail["special_risk_normal_count"] == 0
    assert detail["weak_guard_count"] == 1
    assert detail["modernization_credit"] == 0.8
    from scytaledroid.StaticAnalysis.risk.permission import saturating_response

    assert detail["penalty_components"]["noteworthy_normal"] == pytest.approx(
        saturating_response(1, 0.06, 0.24)
    )
    assert detail["penalty_components"]["flagged_normal"] == pytest.approx(
        saturating_response(1, 0.06, 0.24)
    )
    assert detail["penalty_components"]["weak_guard"] == pytest.approx(
        saturating_response(1, 0.08, 0.50)
    )


def test_permission_profiles_and_metrics_prefer_manifest_extraction(monkeypatch):
    report = _ConsoleReport(
        manifest=_FakeManifest(target_sdk=35),
        manifest_flags=_FakeManifestFlags(allow_backup=False, request_legacy_external_storage=False),
        detector_metrics={},
    )
    report.permissions = _DeclaredPermissions(
        declared=["android.permission.CAMERA", "android.permission.RECORD_AUDIO"]
    )
    report.file_path = "/tmp/example.apk"
    report.exported_components = type("_Exported", (), {"total": lambda self: 0})()

    extracted_declared = [
        ("android.permission.CAMERA", "uses-permission"),
        ("android.permission.RECORD_AUDIO", "uses-permission"),
        ("android.permission.READ_CONTACTS", "uses-permission"),
        ("android.permission.ACCESS_FINE_LOCATION", "uses-permission"),
    ]

    def _fake_collect_permissions_and_sdk(_path):
        return extracted_declared, [], {"target": 35, "allow_backup": False, "legacy_external_storage": False}

    monkeypatch.setattr(
        permission_console_rendering,
        "collect_permissions_and_sdk",
        _fake_collect_permissions_and_sdk,
    )
    monkeypatch.setattr(
        analytics,
        "_perm_fetch_protections",
        lambda shorts, target_sdk=None, **_kwargs: {str(item): "dangerous" for item in shorts},
    )
    monkeypatch.setattr(
        metrics_writer,
        "_prot_map",
        lambda shorts, target_sdk=None, **_kwargs: {str(item): "dangerous" for item in shorts},
    )

    profile = analytics._build_permission_profile(report, type("_App", (), {"package_name": "com.example.app"})())
    bundle = metrics_writer.compute_metrics_bundle(report, {})

    assert profile["D"] == 4
    assert int(bundle.permission_detail["dangerous_count"]) == 4


def test_manifest_definition_details_are_not_lost_or_mixed_with_requests():
    class _Apk:
        def get_declared_permissions_details(self):
            return {
                "com.example.permission.SIGNATURE": {
                    "protectionLevel": "signature|privileged"
                }
            }

        def get_declared_permissions(self):
            return [
                "com.example.permission.SIGNATURE",
                "com.example.permission.NAME_ONLY",
            ]

        def get_permissions(self):
            raise AssertionError("permission requests are not definition evidence")

    assert _extract_defined_permissions(_Apk()) == [
        {"name": "com.example.permission.NAME_ONLY", "protection": None},
        {
            "name": "com.example.permission.SIGNATURE",
            "protection": "signature|privileged",
        },
    ]


def test_manifest_permission_fallback_preserves_valid_tokens_among_bad_entries():
    class _Apk:
        def get_android_manifest_axml(self):
            raise ValueError("manifest unavailable")

        def get_permissions(self):
            return [
                "android.permission.CAMERA",
                None,
                7,
                "",
                "android.permission.INTERNET",
                "android.permission.CAMERA",
            ]

    assert _extract_declared_permissions(_Apk()) == [
        ("android.permission.CAMERA", "uses-permission"),
        ("android.permission.INTERNET", "uses-permission"),
    ]


def test_empty_recorded_permissions_do_not_trigger_apk_reextract(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(permission_flow, "collect_permissions_and_sdk", lambda *_: pytest.fail("reextract"))
    report = SimpleNamespace(
        permissions=_DeclaredPermissions(declared=[]),
        manifest=SimpleNamespace(min_sdk=None, target_sdk=None),
        manifest_flags=SimpleNamespace(allow_backup=None, request_legacy_external_storage=None),
    )
    assert permission_flow._permission_inputs_for_artifact(report, "unused.apk") == ([], [], {})
    report.permissions.declared = ["synthetic.permission.TEST"]
    permissions, _definitions, sdk = permission_flow._permission_inputs_for_artifact(report, "unused.apk")
    assert permissions == [("synthetic.permission.TEST", "uses-permission")]
    assert sdk == {}


def test_missing_permission_section_uses_fallback_and_keeps_report_sdk(monkeypatch):
    from types import SimpleNamespace

    fallback = ([('synthetic.permission.NAME', 'uses-permission')], [], {"min": 20, "target": 30})
    monkeypatch.setattr(permission_flow, "collect_permissions_and_sdk", lambda _path: fallback)
    report = SimpleNamespace(permissions=None, manifest=SimpleNamespace(min_sdk=None, target_sdk=35))
    permissions, definitions, sdk = permission_flow._permission_inputs_for_artifact(report, "unused.apk")
    assert permissions == fallback[0]
    assert definitions == []
    assert sdk == {"min": 20, "target": 35}
