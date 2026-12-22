"""Case bundle export, manifest integrity, privacy cleanup, and CLI flags."""

from __future__ import annotations

import hashlib
import io
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from rich.console import Console
from typer.main import get_command

from adapters.case_bundle import CASE_BUNDLE_SCHEMA, export_case_bundle, verify_case_bundle
from adapters.report_store import find_reports
from cli.main import app
from cli.output import handle_exports
from core.config import AppSettings
from core.domain.language import Language
from core.domain.models import AnalysisReport, PersonEntity, SocialProfile
from core.services.agent_engine import AgentStep

AT = datetime(2026, 12, 22, 1, 2, 3, tzinfo=timezone.utc)


def _person() -> PersonEntity:
    return PersonEntity(
        target="demo",
        profiles=[
            SocialProfile(
                url="https://github.com/demo",
                username="demo",
                network_name="github",
                exists=True,
                bio="Demo bio",
                metadata={"identity_status": "anchored", "fetched_at": "2026-12-21T10:00:00+00:00"},
            ),
            SocialProfile(
                url="https://example.com/demo",
                username="demo",
                network_name="example",
                exists=True,
                metadata={"identity_status": "unconfirmed"},
            ),
        ],
        analysis=AnalysisReport(
            summary="Summary",
            highlights=["One finding"],
            confidence=0.5,
            model="test",
            generated_at=AT,
        ),
    )


def _steps() -> list[AgentStep]:
    return [
        AgentStep(
            step_number=1,
            tool_name="scan_username",
            tool_args={"username": "demo"},
            tool_result='{"target": "demo", "profiles": []}',
        ),
        AgentStep(step_number=2, reasoning="Interim note with no tool call"),
        AgentStep(
            step_number=3,
            tool_name="generate_report",
            tool_args={"summary": "Summary"},
            tool_result='{"status": "report_generated"}',
        ),
    ]


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_case_bundle_writes_verifiable_manifest_and_trace(tmp_path: Path) -> None:
    out = tmp_path / "case"
    result = export_case_bundle(
        person=_person(),
        output_dir=out,
        safe_name="demo",
        steps=_steps(),
        generated_at=AT,
    )

    report = out / "demo.json"
    evidence = out / "demo_evidence.json"
    trace = out / "demo_trace.jsonl"
    manifest_path = out / "demo_manifest.json"
    assert all(path.is_file() for path in (report, evidence, trace, manifest_path))

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["schema"] == CASE_BUNDLE_SCHEMA
    assert manifest["generated_at"] == AT.isoformat()
    assert manifest["target"] == "demo"
    assert manifest["summary"] == {
        "profiles_total": 2,
        "review_required": 1,
        "lookup_limited": 0,
        "trace_steps": 2,
    }
    by_name = {entry["name"]: entry for entry in manifest["files"]}
    assert set(by_name) == {"demo.json", "demo_evidence.json", "demo_trace.jsonl"}
    for name, entry in by_name.items():
        path = out / name
        assert entry["bytes"] == path.stat().st_size
        assert entry["sha256"] == _digest(path)

    trace_lines = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
    assert [line["tool_name"] for line in trace_lines] == ["scan_username", "generate_report"]
    assert trace_lines[0]["sequence"] == 1
    assert trace_lines[0]["tool_args"] == {"username": "demo"}
    assert trace_lines[0]["result_sha256"] == hashlib.sha256(
        trace_lines[0]["result"].encode("utf-8")
    ).hexdigest()
    assert trace_lines[1]["sequence"] == 2

    ledger = json.loads(evidence.read_text(encoding="utf-8"))
    assert ledger["summary"]["review_required"] == 1
    assert len(ledger["records"]) == 2

    assert result["summary"] == manifest["summary"]
    assert result["manifest_path"] == str(manifest_path)
    assert result["files"] == ["demo.json", "demo_evidence.json", "demo_trace.jsonl"]


def test_verify_case_bundle_detects_tampering(tmp_path: Path) -> None:
    out = tmp_path / "case"
    export_case_bundle(person=_person(), output_dir=out, safe_name="demo", steps=_steps(), generated_at=AT)
    manifest_path = out / "demo_manifest.json"

    result = verify_case_bundle(manifest_path)
    assert result["ok"] is True
    assert result["checked_files"] == 3

    trace = out / "demo_trace.jsonl"
    trace.write_text(trace.read_text(encoding="utf-8") + "tampered\n", encoding="utf-8")
    tampered = verify_case_bundle(manifest_path)
    assert tampered["ok"] is False
    assert any("SHA-256 mismatch" in error for error in tampered["errors"])

    (out / "demo_evidence.json").unlink()
    missing = verify_case_bundle(manifest_path)
    assert any("Missing file" in error for error in missing["errors"])

    with pytest.raises(ValueError):
        verify_case_bundle(tmp_path / "missing.json")
    bogus = tmp_path / "bogus.json"
    bogus.write_text('{"schema": "other"}', encoding="utf-8")
    with pytest.raises(ValueError):
        verify_case_bundle(bogus)


def test_case_bundle_is_reproducible_with_fixed_timestamp(tmp_path: Path) -> None:
    first = export_case_bundle(
        person=_person(), output_dir=tmp_path / "first", safe_name="demo", steps=_steps(), generated_at=AT,
    )
    second = export_case_bundle(
        person=_person(), output_dir=tmp_path / "second", safe_name="demo", steps=_steps(), generated_at=AT,
    )
    assert (tmp_path / "first" / "demo_manifest.json").read_bytes() == (
        tmp_path / "second" / "demo_manifest.json"
    ).read_bytes()
    assert first["files"] == second["files"]


def test_case_bundle_refuses_path_traversal_and_symlinks(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        export_case_bundle(person=_person(), output_dir=tmp_path / "x", safe_name="../escape")

    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(OSError):
        export_case_bundle(person=_person(), output_dir=link, safe_name="demo")


def test_handle_exports_writes_bundle_review_queue_and_cleanup_artifacts(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    stream = io.StringIO()
    console = Console(file=stream, force_terminal=False, width=200)
    handle_exports(
        person=_person(),
        console=console,
        export_pdf=False,
        export_json=False,
        export_bundle=True,
        agent_steps=_steps(),
        language=Language.ENGLISH,
    )
    exported = find_reports(reports_dir=tmp_path / "reports", target="demo")
    names = {path.name for path in exported}
    assert len(exported) == 4
    assert any(name.endswith("_manifest.json") for name in names)
    assert any(name.endswith("_evidence.json") for name in names)
    assert any(name.endswith("_trace.jsonl") for name in names)
    output = stream.getvalue()
    assert "Case bundle generated" in output
    assert "Attribution review queued" in output


def test_export_bundle_flag_is_available_on_case_commands() -> None:
    commands = get_command(app).commands
    for command in ("agent", "scan", "scan-email", "hunt"):
        options = [option for param in commands[command].params for option in param.opts]
        assert "--export-bundle" in options, command


@pytest.mark.asyncio
async def test_agent_async_passes_steps_to_case_bundle(tmp_path: Path, monkeypatch) -> None:
    from cli.commands.agent import agent_async
    from core.services import agent_engine
    from core.services.agent_engine import AgentResult

    monkeypatch.chdir(tmp_path)
    settings = AppSettings(_env_file=None, ai_api_key="k")
    person = _person()
    steps = _steps()

    class FakeEngine:
        def __init__(self, **_kwargs):
            pass

        async def run(self, *_args, **_kwargs):
            return AgentResult(person=person, steps=steps, total_steps=2, finished_naturally=True)

    monkeypatch.setattr(agent_engine, "AgentEngine", FakeEngine)
    await agent_async(
        settings=settings,
        objective="demo",
        max_steps=3,
        language=Language.ENGLISH,
        breach_check=False,
        export_json=False,
        export_pdf=False,
        export_bundle=True,
        trust_anchors=[],
    )

    manifests = list((tmp_path / "reports" / "osint-d2").glob("*/demo_manifest.json"))
    assert len(manifests) == 1
    manifest = json.loads(manifests[0].read_text(encoding="utf-8"))
    assert manifest["summary"]["trace_steps"] == 2
    trace = manifests[0].with_name("demo_trace.jsonl")
    lines = [json.loads(line) for line in trace.read_text(encoding="utf-8").splitlines()]
    assert [line["tool_name"] for line in lines] == ["scan_username", "generate_report"]


def test_verify_bundle_cli_reports_success_and_tampering(tmp_path: Path) -> None:
    from typer.testing import CliRunner

    out = tmp_path / "case"
    export_case_bundle(person=_person(), output_dir=out, safe_name="demo", generated_at=AT)
    manifest_path = out / "demo_manifest.json"
    runner = CliRunner()
    ok = runner.invoke(app, ["verify-bundle", str(manifest_path)])
    assert ok.exit_code == 0, ok.output
    assert "Bundle verified" in ok.output

    (out / "demo.json").write_text("{}", encoding="utf-8")
    bad = runner.invoke(app, ["verify-bundle", str(manifest_path)])
    assert bad.exit_code == 1
    assert "verification failed" in bad.output.lower()
