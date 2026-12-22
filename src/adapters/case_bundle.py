"""Self-contained case bundle export with integrity manifest.

A bundle keeps the structured report, evidence ledger, and tool-call trace
together in one case folder. The manifest records SHA-256 digests for the
exported files so an analyst can verify that the evidence snapshot did not
change after export.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from adapters.evidence_ledger import build_evidence_ledger, sha256_text, utc_now_iso
from adapters.json_exporter import export_person_json
from core.domain.models import PersonEntity

CASE_BUNDLE_SCHEMA = "osint-d2.case-bundle.v1"


def _safe_name(value: str) -> str:
    if not value or value in {".", ".."} or Path(value).name != value or "/" in value or "\\" in value:
        raise ValueError("safe_name must be a plain file stem without path separators.")
    return value


def _ensure_not_symlink(path: Path) -> None:
    if path.is_symlink():
        raise OSError(f"Refusing to write through a symlink: {path}")


def _write_text(path: Path, content: str) -> None:
    _ensure_not_symlink(path)
    path.write_text(content, encoding="utf-8")


def _file_entry(path: Path) -> dict[str, Any]:
    data = path.read_bytes()
    return {
        "name": path.name,
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def _trace_record(sequence: int, step: Any) -> dict[str, Any]:
    tool_name = getattr(step, "tool_name", None)
    tool_args = getattr(step, "tool_args", {})
    raw_result = getattr(step, "tool_result", None)
    result = raw_result if isinstance(raw_result, str) else ""
    return {
        "sequence": sequence,
        "step_number": getattr(step, "step_number", sequence),
        "tool_name": tool_name,
        "tool_args": tool_args if isinstance(tool_args, dict) else {},
        "result_chars": len(result),
        "result_sha256": sha256_text(result) if raw_result is not None else None,
        "result": raw_result if isinstance(raw_result, str) else None,
    }


def export_case_bundle(
    *,
    person: PersonEntity,
    output_dir: Path | str,
    safe_name: str,
    steps: Sequence[Any] | None = None,
    generated_at: datetime | None = None,
) -> dict[str, Any]:
    """Write report, evidence ledger, trace, and manifest into a case folder.

    The bundle is intentionally deterministic apart from timestamps: the same
    person data and step list produce the same file digests when a timestamp is
    supplied. The manifest hashes the report, ledger, and trace files only; it
    does not hash itself.
    """
    stem = _safe_name(safe_name)
    directory = Path(output_dir)
    _ensure_not_symlink(directory)
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    _ensure_not_symlink(directory)

    created_at = (
        generated_at.astimezone(timezone.utc).isoformat()
        if generated_at is not None
        else utc_now_iso()
    )

    report_path = directory / f"{stem}.json"
    _ensure_not_symlink(report_path)
    export_person_json(person=person, output_path=report_path)

    ledger = build_evidence_ledger(person, generated_at=created_at)
    evidence_path = directory / f"{stem}_evidence.json"
    _write_text(
        evidence_path,
        json.dumps(ledger, ensure_ascii=False, indent=2, sort_keys=True, default=str) + "\n",
    )

    traced_steps = [
        step for step in (steps or [])
        if getattr(step, "tool_name", None)
    ]
    trace_path = directory / f"{stem}_trace.jsonl"
    trace_lines = [
        json.dumps(_trace_record(index, step), ensure_ascii=False, sort_keys=True, default=str)
        for index, step in enumerate(traced_steps, start=1)
    ]
    _write_text(trace_path, "".join(line + "\n" for line in trace_lines))

    files = [
        _file_entry(report_path),
        _file_entry(evidence_path),
        _file_entry(trace_path),
    ]
    manifest = {
        "schema": CASE_BUNDLE_SCHEMA,
        "generated_at": created_at,
        "target": person.target,
        "files": files,
        "summary": {
            "profiles_total": ledger["summary"]["profiles_total"],
            "review_required": ledger["summary"]["review_required"],
            "lookup_limited": ledger["summary"]["lookup_limited"],
            "trace_steps": len(traced_steps),
        },
        "limitations": [
            "Manifest hashes cover the exported files; they do not independently verify remote sources.",
            "Trace records include tool calls and results retained by the agent, not hidden model reasoning or remote request logs.",
            "Evidence snapshot hashes cover exported records, not original page bytes.",
        ],
    }
    manifest_path = directory / f"{stem}_manifest.json"
    _write_text(
        manifest_path,
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True, default=str) + "\n",
    )

    return {
        "directory": str(directory),
        "manifest_path": str(manifest_path),
        "files": [entry["name"] for entry in files],
        "summary": manifest["summary"],
    }


def verify_case_bundle(manifest_path: Path | str) -> dict[str, Any]:
    """Verify the files referenced by a case bundle manifest."""
    path = Path(manifest_path)
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read case bundle manifest: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema") != CASE_BUNDLE_SCHEMA:
        raise ValueError("Not an OSINT-D2 case bundle manifest.")
    files = manifest.get("files")
    if not isinstance(files, list) or not files:
        raise ValueError("Case bundle manifest has no files to verify.")

    errors: list[str] = []
    directory = path.parent
    for entry in files:
        if not isinstance(entry, dict):
            errors.append("Invalid file entry in manifest.")
            continue
        name = entry.get("name")
        try:
            safe = _safe_name(name) if isinstance(name, str) else _safe_name("")
        except ValueError:
            errors.append(f"Unsafe file name in manifest: {name!r}")
            continue
        target = directory / safe
        if not target.is_file():
            errors.append(f"Missing file: {safe}")
            continue
        data = target.read_bytes()
        if len(data) != entry.get("bytes"):
            errors.append(f"Size mismatch: {safe}")
        if hashlib.sha256(data).hexdigest() != entry.get("sha256"):
            errors.append(f"SHA-256 mismatch: {safe}")

    return {
        "ok": not errors,
        "manifest_path": str(path),
        "checked_files": len(files),
        "errors": errors,
    }
