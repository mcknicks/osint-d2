"""`verify-bundle`: check a case bundle manifest against its exported files."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.markup import escape

from adapters.case_bundle import verify_case_bundle
from cli.app import app
from cli.shared import err_console, out_console


@app.command(name="verify-bundle", help="Verify a case bundle manifest against its exported files.")
def verify_bundle(
    manifest: Path = typer.Argument(
        ...,
        exists=True,
        dir_okay=False,
        readable=True,
        help="Path to the *_manifest.json file written by --export-bundle.",
    ),
) -> None:
    try:
        result = verify_case_bundle(manifest)
    except ValueError as exc:
        err_console.print(f"[status.error]Verification failed:[/status.error] {escape(str(exc))}")
        raise typer.Exit(code=1)

    if result["ok"]:
        out_console.print(
            f"[status.success]Bundle verified:[/status.success] "
            f"{result['checked_files']} file(s) match the manifest."
        )
        return

    out_console.print(f"[status.error]Bundle verification failed:[/status.error] {manifest}")
    for error in result["errors"]:
        out_console.print(f"  - {escape(error)}")
    raise typer.Exit(code=1)
