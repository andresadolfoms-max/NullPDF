"""Typer CLI entrypoint for NullPDF."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.table import Table

from nullpdf import __version__
from nullpdf.detectors import scan_pdf

app = typer.Typer(
    name="nullpdf",
    help="NullPDF — Censurador destructivo y verificable de PDFs (100% offline).",
    no_args_is_help=True,
)
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"NullPDF {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        Optional[bool],
        typer.Option("--version", "-V", callback=_version_callback, is_eager=True, help="Mostrar version."),
    ] = None,
) -> None:
    """CLI principal de NullPDF."""


@app.command()
def scan(
    input_pdf: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="PDF de entrada a analizar.")],
    output: Annotated[
        Optional[Path],
        typer.Option("--output", "-o", help="Ruta del plan.json exportado."),
    ] = None,
    rules: Annotated[
        Optional[list[str]],
        typer.Option("--rules", "-r", help="Paquete(s) de reglas YAML (nombre o ruta)."),
    ] = None,
    terms: Annotated[
        Optional[list[str]],
        typer.Option("--terms", "-t", help="Termino(s) literal(es) a detectar."),
    ] = None,
    regex: Annotated[
        Optional[list[str]],
        typer.Option("--regex", help="Expresion(es) regular(es) personalizada(s)."),
    ] = None,
    no_default_rules: Annotated[
        bool,
        typer.Option("--no-default-rules", help="No cargar las reglas YAML por defecto."),
    ] = False,
    plugin: Annotated[
        Optional[Path],
        typer.Option("--plugin", help="Ruta explicita a un plugin detector Python (desactivado por defecto)."),
    ] = None,
) -> None:
    """Escanea un PDF y exporta un plan JSON editable con coordenadas exactas."""
    plan = scan_pdf(
        input_pdf,
        rule_specs=rules,
        terms=terms,
        regexes=regex,
        include_defaults=not no_default_rules,
        plugin_path=plugin,
    )

    out_path = output or Path(f"{input_pdf.stem}.plan.json")
    out_path.write_text(plan.model_dump_json(indent=2), encoding="utf-8")

    table = Table(title=f"NullPDF scan: {input_pdf.name}")
    table.add_column("Pag.", justify="right")
    table.add_column("Regla")
    table.add_column("Origen")
    table.add_column("Texto")
    table.add_column("BBox (top-left pt)")
    for box in plan.boxes:
        bbox_str = ", ".join(f"{v:.1f}" for v in box.bbox)
        table.add_row(str(box.page), box.rule, box.source, box.text, f"({bbox_str})")
    console.print(table)
    console.print(
        f"[green]Plan guardado en:[/green] {out_path} "
        f"({len(plan.boxes)} cajas, {len(plan.metadata_findings)} hallazgos en metadatos)"
    )
