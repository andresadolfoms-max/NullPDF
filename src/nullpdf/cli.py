"""Typer CLI entrypoint for NullPDF."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.table import Table

from nullpdf import EncryptedPDFError, __version__
from nullpdf.detectors import scan_pdf
from nullpdf.models import Plan, RedactionStyle
from nullpdf.redactor import apply_redactions
from nullpdf.rules_engine import discover_all_rule_packs, get_exe_rules_dir, get_user_rules_dir
from nullpdf.ui_server import run_ui_server
from nullpdf.verifier import verify_pdf

app = typer.Typer(
    name="nullpdf",
    help="NullPDF — Censurador destructivo y verificable de PDFs (100% offline).",
    invoke_without_command=True,
)
rules_app = typer.Typer(
    help="Inspeccionar paquetes de reglas YAML integrados y de usuario.",
    no_args_is_help=True,
)
app.add_typer(rules_app, name="rules")
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"NullPDF {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: Annotated[
        Optional[bool],
        typer.Option("--version", "-V", callback=_version_callback, is_eager=True, help="Mostrar version."),
    ] = None,
) -> None:
    """CLI principal de NullPDF (sin argumentos abre la interfaz local en modo selector)."""
    if ctx.invoked_subcommand is None:
        try:
            run_ui_server(input_pdf=None, open_browser=True)
        except KeyboardInterrupt:
            console.print("\n[dim]Servidor UI cerrado correctamente.[/dim]")


@app.command()
def scan(
    input_pdf: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="PDF de entrada a analizar.")],
    output: Annotated[
        Optional[Path],
        typer.Option("--output", "-o", help="Ruta del plan.json exportado."),
    ] = None,
    rules: Annotated[
        Optional[list[str]],
        typer.Option("--rules", "-r", help="Paquete(s) de reglas YAML adicionales (se combinan con global_pii)."),
    ] = None,
    terms: Annotated[
        Optional[list[str]],
        typer.Option("--terms", "-t", help="Termino(s) literal(es) a detectar."),
    ] = None,
    terms_file: Annotated[
        Optional[list[Path]],
        typer.Option(
            "--terms-file",
            exists=True,
            dir_okay=False,
            help="Archivo(s) .txt con una palabra/frase por linea (# para comentarios).",
        ),
    ] = None,
    regex: Annotated[
        Optional[list[str]],
        typer.Option("--regex", help="Expresion(es) regular(es) personalizada(s)."),
    ] = None,
    no_default_rules: Annotated[
        bool,
        typer.Option("--no-default-rules", help="Desactivar reglas globales por defecto (global_pii.yaml)."),
    ] = False,
    manual: Annotated[
        bool,
        typer.Option("--manual", help="Modo 100% manual sin reglas automaticas (alias de --no-default-rules)."),
    ] = False,
    plugin: Annotated[
        Optional[Path],
        typer.Option("--plugin", help="Ruta explicita a un plugin detector Python (desactivado por defecto)."),
    ] = None,
) -> None:
    """Escanea un PDF y exporta un plan JSON editable con coordenadas exactas."""
    try:
        plan = scan_pdf(
            input_pdf,
            rule_specs=rules,
            terms=terms,
            terms_files=terms_file,
            regexes=regex,
            include_defaults=not (no_default_rules or manual),
            plugin_path=plugin,
        )
    except EncryptedPDFError as exc:
        console.print(f"[red]Error:[/red] {rich_escape(str(exc))}")
        raise typer.Exit(code=1)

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
    if plan.annotation_warnings:
        console.print(
            f"[yellow]Advertencia:[/yellow] {len(plan.annotation_warnings)} anotación(es)/enlace(s) "
            "detectados (se purgarán por defecto salvo --keep-links):"
        )
        for warn in plan.annotation_warnings:
            console.print(f"  - {rich_escape(warn)}")
    console.print(
        f"[green]Plan guardado en:[/green] {out_path} "
        f"({len(plan.boxes)} cajas, {len(plan.metadata_findings)} hallazgos en metadatos)"
    )


@app.command()
def apply(
    input_pdf: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="PDF original (nunca se modifica).")],
    output: Annotated[Path, typer.Option("--output", "-o", help="PDF censurado de salida.")],
    plan_file: Annotated[
        Optional[Path],
        typer.Option("--plan", "-p", exists=True, dir_okay=False, help="Plan JSON generado por `nullpdf scan`."),
    ] = None,
    rules: Annotated[
        Optional[list[str]],
        typer.Option("--rules", "-r", help="Paquete(s) de reglas YAML adicionales (se combinan con global_pii)."),
    ] = None,
    terms: Annotated[
        Optional[list[str]],
        typer.Option("--terms", "-t", help="Termino(s) literal(es) a censurar."),
    ] = None,
    terms_file: Annotated[
        Optional[list[Path]],
        typer.Option(
            "--terms-file",
            exists=True,
            dir_okay=False,
            help="Archivo(s) .txt con una palabra/frase por linea (# para comentarios).",
        ),
    ] = None,
    regex: Annotated[
        Optional[list[str]],
        typer.Option("--regex", help="Expresion(es) regular(es) personalizada(s)."),
    ] = None,
    no_default_rules: Annotated[
        bool,
        typer.Option("--no-default-rules", help="Desactivar reglas globales por defecto (global_pii.yaml)."),
    ] = False,
    manual: Annotated[
        bool,
        typer.Option("--manual", help="Modo 100% manual sin reglas automaticas (alias de --no-default-rules)."),
    ] = False,
    style: Annotated[
        RedactionStyle,
        typer.Option("--style", help="Estilo visual: black o ink-saver."),
    ] = "black",
    dpi: Annotated[
        int,
        typer.Option("--dpi", min=72, max=600, help="Resolucion de rasterizacion para paginas censuradas."),
    ] = 250,
    padding: Annotated[
        float,
        typer.Option("--padding", min=0.0, help="Padding de seguridad en puntos PDF."),
    ] = 2.5,
    attest: Annotated[
        bool,
        typer.Option("--attest", help="Inyectar sello XMP NullPDF (desactivado por defecto por privacidad)."),
    ] = False,
    receipt: Annotated[
        Optional[Path],
        typer.Option("--receipt", help="Guardar recibo forense JSON con SHA-256."),
    ] = None,
    sign_key: Annotated[
        Optional[Path],
        typer.Option("--sign-key", exists=True, dir_okay=False, help="Clave privada Ed25519 (PEM) para firmar el recibo."),
    ] = None,
    plugin: Annotated[
        Optional[Path],
        typer.Option("--plugin", help="Ruta explicita a un plugin detector Python (desactivado por defecto)."),
    ] = None,
    keep_links: Annotated[
        bool,
        typer.Option("--keep-links", help="Conservar enlaces /Link seguros en paginas no censuradas."),
    ] = False,
    rasterize_all: Annotated[
        bool,
        typer.Option("--rasterize-all", help="Rasterizar todas las paginas (elimina subsets /ToUnicode compartidos)."),
    ] = False,
    paranoid: Annotated[
        bool,
        typer.Option("--paranoid", help="Activa --rasterize-all + jitter aleatorio de ancho y normalizacion de /Link."),
    ] = False,
) -> None:
    """Aplica censura destructiva selectiva, purga estructural y verificacion forense."""
    if input_pdf.resolve() == output.resolve():
        console.print("[red]Error:[/red] No se permite modificar el PDF original in-place.")
        raise typer.Exit(code=1)

    loaded_plan: Plan | None = None
    if plan_file is not None:
        loaded_plan = Plan.model_validate_json(plan_file.read_text(encoding="utf-8"))

    try:
        result = apply_redactions(
            input_pdf,
            output,
            plan=loaded_plan,
            rule_specs=rules,
            terms=terms,
            terms_files=terms_file,
            regexes=regex,
            include_defaults=not (no_default_rules or manual),
            plugin_path=plugin,
            style=style,
            dpi=dpi,
            padding_pt=padding,
            attest=attest,
            receipt_path=receipt,
            sign_key_path=sign_key,
            keep_links=keep_links,
            rasterize_all=rasterize_all,
            paranoid=paranoid,
        )
    except EncryptedPDFError as exc:
        console.print(f"[red]Error:[/red] {rich_escape(str(exc))}")
        raise typer.Exit(code=1)

    console.print(
        f"[bold]Salida:[/bold] {result.output_path} | "
        f"Paginas censuradas: {result.redacted_pages or 'ninguna'} | "
        f"Paginas vectoriales intactas: {result.preserved_pages or 'ninguna'}"
    )
    console.print(f"[dim]SHA-256 original:[/dim] {result.input_sha256}")
    console.print(f"[dim]SHA-256 salida:  [/dim] {result.output_sha256}")
    if result.receipt_path:
        signed_label = " (firmado Ed25519)" if (result.receipt and result.receipt.signature) else ""
        console.print(f"[green]Recibo guardado en:[/green] {result.receipt_path}{signed_label}")

    if not result.verification.passed:
        console.print("[red]VERIFICACION FALLIDA: se detectaron posibles fugas.[/red]")
        for leak in result.verification.leaks:
            console.print(
                f"  - {rich_escape(f'[{leak.layer}] {leak.location}: {leak.term!r} ({leak.detail})')}"
            )
        raise typer.Exit(code=1)

    console.print("[green]VERIFICACION OK: 0 fugas detectadas en 3 capas forenses.[/green]")


@app.command()
def verify(
    pdf_path: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="PDF censurado a auditar.")],
    terms: Annotated[
        Optional[list[str]],
        typer.Option("--terms", "-t", help="Termino(s) prohibido(s) a buscar."),
    ] = None,
    regex: Annotated[
        Optional[list[str]],
        typer.Option("--regex", help="Expresion(es) regular(es) prohibida(s)."),
    ] = None,
    plan_file: Annotated[
        Optional[Path],
        typer.Option("--plan", "-p", exists=True, dir_okay=False, help="Plan JSON cuyos textos no deben aparecer."),
    ] = None,
    rules: Annotated[
        Optional[list[str]],
        typer.Option("--rules", "-r", help="Paquete(s) de reglas YAML a auditar."),
    ] = None,
    receipt: Annotated[
        Optional[Path],
        typer.Option("--receipt", exists=True, dir_okay=False, help="Recibo forense JSON a validar."),
    ] = None,
    pubkey: Annotated[
        Optional[Path],
        typer.Option("--pubkey", exists=True, dir_okay=False, help="Clave publica Ed25519 (PEM) para validar firma."),
    ] = None,
) -> None:
    """Audita un PDF censurado en 3 capas (texto, estructura y streams crudos)."""
    loaded_plan: Plan | None = None
    if plan_file is not None:
        loaded_plan = Plan.model_validate_json(plan_file.read_text(encoding="utf-8"))

    try:
        report = verify_pdf(
            pdf_path,
            terms=terms,
            regexes=regex,
            plan=loaded_plan,
            rule_specs=rules,
            receipt_path=receipt,
            pubkey_path=pubkey,
        )
    except EncryptedPDFError as exc:
        console.print(f"[red]Error:[/red] {rich_escape(str(exc))}")
        raise typer.Exit(code=1)

    if report.receipt_checked:
        hash_status = "[green]VALIDO[/green]" if report.receipt_hash_valid else "[red]INVALIDO[/red]"
        console.print(f"Hash SHA-256 del recibo: {hash_status}")
    if report.signature_checked:
        sig_status = "[green]VALIDA[/green]" if report.signature_valid else "[red]INVALIDA[/red]"
        console.print(f"Firma Ed25519: {sig_status}")

    if report.leaks:
        console.print(f"[red]FUGAS DETECTADAS ({len(report.leaks)}):[/red]")
        for leak in report.leaks:
            console.print(
                f"  - {rich_escape(f'[{leak.layer}] {leak.location}: {leak.term!r} — {leak.detail}')}"
            )

    if not report.passed:
        raise typer.Exit(code=1)

    console.print("[green]AUDITORIA APROBADA: 0 fugas detectadas.[/green]")


@app.command()
def ui(
    input_pdf: Annotated[
        Optional[Path],
        typer.Argument(
            exists=True,
            dir_okay=False,
            help="PDF de entrada opcional (si se omite, abre el selector drag-and-drop).",
        ),
    ] = None,
    output: Annotated[
        Optional[Path],
        typer.Option("--output", "-o", help="Ruta opcional para guardar directamente el PDF censurado."),
    ] = None,
    rules: Annotated[
        Optional[list[str]],
        typer.Option("--rules", "-r", help="Paquete(s) de reglas YAML adicionales (se combinan con global_pii)."),
    ] = None,
    terms: Annotated[
        Optional[list[str]],
        typer.Option("--terms", "-t", help="Termino(s) literal(es) a detectar."),
    ] = None,
    terms_file: Annotated[
        Optional[list[Path]],
        typer.Option(
            "--terms-file",
            exists=True,
            dir_okay=False,
            help="Archivo(s) .txt con una palabra/frase por linea (# para comentarios).",
        ),
    ] = None,
    regex: Annotated[
        Optional[list[str]],
        typer.Option("--regex", help="Expresion(es) regular(es) personalizada(s)."),
    ] = None,
    no_default_rules: Annotated[
        bool,
        typer.Option("--no-default-rules", help="Desactivar reglas globales por defecto (global_pii.yaml)."),
    ] = False,
    manual: Annotated[
        bool,
        typer.Option("--manual", help="Abrir en modo 100% manual sin cajas automaticas (alias de --no-default-rules)."),
    ] = False,
    plugin: Annotated[
        Optional[Path],
        typer.Option("--plugin", help="Ruta explicita a un plugin detector Python (desactivado por defecto)."),
    ] = None,
    port: Annotated[
        int,
        typer.Option("--port", min=0, max=65535, help="Puerto local en 127.0.0.1 (0 = efimero)."),
    ] = 0,
    no_browser: Annotated[
        bool,
        typer.Option("--no-browser", help="No abrir automaticamente el navegador local."),
    ] = False,
    keep_links: Annotated[
        bool,
        typer.Option("--keep-links", help="Conservar enlaces /Link seguros en paginas no censuradas."),
    ] = False,
    rasterize_all: Annotated[
        bool,
        typer.Option("--rasterize-all", help="Rasterizar todas las paginas por defecto."),
    ] = False,
    paranoid: Annotated[
        bool,
        typer.Option("--paranoid", help="Activar modo paranoico por defecto."),
    ] = False,
) -> None:
    """Abre el selector visual local (127.0.0.1) para revisar cajas y dibujar censuras manuales."""
    if input_pdf is not None and output is not None and input_pdf.resolve() == output.resolve():
        console.print("[red]Error:[/red] No se permite modificar el PDF original in-place.")
        raise typer.Exit(code=1)

    try:
        run_ui_server(
            input_pdf,
            output_pdf=output if input_pdf is not None else None,
            rule_specs=rules,
            terms=terms,
            terms_files=terms_file,
            regexes=regex,
            include_defaults=not (no_default_rules or manual),
            plugin_path=plugin,
            port=port,
            open_browser=not no_browser,
            keep_links=keep_links,
            rasterize_all=rasterize_all,
            paranoid=paranoid,
        )
    except EncryptedPDFError as exc:
        console.print(f"[red]Error:[/red] {rich_escape(str(exc))}")
        raise typer.Exit(code=1)
    except KeyboardInterrupt:
        console.print("\n[dim]Servidor UI cerrado correctamente.[/dim]")


@rules_app.command("list")
def rules_list() -> None:
    """Lista todos los paquetes de reglas YAML integrados y de usuario."""
    packs = discover_all_rule_packs(include_templates=True)
    table = Table(title="Paquetes de reglas disponibles (NullPDF)")
    table.add_column("Pack", style="bold")
    table.add_column("Origen")
    table.add_column("Reglas", justify="right")
    table.add_column("Descripcion")
    table.add_column("Ubicacion")

    for p in packs:
        badge = p.name
        if p.is_base:
            badge = f"{p.name} (base)"
        elif p.is_template:
            badge = f"{p.name} (plantilla)"
        table.add_row(badge, p.origin, str(p.rule_count), p.description, str(p.path))

    console.print(table)
    console.print(f"[dim]Carpeta de reglas de usuario:[/dim] {get_user_rules_dir()}")
    exe_dir = get_exe_rules_dir()
    if exe_dir is not None:
        console.print(f"[dim]Carpeta junto al ejecutable:[/dim] {exe_dir}")
