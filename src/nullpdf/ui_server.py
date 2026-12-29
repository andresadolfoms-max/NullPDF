"""Strictly local FastAPI server (127.0.0.1 ephemeral port) for visual hybrid redaction."""

from __future__ import annotations

import io
import secrets
import socket
import tempfile
import threading
import webbrowser
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from nullpdf import __version__, get_resource_path
from nullpdf.detectors import scan_pdf
from nullpdf.models import Plan, RedactionBox, RedactionStyle
from nullpdf.redactor import apply_redactions, render_page_image
from nullpdf.rules_engine import (
    BASE_RULE_PACK,
    list_bundled_rule_files,
    load_rule_file,
    resolve_rule_spec,
)

_CSP_HEADER = (
    "default-src 'self'; "
    "img-src 'self' data: blob:; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'"
)


class UIApplyRequest(BaseModel):
    """Payload sent from the local browser UI to execute `apply` + `verify`."""

    boxes: list[RedactionBox] = Field(default_factory=list)
    style: RedactionStyle = "black"
    attest: bool = False
    dpi: int = Field(default=250, ge=72, le=600)
    padding_pt: float = Field(default=2.5, ge=0.0, le=20.0)


class UIRescanRequest(BaseModel):
    """Payload to re-run detection with toggled rule packs while preserving manual boxes."""

    enabled_packs: list[str] = Field(default_factory=list)


def _discover_available_packs(
    rule_specs: list[str] | None,
    active_pack_names: list[str],
) -> tuple[list[dict[str, Any]], dict[str, Path]]:
    """Build ordered list of bundled + user-supplied YAML packs and a name->path map."""
    seen_paths: set[Path] = set()
    packs: list[dict[str, Any]] = []
    path_map: dict[str, Path] = {}
    active_set = set(active_pack_names)

    def _register(path: Path) -> None:
        resolved = path.resolve()
        if resolved in seen_paths:
            return
        seen_paths.add(resolved)
        try:
            name, rules = load_rule_file(resolved)
            rule_count = len(rules)
        except Exception:
            name = resolved.stem
            rule_count = 0
        key = name
        path_map[key] = resolved
        packs.append(
            {
                "id": key,
                "name": name,
                "filename": resolved.name,
                "rule_count": rule_count,
                "enabled": name in active_set,
                "is_base": name == BASE_RULE_PACK,
            }
        )

    for p in list_bundled_rule_files():
        _register(p)
    for spec in rule_specs or []:
        _register(resolve_rule_spec(spec))

    return packs, path_map


def create_ui_app(
    input_pdf: Path,
    *,
    output_pdf: Path | None = None,
    rule_specs: list[str] | None = None,
    terms: list[str] | None = None,
    regexes: list[str] | None = None,
    include_defaults: bool = True,
    plugin_path: Path | None = None,
    preview_dpi: int = 150,
) -> FastAPI:
    """Create the local-only FastAPI app for inspecting and redacting `input_pdf`."""
    input_pdf = Path(input_pdf).resolve()
    if not input_pdf.exists():
        raise FileNotFoundError(f"Input PDF not found: {input_pdf}")
    if output_pdf is not None and Path(output_pdf).resolve() == input_pdf:
        raise ValueError("Refusing to overwrite input PDF in-place.")

    initial_plan: Plan = scan_pdf(
        input_pdf,
        rule_specs=rule_specs,
        terms=terms,
        regexes=regexes,
        include_defaults=include_defaults,
        plugin_path=plugin_path,
    )

    session_token = secrets.token_urlsafe(24)
    page_cache: dict[int, bytes] = {}
    downloads: dict[str, tuple[str, bytes]] = {}
    cache_lock = threading.Lock()
    current_plan_state: dict[str, Any] = {
        "rules_applied": list(initial_plan.rules_applied),
        "metadata_findings": list(initial_plan.metadata_findings),
    }
    available_packs, pack_path_map = _discover_available_packs(
        rule_specs, initial_plan.rules_applied
    )

    html_path = get_resource_path("assets/ui.html")
    if not html_path.exists():
        raise FileNotFoundError(f"UI asset not found: {html_path}")
    raw_html = html_path.read_text(encoding="utf-8")

    app = FastAPI(title="NullPDF Local UI", docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = _CSP_HEADER
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        rendered = raw_html.replace("__NULLPDF_SESSION_TOKEN__", session_token)
        return HTMLResponse(content=rendered)

    @app.get("/api/info")
    def get_info() -> dict[str, Any]:
        default_out = (
            Path(output_pdf).name
            if output_pdf is not None
            else f"{input_pdf.stem}.redacted.pdf"
        )
        return {
            "version": __version__,
            "filename": input_pdf.name,
            "output_name": default_out,
            "save_to_disk": output_pdf is not None,
            "page_count": len(initial_plan.pages),
            "pages": [p.model_dump() for p in initial_plan.pages],
            "rules_applied": current_plan_state["rules_applied"],
            "available_packs": available_packs,
            "terms": list(terms or []),
            "metadata_findings": current_plan_state["metadata_findings"],
            "boxes": [b.model_dump() for b in initial_plan.boxes],
        }

    @app.post("/api/rescan")
    def rescan_from_ui(
        payload: UIRescanRequest,
        x_nullpdf_token: str | None = Header(default=None),
    ) -> JSONResponse:
        if not x_nullpdf_token or not secrets.compare_digest(x_nullpdf_token, session_token):
            raise HTTPException(status_code=403, detail="Token de sesion invalido o faltante")

        selected_specs: list[str] = []
        for pack_id in payload.enabled_packs:
            p = pack_path_map.get(pack_id)
            if p is None:
                raise HTTPException(status_code=400, detail=f"Pack de reglas desconocido: {pack_id}")
            selected_specs.append(str(p))

        rescanned = scan_pdf(
            input_pdf,
            rule_specs=selected_specs,
            terms=terms,
            regexes=regexes,
            include_defaults=False,
            plugin_path=plugin_path,
        )
        with cache_lock:
            current_plan_state["rules_applied"] = list(rescanned.rules_applied)
            current_plan_state["metadata_findings"] = list(rescanned.metadata_findings)
            selected_set = set(payload.enabled_packs)
            for item in available_packs:
                item["enabled"] = item["id"] in selected_set

        return JSONResponse(
            {
                "rules_applied": rescanned.rules_applied,
                "metadata_findings": rescanned.metadata_findings,
                "boxes": [b.model_dump() for b in rescanned.boxes],
            }
        )

    @app.get("/api/page/{page_num}.png")
    def get_page_png(page_num: int) -> Response:
        if page_num < 1 or page_num > len(initial_plan.pages):
            raise HTTPException(status_code=404, detail="Pagina fuera de rango")
        with cache_lock:
            cached = page_cache.get(page_num)
        if cached is None:
            img, _, _ = render_page_image(input_pdf, page_num, dpi=preview_dpi)
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            cached = buf.getvalue()
            with cache_lock:
                page_cache[page_num] = cached
        return Response(content=cached, media_type="image/png")

    @app.post("/api/apply")
    def apply_from_ui(
        payload: UIApplyRequest,
        x_nullpdf_token: str | None = Header(default=None),
    ) -> JSONResponse:
        if not x_nullpdf_token or not secrets.compare_digest(x_nullpdf_token, session_token):
            raise HTTPException(status_code=403, detail="Token de sesion invalido o faltante")

        with cache_lock:
            active_rules_applied = list(current_plan_state["rules_applied"])
        updated_plan = initial_plan.model_copy(
            update={"boxes": payload.boxes, "rules_applied": active_rules_applied}
        )

        if output_pdf is not None:
            target_path = Path(output_pdf).resolve()
            result = apply_redactions(
                input_pdf,
                target_path,
                plan=updated_plan,
                terms=terms,
                regexes=regexes,
                style=payload.style,
                dpi=payload.dpi,
                padding_pt=payload.padding_pt,
                attest=payload.attest,
            )
            pdf_bytes = target_path.read_bytes()
            saved_to = str(target_path)
            download_name = target_path.name
        else:
            with tempfile.TemporaryDirectory(prefix="nullpdf_ui_") as tmp_dir:
                target_path = Path(tmp_dir) / f"{input_pdf.stem}.redacted.pdf"
                result = apply_redactions(
                    input_pdf,
                    target_path,
                    plan=updated_plan,
                    terms=terms,
                    regexes=regexes,
                    style=payload.style,
                    dpi=payload.dpi,
                    padding_pt=payload.padding_pt,
                    attest=payload.attest,
                )
                pdf_bytes = target_path.read_bytes()
            saved_to = None
            download_name = f"{input_pdf.stem}.redacted.pdf"

        dl_token = secrets.token_urlsafe(16)
        with cache_lock:
            # Keep only recent outputs in memory
            if len(downloads) >= 5:
                oldest = next(iter(downloads))
                del downloads[oldest]
            downloads[dl_token] = (download_name, pdf_bytes)

        return JSONResponse(
            {
                "passed": result.verification.passed,
                "leaks": [lk.model_dump() for lk in result.verification.leaks],
                "redacted_pages": result.redacted_pages,
                "preserved_pages": result.preserved_pages,
                "box_count": result.box_count,
                "input_sha256": result.input_sha256,
                "output_sha256": result.output_sha256,
                "saved_to": saved_to,
                "download_name": download_name,
                "download_url": f"/api/download/{dl_token}",
            }
        )

    @app.get("/api/download/{dl_token}")
    def download_pdf(dl_token: str) -> Response:
        with cache_lock:
            item = downloads.get(dl_token)
        if item is None:
            raise HTTPException(status_code=404, detail="Archivo no encontrado o expirado")
        filename, pdf_bytes = item
        safe_name = filename.replace('"', "")
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="{safe_name}"'},
        )

    return app


def run_ui_server(
    input_pdf: Path,
    *,
    output_pdf: Path | None = None,
    rule_specs: list[str] | None = None,
    terms: list[str] | None = None,
    regexes: list[str] | None = None,
    include_defaults: bool = True,
    plugin_path: Path | None = None,
    port: int = 0,
    open_browser: bool = True,
    preview_dpi: int = 150,
) -> None:
    """Bind strictly to 127.0.0.1 on an ephemeral port and serve the local UI."""
    app = create_ui_app(
        input_pdf,
        output_pdf=output_pdf,
        rule_specs=rule_specs,
        terms=terms,
        regexes=regexes,
        include_defaults=include_defaults,
        plugin_path=plugin_path,
        preview_dpi=preview_dpi,
    )

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(128)
    actual_port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{actual_port}/"

    print(f"NullPDF UI local activa en: {url} (solo 127.0.0.1, Ctrl+C para cerrar)")

    if open_browser:
        timer = threading.Timer(0.35, lambda: webbrowser.open(url))
        timer.daemon = True
        timer.start()

    config = uvicorn.Config(app, host="127.0.0.1", port=actual_port, log_level="warning")
    server = uvicorn.Server(config)
    try:
        server.run(sockets=[sock])
    finally:
        sock.close()
