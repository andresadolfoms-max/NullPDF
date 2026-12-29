"""Strictly local FastAPI server (127.0.0.1 ephemeral port) for visual hybrid redaction."""

from __future__ import annotations

import io
import re
import secrets
import signal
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
from nullpdf.rules_engine import discover_all_rule_packs, merge_terms

_CSP_HEADER = (
    "default-src 'self'; "
    "img-src 'self' data: blob:; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'"
)


def _sanitize_download_filename(name: str) -> str:
    """Allowlist-sanitize a filename for safe use in Content-Disposition."""
    cleaned = re.sub(r"[^A-Za-z0-9._\- ]+", "_", name).strip(" .")
    if not cleaned:
        return "redacted.pdf"
    if not cleaned.lower().endswith(".pdf"):
        cleaned = f"{cleaned}.pdf"
    return cleaned


class UIApplyRequest(BaseModel):
    """Payload sent from the local browser UI to execute `apply` + `verify`."""

    boxes: list[RedactionBox] = Field(default_factory=list)
    style: RedactionStyle = "black"
    attest: bool = False
    dpi: int = Field(default=250, ge=72, le=600)
    padding_pt: float = Field(default=2.5, ge=0.0, le=20.0)
    keep_links: bool = False
    rasterize_all: bool = False
    paranoid: bool = False


class UIRescanRequest(BaseModel):
    """Payload to re-run detection with toggled rule packs and live terms while preserving manual boxes."""

    enabled_packs: list[str] = Field(default_factory=list)
    terms: list[str] | None = None


def _discover_available_packs(
    rule_specs: list[str] | None,
    active_pack_names: list[str],
) -> tuple[list[dict[str, Any]], dict[str, Path]]:
    """Build ordered list of all discovered bundled + user YAML packs and a name->path map."""
    active_set = set(active_pack_names)
    packs: list[dict[str, Any]] = []
    path_map: dict[str, Path] = {}

    for info in discover_all_rule_packs(extra_specs=rule_specs, include_templates=False):
        path_map[info.name] = info.path
        packs.append(
            {
                "id": info.name,
                "name": info.name,
                "filename": info.path.name,
                "description": info.description,
                "origin": info.origin,
                "rule_count": info.rule_count,
                "enabled": info.name in active_set,
                "is_base": info.is_base,
            }
        )

    return packs, path_map


def create_ui_app(
    input_pdf: Path,
    *,
    output_pdf: Path | None = None,
    rule_specs: list[str] | None = None,
    terms: list[str] | None = None,
    terms_files: list[Path] | None = None,
    regexes: list[str] | None = None,
    include_defaults: bool = True,
    plugin_path: Path | None = None,
    preview_dpi: int = 150,
    keep_links: bool = False,
    rasterize_all: bool = False,
    paranoid: bool = False,
    allowed_port: int | None = None,
) -> FastAPI:
    """Create the local-only FastAPI app for inspecting and redacting `input_pdf`."""
    input_pdf = Path(input_pdf).resolve()
    if not input_pdf.exists():
        raise FileNotFoundError(f"Input PDF not found: {input_pdf}")
    if output_pdf is not None and Path(output_pdf).resolve() == input_pdf:
        raise ValueError("Refusing to overwrite input PDF in-place.")

    initial_terms = merge_terms(terms, terms_files)
    initial_plan: Plan = scan_pdf(
        input_pdf,
        rule_specs=rule_specs,
        terms=initial_terms,
        regexes=regexes,
        include_defaults=include_defaults,
        plugin_path=plugin_path,
    )

    session_token = secrets.token_urlsafe(24)
    csp_nonce = secrets.token_urlsafe(24)
    page_cache: dict[int, bytes] = {}
    downloads: dict[str, tuple[str, bytes]] = {}
    cache_lock = threading.Lock()
    current_plan_state: dict[str, Any] = {
        "rules_applied": list(initial_plan.rules_applied),
        "metadata_findings": list(initial_plan.metadata_findings),
        "annotation_warnings": list(initial_plan.annotation_warnings),
        "terms": list(initial_terms),
    }
    available_packs, pack_path_map = _discover_available_packs(
        rule_specs, initial_plan.rules_applied
    )

    if allowed_port is not None:
        allowed_hosts = {f"127.0.0.1:{allowed_port}"}
        allowed_origins = {f"http://127.0.0.1:{allowed_port}"}
    else:
        # Test mode (no bound socket port)
        allowed_hosts = {"testserver", "127.0.0.1"}
        allowed_origins = {"http://testserver", "http://127.0.0.1"}

    csp_header = (
        f"default-src 'self'; "
        f"img-src 'self' data: blob:; "
        f"style-src 'unsafe-inline'; "
        f"script-src 'nonce-{csp_nonce}'; "
        f"connect-src 'self'; "
        f"frame-ancestors 'none'; "
        f"base-uri 'none'; "
        f"form-action 'self'"
    )

    html_path = get_resource_path("assets/ui.html")
    if not html_path.exists():
        raise FileNotFoundError(f"UI asset not found: {html_path}")
    raw_html = html_path.read_text(encoding="utf-8")

    app = FastAPI(title="NullPDF Local UI", docs_url=None, redoc_url=None, openapi_url=None)

    def _attach_security_headers(response: Response) -> Response:
        response.headers["Content-Security-Policy"] = csp_header
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def _require_token(x_nullpdf_token: str | None) -> None:
        if not x_nullpdf_token or not secrets.compare_digest(x_nullpdf_token, session_token):
            raise HTTPException(status_code=403, detail="Token de sesion invalido o faltante")

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        host = (request.headers.get("host") or "").strip().lower()
        if host not in allowed_hosts:
            return _attach_security_headers(
                JSONResponse({"detail": "Host no permitido"}, status_code=403)
            )
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            origin = request.headers.get("origin")
            if origin is not None and origin.strip().lower() not in allowed_origins:
                return _attach_security_headers(
                    JSONResponse({"detail": "Origen no permitido"}, status_code=403)
                )
            sec_fetch_site = request.headers.get("sec-fetch-site")
            if sec_fetch_site is not None and sec_fetch_site.strip().lower() != "same-origin":
                return _attach_security_headers(
                    JSONResponse({"detail": "Solicitud cross-site rechazada"}, status_code=403)
                )
        response = await call_next(request)
        return _attach_security_headers(response)

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        rendered = (
            raw_html
            .replace("__NULLPDF_SESSION_TOKEN__", session_token)
            .replace("__NULLPDF_CSP_NONCE__", csp_nonce)
        )
        return HTMLResponse(content=rendered)

    @app.get("/api/info")
    def get_info(x_nullpdf_token: str | None = Header(default=None)) -> dict[str, Any]:
        _require_token(x_nullpdf_token)
        default_out = (
            Path(output_pdf).name
            if output_pdf is not None
            else f"{input_pdf.stem}.redacted.pdf"
        )
        with cache_lock:
            rules_applied = list(current_plan_state["rules_applied"])
            meta_findings = list(current_plan_state["metadata_findings"])
            annot_warnings = list(current_plan_state["annotation_warnings"])
            active_terms = list(current_plan_state["terms"])
        return {
            "version": __version__,
            "filename": input_pdf.name,
            "output_name": default_out,
            "save_to_disk": output_pdf is not None,
            "page_count": len(initial_plan.pages),
            "pages": [p.model_dump() for p in initial_plan.pages],
            "rules_applied": rules_applied,
            "available_packs": available_packs,
            "terms": active_terms,
            "metadata_findings": meta_findings,
            "annotation_warnings": annot_warnings,
            "defaults": {
                "keep_links": keep_links,
                "rasterize_all": rasterize_all,
                "paranoid": paranoid,
            },
            "boxes": [b.model_dump() for b in initial_plan.boxes],
        }

    @app.post("/api/rescan")
    def rescan_from_ui(
        payload: UIRescanRequest,
        x_nullpdf_token: str | None = Header(default=None),
    ) -> JSONResponse:
        _require_token(x_nullpdf_token)

        selected_specs: list[str] = []
        for pack_id in payload.enabled_packs:
            p = pack_path_map.get(pack_id)
            if p is None:
                raise HTTPException(status_code=400, detail=f"Pack de reglas desconocido: {pack_id}")
            selected_specs.append(str(p))

        with cache_lock:
            active_terms = (
                merge_terms(payload.terms)
                if payload.terms is not None
                else list(current_plan_state["terms"])
            )

        rescanned = scan_pdf(
            input_pdf,
            rule_specs=selected_specs,
            terms=active_terms,
            regexes=regexes,
            include_defaults=False,
            plugin_path=plugin_path,
        )
        with cache_lock:
            current_plan_state["rules_applied"] = list(rescanned.rules_applied)
            current_plan_state["metadata_findings"] = list(rescanned.metadata_findings)
            current_plan_state["annotation_warnings"] = list(rescanned.annotation_warnings)
            current_plan_state["terms"] = list(active_terms)
            selected_set = set(payload.enabled_packs)
            for item in available_packs:
                item["enabled"] = item["id"] in selected_set

        return JSONResponse(
            {
                "rules_applied": rescanned.rules_applied,
                "terms": active_terms,
                "metadata_findings": rescanned.metadata_findings,
                "annotation_warnings": rescanned.annotation_warnings,
                "boxes": [b.model_dump() for b in rescanned.boxes],
            }
        )

    @app.get("/api/page/{page_num}.png")
    def get_page_png(
        page_num: int,
        x_nullpdf_token: str | None = Header(default=None),
    ) -> Response:
        _require_token(x_nullpdf_token)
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
        _require_token(x_nullpdf_token)

        with cache_lock:
            active_rules_applied = list(current_plan_state["rules_applied"])
            active_terms = list(current_plan_state["terms"])
        updated_plan = initial_plan.model_copy(
            update={"boxes": payload.boxes, "rules_applied": active_rules_applied}
        )

        if output_pdf is not None:
            target_path = Path(output_pdf).resolve()
            result = apply_redactions(
                input_pdf,
                target_path,
                plan=updated_plan,
                terms=active_terms,
                regexes=regexes,
                style=payload.style,
                dpi=payload.dpi,
                padding_pt=payload.padding_pt,
                attest=payload.attest,
                keep_links=payload.keep_links,
                rasterize_all=payload.rasterize_all,
                paranoid=payload.paranoid,
            )
            pdf_bytes = target_path.read_bytes()
            saved_to = str(target_path)
            download_name = _sanitize_download_filename(target_path.name)
        else:
            with tempfile.TemporaryDirectory(prefix="nullpdf_ui_") as tmp_dir:
                target_path = Path(tmp_dir) / f"{input_pdf.stem}.redacted.pdf"
                result = apply_redactions(
                    input_pdf,
                    target_path,
                    plan=updated_plan,
                    terms=active_terms,
                    regexes=regexes,
                    style=payload.style,
                    dpi=payload.dpi,
                    padding_pt=payload.padding_pt,
                    attest=payload.attest,
                    keep_links=payload.keep_links,
                    rasterize_all=payload.rasterize_all,
                    paranoid=payload.paranoid,
                )
                pdf_bytes = target_path.read_bytes()
            saved_to = None
            download_name = _sanitize_download_filename(f"{input_pdf.stem}.redacted.pdf")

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
        safe_name = _sanitize_download_filename(filename)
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
    terms_files: list[Path] | None = None,
    regexes: list[str] | None = None,
    include_defaults: bool = True,
    plugin_path: Path | None = None,
    port: int = 0,
    open_browser: bool = True,
    preview_dpi: int = 150,
    keep_links: bool = False,
    rasterize_all: bool = False,
    paranoid: bool = False,
) -> None:
    """Bind strictly to 127.0.0.1 on an ephemeral port and serve the local UI."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(128)
    actual_port = sock.getsockname()[1]

    try:
        app = create_ui_app(
            input_pdf,
            output_pdf=output_pdf,
            rule_specs=rule_specs,
            terms=terms,
            terms_files=terms_files,
            regexes=regexes,
            include_defaults=include_defaults,
            plugin_path=plugin_path,
            preview_dpi=preview_dpi,
            keep_links=keep_links,
            rasterize_all=rasterize_all,
            paranoid=paranoid,
            allowed_port=actual_port,
        )
    except Exception:
        sock.close()
        raise

    url = f"http://127.0.0.1:{actual_port}/"
    print(f"NullPDF UI local activa en: {url} (solo 127.0.0.1, Ctrl+C para cerrar)")

    if open_browser:
        timer = threading.Timer(0.35, lambda: webbrowser.open(url))
        timer.daemon = True
        timer.start()

    config = uvicorn.Config(app, host="127.0.0.1", port=actual_port, log_level="warning")
    server = uvicorn.Server(config)

    def _graceful_shutdown(_signum: int, _frame: Any) -> None:
        server.should_exit = True

    try:
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, _graceful_shutdown)
    except (ValueError, OSError):
        pass

    try:
        server.run(sockets=[sock])
    finally:
        sock.close()
