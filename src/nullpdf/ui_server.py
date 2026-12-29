"""Strictly local FastAPI server (127.0.0.1 ephemeral port) for visual hybrid redaction."""

from __future__ import annotations

import atexit
import io
import os
import re
import secrets
import shutil
import signal
import socket
import tempfile
import threading
import webbrowser
from contextlib import asynccontextmanager
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote

import pikepdf
import pypdfium2 as pdfium
import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field

from nullpdf import EncryptedPDFError, __version__, get_resource_path
from nullpdf.detectors import scan_pdf
from nullpdf.models import Plan, RedactionBox, RedactionStyle
from nullpdf.redactor import apply_redactions, render_page_image
from nullpdf.rules_engine import (
    BASE_RULE_PACK,
    discover_all_rule_packs,
    load_rule_file,
    merge_terms,
    resolve_rule_spec,
)

MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MB

_CSP_HEADER = (
    "default-src 'self'; "
    "img-src 'self' data: blob:; "
    "style-src 'unsafe-inline'; "
    "script-src 'unsafe-inline'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'"
)


def _sanitize_download_filename(name: str) -> str:
    """Strip directory traversal and allowlist-sanitize a filename for Content-Disposition."""
    base = PurePosixPath((name or "").replace("\\", "/")).name
    cleaned = re.sub(r"[^A-Za-z0-9._\- ]+", "_", base).strip(" .")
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


def _resolve_initial_pack_names(
    rule_specs: list[str] | None,
    *,
    include_defaults: bool,
) -> list[str]:
    """Determine initial enabled rule pack names without scanning a PDF."""
    names: list[str] = []
    seen: set[Path] = set()

    def _add(spec: str) -> None:
        resolved = resolve_rule_spec(spec).resolve()
        if resolved in seen:
            return
        seen.add(resolved)
        pack_name, _ = load_rule_file(resolved)
        names.append(pack_name)

    if include_defaults:
        try:
            _add(BASE_RULE_PACK)
        except FileNotFoundError:
            pass
    for spec in rule_specs or []:
        _add(spec)
    return names


def create_ui_app(
    input_pdf: Path | None = None,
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
    max_upload_bytes: int = MAX_UPLOAD_BYTES,
) -> FastAPI:
    """Create the local-only FastAPI app for inspecting and redacting PDFs.

    When `input_pdf` is omitted, starts in drag-and-drop selector mode using an isolated
    session temporary directory cleaned up on exit.
    """
    initial_terms = merge_terms(terms, terms_files)
    active_pdf: Path | None = None
    active_display_name: str | None = None
    active_is_uploaded = False
    active_output_pdf: Path | None = None
    active_plan: Plan | None = None
    initial_rules_applied: list[str] = []
    initial_meta_findings: list[str] = []
    initial_annot_warnings: list[str] = []

    if input_pdf is not None:
        resolved_in = Path(input_pdf).resolve()
        if not resolved_in.exists():
            raise FileNotFoundError(f"Input PDF not found: {resolved_in}")
        if output_pdf is not None and Path(output_pdf).resolve() == resolved_in:
            raise ValueError("Refusing to overwrite input PDF in-place.")
        active_plan = scan_pdf(
            resolved_in,
            rule_specs=rule_specs,
            terms=initial_terms,
            regexes=regexes,
            include_defaults=include_defaults,
            plugin_path=plugin_path,
        )
        active_pdf = resolved_in
        active_display_name = _sanitize_download_filename(resolved_in.name)
        active_output_pdf = Path(output_pdf).resolve() if output_pdf is not None else None
        initial_rules_applied = list(active_plan.rules_applied)
        initial_meta_findings = list(active_plan.metadata_findings)
        initial_annot_warnings = list(active_plan.annotation_warnings)
    else:
        initial_rules_applied = _resolve_initial_pack_names(
            rule_specs, include_defaults=include_defaults
        )

    session_token = secrets.token_urlsafe(24)
    csp_nonce = secrets.token_urlsafe(24)
    page_cache: dict[int, bytes] = {}
    downloads: dict[str, tuple[str, bytes]] = {}
    cache_lock = threading.Lock()
    session_tmp_root: Path | None = None

    doc_state: dict[str, Any] = {
        "pdf_path": active_pdf,
        "display_name": active_display_name,
        "is_uploaded": active_is_uploaded,
        "output_pdf": active_output_pdf,
        "plan": active_plan,
        "rules_applied": list(initial_rules_applied),
        "metadata_findings": list(initial_meta_findings),
        "annotation_warnings": list(initial_annot_warnings),
        "terms": list(initial_terms),
    }
    available_packs, pack_path_map = _discover_available_packs(
        rule_specs, initial_rules_applied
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

    def _ensure_session_dir() -> Path:
        nonlocal session_tmp_root
        with cache_lock:
            if session_tmp_root is None or not session_tmp_root.exists():
                session_tmp_root = Path(tempfile.mkdtemp(prefix="nullpdf_session_"))
            return session_tmp_root

    def cleanup_session() -> None:
        nonlocal session_tmp_root
        with cache_lock:
            root = session_tmp_root
            session_tmp_root = None
            page_cache.clear()
            downloads.clear()
            if doc_state["is_uploaded"]:
                doc_state["pdf_path"] = None
                doc_state["is_uploaded"] = False
                doc_state["plan"] = None
        if root is not None and root.exists():
            shutil.rmtree(root, ignore_errors=True)

    atexit.register(cleanup_session)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            cleanup_session()

    app = FastAPI(
        title="NullPDF Local UI",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.cleanup_session = cleanup_session
    app.state.get_session_dir = lambda: session_tmp_root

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

    def _build_info_payload() -> dict[str, Any]:
        with cache_lock:
            plan: Plan | None = doc_state["plan"]
            display_name: str | None = doc_state["display_name"]
            out_pdf: Path | None = doc_state["output_pdf"]
            rules_applied = list(doc_state["rules_applied"])
            meta_findings = list(doc_state["metadata_findings"])
            annot_warnings = list(doc_state["annotation_warnings"])
            active_terms = list(doc_state["terms"])
            packs_copy = [dict(p) for p in available_packs]

        has_doc = plan is not None and display_name is not None
        if not has_doc:
            default_out: str | None = None
        elif out_pdf is not None:
            default_out = _sanitize_download_filename(out_pdf.name)
        else:
            default_out = _sanitize_download_filename(f"{Path(display_name).stem}.redacted.pdf")

        return {
            "has_document": has_doc,
            "version": __version__,
            "filename": display_name,
            "output_name": default_out,
            "save_to_disk": bool(has_doc and out_pdf is not None),
            "page_count": len(plan.pages) if plan is not None else 0,
            "pages": [p.model_dump() for p in plan.pages] if plan is not None else [],
            "rules_applied": rules_applied,
            "available_packs": packs_copy,
            "terms": active_terms,
            "metadata_findings": meta_findings,
            "annotation_warnings": annot_warnings,
            "defaults": {
                "keep_links": keep_links,
                "rasterize_all": rasterize_all,
                "paranoid": paranoid,
            },
            "boxes": [b.model_dump() for b in plan.boxes] if plan is not None else [],
        }

    def _selected_pack_specs_snapshot() -> list[str]:
        with cache_lock:
            return [
                str(pack_path_map[p["id"]])
                for p in available_packs
                if p["enabled"] and p["id"] in pack_path_map
            ]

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
        return _build_info_payload()

    @app.post("/api/load")
    async def load_pdf_from_ui(
        request: Request,
        x_nullpdf_token: str | None = Header(default=None),
        x_nullpdf_filename: str | None = Header(default=None),
    ) -> JSONResponse:
        _require_token(x_nullpdf_token)

        content_length_hdr = request.headers.get("content-length")
        if content_length_hdr is not None:
            try:
                declared_len = int(content_length_hdr)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Content-Length inválido.") from exc
            if declared_len < 0:
                raise HTTPException(status_code=400, detail="Content-Length inválido.")
            if declared_len > max_upload_bytes:
                limit_mb = max_upload_bytes / (1024 * 1024)
                raise HTTPException(
                    status_code=413,
                    detail=f"El archivo supera el límite máximo permitido ({limit_mb:.0f} MB).",
                )

        body = bytearray()
        async for chunk in request.stream():
            if not chunk:
                continue
            if len(body) + len(chunk) > max_upload_bytes:
                limit_mb = max_upload_bytes / (1024 * 1024)
                raise HTTPException(
                    status_code=413,
                    detail=f"El archivo supera el límite máximo permitido ({limit_mb:.0f} MB).",
                )
            body.extend(chunk)

        if not body:
            raise HTTPException(status_code=400, detail="El archivo está vacío.")
        if bytes(body[:5]) != b"%PDF-":
            raise HTTPException(
                status_code=400,
                detail="El archivo no es un PDF válido (falta encabezado %PDF-).",
            )

        raw_name = unquote(x_nullpdf_filename) if x_nullpdf_filename else "documento.pdf"
        safe_name = _sanitize_download_filename(raw_name)

        tmp_dir = _ensure_session_dir()
        new_tmp_path = tmp_dir / f"upload_{secrets.token_hex(12)}.pdf"
        try:
            new_tmp_path.write_bytes(body)
        except OSError as exc:
            new_tmp_path.unlink(missing_ok=True)
            raise HTTPException(
                status_code=500, detail="No se pudo almacenar el PDF temporalmente."
            ) from exc

        selected_specs = _selected_pack_specs_snapshot()
        with cache_lock:
            active_terms = list(doc_state["terms"])

        try:
            scanned = scan_pdf(
                new_tmp_path,
                rule_specs=selected_specs,
                terms=active_terms,
                regexes=regexes,
                include_defaults=False,
                plugin_path=plugin_path,
            )
        except EncryptedPDFError as exc:
            new_tmp_path.unlink(missing_ok=True)
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except (pikepdf.PdfError, pdfium.PdfiumError, ValueError, OSError, Exception) as exc:
            new_tmp_path.unlink(missing_ok=True)
            raise HTTPException(
                status_code=400,
                detail="No se pudo leer el PDF (archivo dañado o formato no soportado).",
            ) from exc

        old_temp: Path | None = None
        with cache_lock:
            if doc_state["is_uploaded"] and isinstance(doc_state["pdf_path"], Path):
                old_temp = doc_state["pdf_path"]
            doc_state["pdf_path"] = new_tmp_path
            doc_state["display_name"] = safe_name
            doc_state["is_uploaded"] = True
            doc_state["output_pdf"] = None
            doc_state["plan"] = scanned
            doc_state["rules_applied"] = list(scanned.rules_applied)
            doc_state["metadata_findings"] = list(scanned.metadata_findings)
            doc_state["annotation_warnings"] = list(scanned.annotation_warnings)
            page_cache.clear()
            downloads.clear()

        if old_temp is not None and old_temp != new_tmp_path:
            old_temp.unlink(missing_ok=True)

        return JSONResponse(_build_info_payload())

    @app.post("/api/rescan")
    def rescan_from_ui(
        payload: UIRescanRequest,
        x_nullpdf_token: str | None = Header(default=None),
    ) -> JSONResponse:
        _require_token(x_nullpdf_token)

        with cache_lock:
            current_pdf: Path | None = doc_state["pdf_path"]
            if current_pdf is None:
                raise HTTPException(status_code=400, detail="No hay ningún PDF cargado.")
            active_terms = (
                merge_terms(payload.terms)
                if payload.terms is not None
                else list(doc_state["terms"])
            )

        selected_specs: list[str] = []
        for pack_id in payload.enabled_packs:
            p = pack_path_map.get(pack_id)
            if p is None:
                raise HTTPException(status_code=400, detail=f"Pack de reglas desconocido: {pack_id}")
            selected_specs.append(str(p))

        rescanned = scan_pdf(
            current_pdf,
            rule_specs=selected_specs,
            terms=active_terms,
            regexes=regexes,
            include_defaults=False,
            plugin_path=plugin_path,
        )
        with cache_lock:
            doc_state["plan"] = rescanned
            doc_state["rules_applied"] = list(rescanned.rules_applied)
            doc_state["metadata_findings"] = list(rescanned.metadata_findings)
            doc_state["annotation_warnings"] = list(rescanned.annotation_warnings)
            doc_state["terms"] = list(active_terms)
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
        with cache_lock:
            current_pdf: Path | None = doc_state["pdf_path"]
            plan: Plan | None = doc_state["plan"]
            if current_pdf is None or plan is None:
                raise HTTPException(status_code=400, detail="No hay ningún PDF cargado.")
            if page_num < 1 or page_num > len(plan.pages):
                raise HTTPException(status_code=404, detail="Pagina fuera de rango")
            cached = page_cache.get(page_num)
        if cached is None:
            img, _, _ = render_page_image(current_pdf, page_num, dpi=preview_dpi)
            buf = io.BytesIO()
            img.save(buf, format="PNG")
            cached = buf.getvalue()
            with cache_lock:
                if doc_state["pdf_path"] == current_pdf:
                    page_cache[page_num] = cached
        return Response(content=cached, media_type="image/png")

    @app.post("/api/apply")
    def apply_from_ui(
        payload: UIApplyRequest,
        x_nullpdf_token: str | None = Header(default=None),
    ) -> JSONResponse:
        _require_token(x_nullpdf_token)

        with cache_lock:
            current_pdf: Path | None = doc_state["pdf_path"]
            display_name: str | None = doc_state["display_name"]
            out_pdf: Path | None = doc_state["output_pdf"]
            plan: Plan | None = doc_state["plan"]
            if current_pdf is None or plan is None or display_name is None:
                raise HTTPException(status_code=400, detail="No hay ningún PDF cargado.")
            active_rules_applied = list(doc_state["rules_applied"])
            active_terms = list(doc_state["terms"])

        updated_plan = plan.model_copy(
            update={"boxes": payload.boxes, "rules_applied": active_rules_applied}
        )

        if out_pdf is not None:
            target_path = Path(out_pdf).resolve()
            result = apply_redactions(
                current_pdf,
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
            saved_to: str | None = str(target_path)
            download_name = _sanitize_download_filename(target_path.name)
        else:
            with tempfile.TemporaryDirectory(prefix="nullpdf_ui_") as tmp_dir:
                download_name = _sanitize_download_filename(
                    f"{Path(display_name).stem}.redacted.pdf"
                )
                target_path = Path(tmp_dir) / download_name
                result = apply_redactions(
                    current_pdf,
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

        dl_token = secrets.token_urlsafe(16)
        with cache_lock:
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
    input_pdf: Path | None = None,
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
            output_pdf=output_pdf if input_pdf is not None else None,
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
    mode_label = "modo selector (arrastra un PDF en el navegador)" if input_pdf is None else input_pdf.name
    print(f"NullPDF {__version__} — UI local activa en: {url}", flush=True)
    print(f"Modo: {mode_label} (solo 127.0.0.1, 100% offline)", flush=True)
    print("Cierra esta ventana o presiona Ctrl+C para detener NullPDF y limpiar temporales.", flush=True)

    if open_browser and not os.environ.get("NULLPDF_NO_BROWSER"):
        timer = threading.Timer(0.35, lambda: webbrowser.open(url))
        timer.daemon = True
        timer.start()

    config = uvicorn.Config(app, host="127.0.0.1", port=actual_port, log_level="warning")
    server = uvicorn.Server(config)

    def _graceful_shutdown(_signum: int, _frame: Any) -> None:
        server.should_exit = True

    try:
        sigs = [signal.SIGINT, signal.SIGTERM]
        if hasattr(signal, "SIGBREAK"):
            sigs.append(signal.SIGBREAK)
        for sig in sigs:
            signal.signal(sig, _graceful_shutdown)
    except (ValueError, OSError):
        pass

    try:
        server.run(sockets=[sock])
    finally:
        sock.close()
        app.state.cleanup_session()
