"""Tests for the local-only FastAPI UI server and single-file HTML interface."""

from __future__ import annotations

import re
from pathlib import Path

import pikepdf
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

import nullpdf.cli as cli_mod
from nullpdf.ui_server import _sanitize_download_filename, create_ui_app
from nullpdf.verifier import verify_pdf
from tests.fixtures_gen import SYNTHETIC_EMAIL, generate_all_fixtures


@pytest.fixture(scope="module")
def fixtures(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    return generate_all_fixtures(tmp_path_factory.mktemp("ui_fixtures"))


def _extract_session_token(html: str) -> str:
    m = re.search(r'SESSION_TOKEN\s*=\s*"([^"]+)"', html)
    assert m, "Session token must be embedded in local UI HTML"
    return m.group(1)


def test_ui_serves_offline_html_with_strict_csp(fixtures: dict[str, Path]) -> None:
    app = create_ui_app(fixtures["pii_standard"])
    client = TestClient(app)

    resp = client.get("/")
    assert resp.status_code == 200
    csp = resp.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp
    assert resp.headers.get("cross-origin-resource-policy") == "same-origin"
    assert resp.headers.get("cross-origin-opener-policy") == "same-origin"
    m_nonce = re.search(r"script-src 'nonce-([^']+)'", csp)
    assert m_nonce, f"Expected nonce in CSP script-src, got: {csp}"
    assert "script-src 'unsafe-inline'" not in csp
    html = resp.text
    assert f'<script nonce="{m_nonce.group(1)}">' in html
    assert "NullPDF" in html
    assert "http://" not in html and "https://" not in html, "UI HTML must make zero external calls"
    # Privacy default: attest checkbox must NOT be pre-checked
    assert 'id="attestCheck" checked' not in html
    assert 'id="attestCheck"' in html


def test_ui_info_page_render_and_csrf_protection(fixtures: dict[str, Path]) -> None:
    app = create_ui_app(fixtures["five_pages"])
    client = TestClient(app)
    token = _extract_session_token(client.get("/").text)
    auth = {"X-NullPDF-Token": token}

    # GET /api/info and GET /api/page/2.png MUST require X-NullPDF-Token
    assert client.get("/api/info").status_code == 403
    assert client.get("/api/info", headers={"X-NullPDF-Token": "wrong"}).status_code == 403
    assert client.get("/api/page/2.png").status_code == 403
    assert client.get("/api/page/2.png", headers={"X-NullPDF-Token": "wrong"}).status_code == 403

    info = client.get("/api/info", headers=auth).json()
    assert info["page_count"] == 5
    assert any(b["page"] == 2 for b in info["boxes"])

    png = client.get("/api/page/2.png", headers=auth)
    assert png.status_code == 200
    assert png.headers["content-type"] == "image/png"
    assert png.headers.get("cross-origin-resource-policy") == "same-origin"
    assert png.content[:8] == b"\x89PNG\r\n\x1a\n"

    bad_page = client.get("/api/page/99.png", headers=auth)
    assert bad_page.status_code == 404

    # Missing/invalid session token MUST be rejected
    r_csrf = client.post("/api/apply", json={"boxes": [], "style": "black", "attest": False})
    assert r_csrf.status_code == 403


def test_ui_apply_and_download_verified_anonymous(fixtures: dict[str, Path], tmp_path: Path) -> None:
    app = create_ui_app(fixtures["pii_standard"])
    client = TestClient(app)

    token = _extract_session_token(client.get("/").text)
    auth = {"X-NullPDF-Token": token}
    info = client.get("/api/info", headers=auth).json()
    boxes = list(info["boxes"])
    # Add a manual box (e.g. signature region)
    boxes.append(
        {
            "page": 1,
            "bbox": [70.0, 320.0, 220.0, 360.0],
            "rule": "manual",
            "text": "",
            "context": "[MANUAL]",
            "label": "[FIRMA]",
            "source": "manual",
            "enabled": True,
        }
    )

    resp = client.post(
        "/api/apply",
        headers=auth,
        json={"boxes": boxes, "style": "ink-saver", "attest": False},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["passed"] is True
    assert data["leaks"] == []
    assert data["redacted_pages"] == [1]

    dl = client.get(data["download_url"])
    assert dl.status_code == 200
    assert dl.headers["content-type"] == "application/pdf"
    assert b"nullpdf" not in dl.content.lower()

    out_pdf = tmp_path / "ui_out.pdf"
    out_pdf.write_bytes(dl.content)
    rep = verify_pdf(out_pdf, terms=[SYNTHETIC_EMAIL])
    assert rep.passed is True


def test_ui_pack_toggles_rescan_and_terms(fixtures: dict[str, Path]) -> None:
    app = create_ui_app(
        fixtures["pii_standard"],
        rule_specs=["latam_ar"],
        terms=["DOCUMENTO DE PRUEBA"],
    )
    client = TestClient(app)

    token = _extract_session_token(client.get("/").text)
    auth = {"X-NullPDF-Token": token}
    info = client.get("/api/info", headers=auth).json()
    assert info["rules_applied"] == ["global_pii", "latam_ar", "cli_terms"]
    assert info["terms"] == ["DOCUMENTO DE PRUEBA"]
    packs = {p["id"]: p for p in info["available_packs"]}
    assert packs["global_pii"]["enabled"] is True
    assert packs["latam_ar"]["enabled"] is True

    # CSRF check on /api/rescan
    assert client.post("/api/rescan", json={"enabled_packs": ["latam_ar"]}).status_code == 403

    # Re-scan keeping only latam_ar (plus active --terms)
    r_rescan = client.post(
        "/api/rescan",
        headers=auth,
        json={"enabled_packs": ["latam_ar"]},
    )
    assert r_rescan.status_code == 200, r_rescan.text
    data = r_rescan.json()
    rules_found = {b["rule"] for b in data["boxes"]}
    assert "cuit_cuil" in rules_found
    assert "dni_ar" in rules_found
    assert "email" not in rules_found
    assert any(r.startswith("term:") for r in rules_found)


def test_ui_dns_rebinding_host_rejection(fixtures: dict[str, Path]) -> None:
    """CRITICO-3: Strict Host validation rejects DNS rebinding and wrong ports."""
    app = create_ui_app(fixtures["pii_standard"], allowed_port=54321)
    client = TestClient(app)

    valid_root = client.get("/", headers={"Host": "127.0.0.1:54321"})
    assert valid_root.status_code == 200
    token = _extract_session_token(valid_root.text)

    for bad_host in ("evil.com:54321", "evil.com", "127.0.0.1:9999", "localhost:54321"):
        assert client.get("/", headers={"Host": bad_host}).status_code == 403
        assert client.get("/api/info", headers={"Host": bad_host, "X-NullPDF-Token": token}).status_code == 403
        assert client.get("/api/page/1.png", headers={"Host": bad_host, "X-NullPDF-Token": token}).status_code == 403
        assert client.post(
            "/api/apply",
            headers={"Host": bad_host, "X-NullPDF-Token": token},
            json={"boxes": [], "style": "black", "attest": False},
        ).status_code == 403
        assert client.post(
            "/api/rescan",
            headers={"Host": bad_host, "X-NullPDF-Token": token},
            json={"enabled_packs": ["global_pii"]},
        ).status_code == 403


def test_ui_origin_and_sec_fetch_site_rejection(fixtures: dict[str, Path]) -> None:
    """CRITICO-3: Reject cross-origin Origin and non-same-origin Sec-Fetch-Site on POST."""
    app = create_ui_app(fixtures["pii_standard"], allowed_port=54321)
    client = TestClient(app)

    root = client.get("/", headers={"Host": "127.0.0.1:54321"})
    token = _extract_session_token(root.text)
    base = {"Host": "127.0.0.1:54321", "X-NullPDF-Token": token}

    for ep, body in (
        ("/api/apply", {"boxes": [], "style": "black", "attest": False}),
        ("/api/rescan", {"enabled_packs": ["global_pii"]}),
    ):
        assert client.post(ep, headers={**base, "Origin": "https://evil.com"}, json=body).status_code == 403
        assert client.post(ep, headers={**base, "Sec-Fetch-Site": "cross-site"}, json=body).status_code == 403
        ok = client.post(
            ep,
            headers={
                **base,
                "Origin": "http://127.0.0.1:54321",
                "Sec-Fetch-Site": "same-origin",
            },
            json=body,
        )
        assert ok.status_code == 200


def test_ui_content_disposition_sanitization() -> None:
    """MEDIO-1: Allowlist sanitize download filenames against header injection."""
    safe = _sanitize_download_filename('evil"\r\nX-Injected: 1; foo.pdf')
    assert '"' not in safe
    assert "\r" not in safe and "\n" not in safe
    assert ";" not in safe and ":" not in safe
    assert safe.endswith(".pdf")
    assert _sanitize_download_filename("...") == "redacted.pdf"
    assert _sanitize_download_filename("report") == "report.pdf"


def test_ui_annotation_warnings_exposed(fixtures: dict[str, Path]) -> None:
    app = create_ui_app(fixtures["hidden_mailto"])
    client = TestClient(app)
    token = _extract_session_token(client.get("/").text)
    info = client.get("/api/info", headers={"X-NullPDF-Token": token}).json()
    assert info["annotation_warnings"]
    assert any("mailto:" in w for w in info["annotation_warnings"])


def test_ui_all_packs_manual_mode_and_live_terms_rescan(
    fixtures: dict[str, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ext_dir = tmp_path / "ui_user_rules"
    ext_dir.mkdir()
    (ext_dir / "custom_ui.yaml").write_text(
        "name: custom_ui\n"
        "description: User pack for UI\n"
        "rules:\n"
        "  - id: custom_estado\n"
        "    pattern: 'DOCUMENTO DE PRUEBA'\n"
        "    label: '[ESTADO]'\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("NULLPDF_RULES_DIR", str(ext_dir))

    # Default UI: discovers all packs + user pack, checks ONLY global_pii by default
    app_def = create_ui_app(fixtures["pii_standard"])
    client_def = TestClient(app_def)
    tok_def = _extract_session_token(client_def.get("/").text)
    auth_def = {"X-NullPDF-Token": tok_def}
    info_def = client_def.get("/api/info", headers=auth_def).json()
    packs_def = {p["id"]: p for p in info_def["available_packs"]}
    for expected in ("global_pii", "latam_ar", "es_eu", "us_pii", "br_pii", "mx_pii", "dev_secrets", "finance_general", "custom_ui"):
        assert expected in packs_def
    assert packs_def["global_pii"]["enabled"] is True
    assert packs_def["latam_ar"]["enabled"] is False
    assert packs_def["custom_ui"]["enabled"] is False
    assert packs_def["custom_ui"]["origin"] == "user_config"

    # Re-scan simulating "Modo 100% Manual" button (no packs, no terms)
    r_man = client_def.post(
        "/api/rescan",
        headers=auth_def,
        json={"enabled_packs": [], "terms": []},
    )
    assert r_man.status_code == 200
    assert r_man.json()["boxes"] == []
    assert r_man.json()["terms"] == []

    # Re-scan with live typed custom terms + user pack
    r_live = client_def.post(
        "/api/rescan",
        headers=auth_def,
        json={"enabled_packs": ["custom_ui"], "terms": ["Resumen de Cuenta"]},
    )
    assert r_live.status_code == 200
    live_data = r_live.json()
    live_rules = {b["rule"] for b in live_data["boxes"]}
    assert "custom_estado" in live_rules
    assert any(r.startswith("term:") for r in live_rules)
    assert live_data["terms"] == ["Resumen de Cuenta"]

    # UI opened with include_defaults=False (--manual): zero packs checked, zero auto boxes
    app_man = create_ui_app(fixtures["pii_standard"], include_defaults=False)
    client_man = TestClient(app_man)
    tok_man = _extract_session_token(client_man.get("/").text)
    info_man = client_man.get("/api/info", headers={"X-NullPDF-Token": tok_man}).json()
    assert info_man["boxes"] == []
    assert all(not p["enabled"] for p in info_man["available_packs"])

    # UI opened with --terms-file
    words = tmp_path / "ui_words.txt"
    words.write_text("# comment\nDOCUMENTO DE PRUEBA\n", encoding="utf-8")
    app_tf = create_ui_app(
        fixtures["pii_standard"], include_defaults=False, terms_files=[words]
    )
    client_tf = TestClient(app_tf)
    tok_tf = _extract_session_token(client_tf.get("/").text)
    info_tf = client_tf.get("/api/info", headers={"X-NullPDF-Token": tok_tf}).json()
    assert info_tf["terms"] == ["DOCUMENTO DE PRUEBA"]
    assert any(b["rule"].startswith("term:") for b in info_tf["boxes"])


def test_cli_no_args_and_ui_no_path_launch_selector(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, object]] = []

    def _fake_run_ui_server(input_pdf: Path | None = None, **kwargs: object) -> None:
        calls.append({"input_pdf": input_pdf, **kwargs})

    monkeypatch.setattr(cli_mod, "run_ui_server", _fake_run_ui_server)
    runner = CliRunner()

    r_bare = runner.invoke(cli_mod.app, [])
    assert r_bare.exit_code == 0, r_bare.output
    assert len(calls) == 1
    assert calls[0]["input_pdf"] is None
    assert calls[0]["open_browser"] is True

    r_ui = runner.invoke(cli_mod.app, ["ui"])
    assert r_ui.exit_code == 0, r_ui.output
    assert len(calls) == 2
    assert calls[1]["input_pdf"] is None
    assert calls[1]["output_pdf"] is None

    # --version and --help must NOT launch the UI server
    r_ver = runner.invoke(cli_mod.app, ["--version"])
    assert r_ver.exit_code == 0
    assert "NullPDF" in r_ver.output
    r_help = runner.invoke(cli_mod.app, ["--help"])
    assert r_help.exit_code == 0
    assert len(calls) == 2


def test_ui_selector_mode_security_and_validation(
    fixtures: dict[str, Path], tmp_path: Path
) -> None:
    app = create_ui_app(None, allowed_port=54321, max_upload_bytes=1024)
    with TestClient(app) as client:
        host_hdr = {"Host": "127.0.0.1:54321"}
        root = client.get("/", headers=host_hdr)
        assert root.status_code == 200
        csp = root.headers.get("content-security-policy", "")
        m_nonce = re.search(r"script-src 'nonce-([^']+)'", csp)
        assert m_nonce and "script-src 'unsafe-inline'" not in csp
        html = root.text
        assert "http://" not in html and "https://" not in html
        assert 'id="dropzoneView"' in html
        assert 'id="selectPdfBtn"' in html
        assert 'id="openOtherBtn"' in html
        token = _extract_session_token(html)
        auth = {**host_hdr, "X-NullPDF-Token": token}

        # Initial state has no document loaded
        info = client.get("/api/info", headers=auth).json()
        assert info["has_document"] is False
        assert info["page_count"] == 0
        assert info["filename"] is None
        packs = {p["id"]: p for p in info["available_packs"]}
        assert packs["global_pii"]["enabled"] is True

        # Endpoints requiring a loaded PDF return 400
        assert client.get("/api/page/1.png", headers=auth).status_code == 400
        assert client.post("/api/rescan", headers=auth, json={"enabled_packs": []}).status_code == 400
        assert client.post("/api/apply", headers=auth, json={"boxes": []}).status_code == 400

        valid_pdf_bytes = fixtures["pii_standard"].read_bytes()

        # Token & origin/host/fetch-site defenses on POST /api/load
        assert client.post("/api/load", headers=host_hdr, content=valid_pdf_bytes).status_code == 403
        assert (
            client.post(
                "/api/load",
                headers={**host_hdr, "X-NullPDF-Token": "wrong"},
                content=valid_pdf_bytes,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/load",
                headers={"Host": "evil.com:54321", "X-NullPDF-Token": token},
                content=valid_pdf_bytes,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/load",
                headers={**auth, "Origin": "https://evil.com"},
                content=valid_pdf_bytes,
            ).status_code
            == 403
        )
        assert (
            client.post(
                "/api/load",
                headers={**auth, "Sec-Fetch-Site": "cross-site"},
                content=valid_pdf_bytes,
            ).status_code
            == 403
        )

        # Size limit enforcement (413)
        r_big = client.post("/api/load", headers=auth, content=b"%PDF-" + b"0" * 2048)
        assert r_big.status_code == 413

        # Empty and non-PDF rejection (400)
        assert client.post("/api/load", headers=auth, content=b"").status_code == 400
        assert client.post("/api/load", headers=auth, content=b"not a pdf file").status_code == 400

    # Encrypted & corrupt PDFs on a server with normal upload size
    app2 = create_ui_app(None)
    with TestClient(app2) as client2:
        token2 = _extract_session_token(client2.get("/").text)
        auth2 = {"X-NullPDF-Token": token2}

        enc_path = tmp_path / "encrypted_upload.pdf"
        with pikepdf.open(fixtures["pii_standard"]) as src:
            src.save(
                enc_path,
                encryption=pikepdf.Encryption(user="secret123", owner="owner456", R=6),
            )
        r_enc = client2.post("/api/load", headers=auth2, content=enc_path.read_bytes())
        assert r_enc.status_code == 400
        assert "contraseña" in r_enc.json()["detail"].lower()

        # Corrupt PDF with valid magic bytes must fail cleanly without crashing server
        r_bad = client2.post("/api/load", headers=auth2, content=b"%PDF-1.7\ngarbage-not-real")
        assert r_bad.status_code == 400

        sess_dir = app2.state.get_session_dir()
        if sess_dir is not None and sess_dir.exists():
            assert list(sess_dir.glob("*.pdf")) == []


def test_ui_selector_full_flow_reload_and_temp_cleanup(
    fixtures: dict[str, Path], tmp_path: Path
) -> None:
    assert _sanitize_download_filename("../../secret\\report.pdf") == "report.pdf"

    app = create_ui_app(None)
    session_dir: Path | None = None
    with TestClient(app) as client:
        token = _extract_session_token(client.get("/").text)
        auth = {"X-NullPDF-Token": token}

        # Load first PDF with path-traversal filename
        r_load1 = client.post(
            "/api/load",
            headers={**auth, "X-NullPDF-Filename": "../../evil%20%22report%22.pdf"},
            content=fixtures["pii_standard"].read_bytes(),
        )
        assert r_load1.status_code == 200, r_load1.text
        data1 = r_load1.json()
        assert data1["has_document"] is True
        assert data1["page_count"] == 1
        assert ".." not in data1["filename"]
        assert "/" not in data1["filename"] and "\\" not in data1["filename"]
        assert data1["save_to_disk"] is False

        session_dir = app.state.get_session_dir()
        assert session_dir is not None and session_dir.exists()
        assert str(session_dir) not in r_load1.text
        uploaded_files_1 = list(session_dir.glob("upload_*.pdf"))
        assert len(uploaded_files_1) == 1
        first_tmp = uploaded_files_1[0]

        # /api/info and /api/page/1.png reflect loaded doc
        info1 = client.get("/api/info", headers=auth).json()
        assert info1["has_document"] is True
        assert info1["page_count"] == 1
        png1 = client.get("/api/page/1.png", headers=auth)
        assert png1.status_code == 200
        assert png1.content[:8] == b"\x89PNG\r\n\x1a\n"

        # Apply redaction -> delivered exclusively via /api/download/<dl_token>
        r_apply = client.post(
            "/api/apply",
            headers=auth,
            json={"boxes": info1["boxes"], "style": "ink-saver", "attest": False},
        )
        assert r_apply.status_code == 200, r_apply.text
        app_data = r_apply.json()
        assert app_data["passed"] is True
        assert app_data["saved_to"] is None
        assert str(session_dir) not in r_apply.text

        dl = client.get(app_data["download_url"])
        assert dl.status_code == 200
        assert dl.headers["content-type"] == "application/pdf"
        assert b"nullpdf" not in dl.content.lower()
        out_pdf = tmp_path / "selector_out.pdf"
        out_pdf.write_bytes(dl.content)
        assert verify_pdf(out_pdf, terms=[SYNTHETIC_EMAIL]).passed is True

        # Reload with a second PDF -> previous temp file must be deleted
        r_load2 = client.post(
            "/api/load",
            headers={**auth, "X-NullPDF-Filename": "five.pdf"},
            content=fixtures["five_pages"].read_bytes(),
        )
        assert r_load2.status_code == 200, r_load2.text
        assert r_load2.json()["page_count"] == 5
        assert not first_tmp.exists()
        uploaded_files_2 = list(session_dir.glob("upload_*.pdf"))
        assert len(uploaded_files_2) == 1
        assert uploaded_files_2[0] != first_tmp

    # Exiting lifespan must delete entire session temporary directory
    assert session_dir is not None
    assert not session_dir.exists()
