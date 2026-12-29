"""Tests for the local-only FastAPI UI server and single-file HTML interface."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from nullpdf.ui_server import create_ui_app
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
    assert "default-src 'self'" in resp.headers.get("content-security-policy", "")
    html = resp.text
    assert "NullPDF" in html
    assert "http://" not in html and "https://" not in html, "UI HTML must make zero external calls"
    # Privacy default: attest checkbox must NOT be pre-checked
    assert 'id="attestCheck" checked' not in html
    assert 'id="attestCheck"' in html


def test_ui_info_page_render_and_csrf_protection(fixtures: dict[str, Path]) -> None:
    app = create_ui_app(fixtures["five_pages"])
    client = TestClient(app)

    info = client.get("/api/info").json()
    assert info["page_count"] == 5
    assert any(b["page"] == 2 for b in info["boxes"])

    png = client.get("/api/page/2.png")
    assert png.status_code == 200
    assert png.headers["content-type"] == "image/png"
    assert png.content[:8] == b"\x89PNG\r\n\x1a\n"

    bad_page = client.get("/api/page/99.png")
    assert bad_page.status_code == 404

    # Missing/invalid session token MUST be rejected
    r_csrf = client.post("/api/apply", json={"boxes": [], "style": "black", "attest": False})
    assert r_csrf.status_code == 403


def test_ui_apply_and_download_verified_anonymous(fixtures: dict[str, Path], tmp_path: Path) -> None:
    app = create_ui_app(fixtures["pii_standard"])
    client = TestClient(app)

    token = _extract_session_token(client.get("/").text)
    info = client.get("/api/info").json()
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
        headers={"X-NullPDF-Token": token},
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
