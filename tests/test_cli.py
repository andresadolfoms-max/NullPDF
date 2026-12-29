"""End-to-end CLI tests for `nullpdf scan`, `apply`, and `verify`."""

from __future__ import annotations

from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from typer.testing import CliRunner

from nullpdf.cli import app
from tests.fixtures_gen import MAILTO_SECRET, SYNTHETIC_EMAIL, generate_all_fixtures

runner = CliRunner()


@pytest.fixture(scope="module")
def fixtures(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    return generate_all_fixtures(tmp_path_factory.mktemp("cli_fixtures"))


def test_cli_scan_apply_verify_roundtrip(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["pii_standard"]
    plan_path = tmp_path / "plan.json"
    out_pdf = tmp_path / "redacted.pdf"
    receipt_path = tmp_path / "recibo.json"

    priv = Ed25519PrivateKey.generate()
    priv_path = tmp_path / "priv.pem"
    pub_path = tmp_path / "pub.pem"
    priv_path.write_bytes(
        priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )

    r_scan = runner.invoke(app, ["scan", str(src), "-o", str(plan_path)])
    assert r_scan.exit_code == 0, r_scan.output
    assert plan_path.exists()

    r_apply = runner.invoke(
        app,
        [
            "apply",
            str(src),
            "-o",
            str(out_pdf),
            "--plan",
            str(plan_path),
            "--style",
            "ink-saver",
            "--receipt",
            str(receipt_path),
            "--sign-key",
            str(priv_path),
        ],
    )
    assert r_apply.exit_code == 0, r_apply.output
    assert out_pdf.exists()
    assert receipt_path.exists()

    r_verify = runner.invoke(
        app,
        [
            "verify",
            str(out_pdf),
            "--terms",
            SYNTHETIC_EMAIL,
            "--receipt",
            str(receipt_path),
            "--pubkey",
            str(pub_path),
        ],
    )
    assert r_verify.exit_code == 0, r_verify.output


def test_cli_verify_returns_exit_1_on_leak(fixtures: dict[str, Path]) -> None:
    r = runner.invoke(
        app,
        ["verify", str(fixtures["hidden_mailto"]), "--terms", MAILTO_SECRET],
    )
    assert r.exit_code == 1
    assert "layer2_structure" in r.output


def test_cli_apply_refuses_inplace(fixtures: dict[str, Path]) -> None:
    src = fixtures["pii_standard"]
    r = runner.invoke(app, ["apply", str(src), "-o", str(src)])
    assert r.exit_code == 1
