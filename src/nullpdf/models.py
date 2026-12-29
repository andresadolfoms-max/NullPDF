"""Data models for NullPDF plans, redaction boxes, verification reports, and receipts."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field

BBox = tuple[float, float, float, float]
RedactionStyle = Literal["black", "ink-saver"]
MatchSource = Literal["text", "annotation", "metadata", "manual", "plugin"]


class RedactionBox(BaseModel):
    """A single redaction region on a 1-indexed page in top-left PDF point coordinates."""

    page: int = Field(ge=1, description="1-indexed page number")
    bbox: BBox = Field(description="(x0, y0, x1, y1) in visual top-left PDF points")
    rule: str = Field(description="Rule ID or origin (e.g. email, manual, term)")
    text: str = Field(default="", description="Detected text (avoid storing unnecessarily outside plans)")
    context: str = Field(default="", description="Surrounding text snippet for review")
    label: str | None = Field(default=None, description="Optional label for ink-saver mode")
    source: MatchSource = Field(default="text", description="Where the match originated")
    enabled: bool = Field(default=True, description="Whether this box will be applied")


class PageInfo(BaseModel):
    """Visual dimensions of a PDF page in top-left point coordinates."""

    page: int = Field(ge=1)
    width: float = Field(gt=0)
    height: float = Field(gt=0)
    rotation: int = Field(default=0)


class Plan(BaseModel):
    """Editable JSON plan produced by `nullpdf scan` and consumed by `nullpdf apply`."""

    schema_version: str = "1.0"
    coord_system: Literal["top_left_pt"] = "top_left_pt"
    source_file: str = ""
    source_sha256: str = ""
    pages: list[PageInfo] = Field(default_factory=list)
    rules_applied: list[str] = Field(default_factory=list)
    boxes: list[RedactionBox] = Field(default_factory=list)
    metadata_findings: list[str] = Field(default_factory=list)
    annotation_warnings: list[str] = Field(default_factory=list)


class LeakFinding(BaseModel):
    """A single leak found during 3-layer forensic verification."""

    layer: Literal["layer1_text", "layer2_structure", "layer3_raw_streams"]
    term: str
    location: str
    detail: str


class VerificationReport(BaseModel):
    """Result of the 3-layer forensic verifier (and optional receipt/signature check)."""

    passed: bool
    layers_checked: list[str] = Field(
        default_factory=lambda: [
            "layer1_text",
            "layer2_structure",
            "layer3_raw_streams",
        ]
    )
    leaks: list[LeakFinding] = Field(default_factory=list)
    receipt_checked: bool = False
    receipt_hash_valid: bool | None = None
    signature_checked: bool = False
    signature_valid: bool | None = None


class ReceiptSignature(BaseModel):
    """Ed25519 detached signature embedded in a receipt JSON."""

    algorithm: Literal["Ed25519"] = "Ed25519"
    value_b64: str


class Receipt(BaseModel):
    """Forensic receipt generated with `--receipt`."""

    schema_version: str = "1.0"
    tool: str = "NullPDF/1.0.0"
    timestamp_utc: str
    input_sha256: str
    output_sha256: str
    redacted_pages: list[int] = Field(default_factory=list)
    preserved_pages: list[int] = Field(default_factory=list)
    style: RedactionStyle = "black"
    rules_applied: list[str] = Field(default_factory=list)
    box_count: int = 0
    verification: VerificationReport
    signature: ReceiptSignature | None = None
