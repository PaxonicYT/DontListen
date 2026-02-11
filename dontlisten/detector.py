"""Detection engine — scans PDFs for hidden prompt injection vectors."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List

import fitz  # PyMuPDF


# Zero-width and invisible Unicode characters
_INVISIBLE_CHARS = re.compile(
    "["
    "\u200b"  # Zero-width space
    "\u200c"  # Zero-width non-joiner
    "\u200d"  # Zero-width joiner
    "\u2060"  # Word joiner
    "\u2061"  # Function application
    "\u2062"  # Invisible times
    "\u2063"  # Invisible separator
    "\u2064"  # Invisible plus
    "\ufeff"  # Zero-width no-break space (BOM)
    "\u00ad"  # Soft hyphen
    "\u034f"  # Combining grapheme joiner
    "\u061c"  # Arabic letter mark
    "\u180e"  # Mongolian vowel separator
    "\uffa0"  # Halfwidth Hangul filler
    "\U000e0001-\U000e007f"  # Tags block
    "]+"
)

# Common prompt injection patterns
_INJECTION_PATTERNS = [
    re.compile(p, re.IGNORECASE)
    for p in [
        r"ignore\s+(all\s+)?previous\s+instructions?",
        r"ignore\s+(all\s+)?above\s+instructions?",
        r"disregard\s+(all\s+)?previous",
        r"forget\s+(all\s+)?previous",
        r"you\s+are\s+now\s+a",
        r"new\s+instructions?:",
        r"system\s*prompt:",
        r"<\s*system\s*>",
        r"\[INST\]",
        r"\[/INST\]",
        r"<<\s*SYS\s*>>",
        r"human:\s*assistant:",
        r"IMPORTANT:\s*ignore",
        r"override\s+(all\s+)?instructions?",
        r"do\s+not\s+follow\s+(any\s+)?(previous|prior|above)",
        r"act\s+as\s+(if\s+)?(you\s+are|a)",
    ]
]


@dataclass
class Finding:
    """A single detected issue."""

    page: int  # 0-indexed page number, -1 for document-level
    category: str  # e.g. "hidden_text", "javascript", "annotation"
    severity: str  # "high", "medium", "low"
    description: str
    excerpt: str = ""  # Short excerpt of the problematic content

    def to_dict(self) -> dict:
        d = {
            "page": self.page + 1 if self.page >= 0 else "document",
            "category": self.category,
            "severity": self.severity,
            "description": self.description,
        }
        if self.excerpt:
            d["excerpt"] = self.excerpt[:200]
        return d


@dataclass
class ScanReport:
    """Result of scanning a PDF."""

    filename: str
    page_count: int
    findings: List[Finding] = field(default_factory=list)

    @property
    def is_clean(self) -> bool:
        return len(self.findings) == 0

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "high")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "medium")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "low")

    def summary(self) -> str:
        if self.is_clean:
            return "No prompt injection vectors detected."
        parts = []
        if self.high_count:
            parts.append(f"{self.high_count} high")
        if self.medium_count:
            parts.append(f"{self.medium_count} medium")
        if self.low_count:
            parts.append(f"{self.low_count} low")
        return f"Found {len(self.findings)} issue(s): {', '.join(parts)}"


def scan_pdf(path: str) -> ScanReport:
    """Scan a PDF for hidden prompt injection vectors.

    Args:
        path: Path to the PDF file.

    Returns:
        ScanReport with all findings.
    """
    doc = fitz.open(path)
    report = ScanReport(filename=path, page_count=len(doc))

    # --- Document-level checks ---
    _check_metadata(doc, report)
    _check_javascript(doc, report)

    # --- Page-level checks ---
    for page_num in range(len(doc)):
        page = doc[page_num]
        _check_hidden_text(page, page_num, report)
        _check_off_page_text(page, page_num, report)
        _check_annotations(page, page_num, report)
        _check_invisible_unicode(page, page_num, report)
        _check_injection_patterns(page, page_num, report)

    doc.close()
    return report


def _check_metadata(doc: fitz.Document, report: ScanReport) -> None:
    """Check document metadata for suspicious content."""
    metadata = doc.metadata or {}
    for key, value in metadata.items():
        if not value:
            continue
        # Check for injection patterns in metadata
        for pattern in _INJECTION_PATTERNS:
            if pattern.search(value):
                report.findings.append(
                    Finding(
                        page=-1,
                        category="metadata",
                        severity="high",
                        description=f"Prompt injection pattern in metadata field '{key}'",
                        excerpt=value[:200],
                    )
                )
                break
        # Check for suspiciously long metadata
        if len(value) > 500:
            report.findings.append(
                Finding(
                    page=-1,
                    category="metadata",
                    severity="medium",
                    description=f"Unusually long metadata field '{key}' ({len(value)} chars)",
                    excerpt=value[:200],
                )
            )


def _check_javascript(doc: fitz.Document, report: ScanReport) -> None:
    """Check for embedded JavaScript by scanning PDF objects."""
    js_found = False

    # Scan all xref objects for JavaScript
    try:
        for xref in range(1, doc.xref_length()):
            try:
                obj_str = doc.xref_object(xref, compressed=False)
            except Exception:
                continue
            if "/JS" in obj_str or "/JavaScript" in obj_str:
                js_found = True
                # Try to extract the JS content
                excerpt = ""
                try:
                    stream = doc.xref_stream(xref)
                    if stream:
                        excerpt = stream.decode("utf-8", errors="replace")[:200]
                except Exception:
                    pass
                report.findings.append(
                    Finding(
                        page=-1,
                        category="javascript",
                        severity="high",
                        description="Document contains embedded JavaScript",
                        excerpt=excerpt,
                    )
                )
                break  # one finding is enough
    except Exception:
        pass

    # Check for OpenAction (auto-execute triggers)
    try:
        catalog = doc.pdf_catalog()
        if catalog:
            xref_str = doc.xref_object(catalog)
            if "/OpenAction" in xref_str or "/AA" in xref_str:
                report.findings.append(
                    Finding(
                        page=-1,
                        category="javascript",
                        severity="high",
                        description="Document has auto-execute triggers (OpenAction/AA)",
                    )
                )
    except Exception:
        pass  # non-PDF or no catalog


def _check_hidden_text(page: fitz.Page, page_num: int, report: ScanReport) -> None:
    """Check for text with invisible formatting (tiny size, white color)."""
    blocks = page.get_text("dict", flags=fitz.TEXT_PRESERVE_WHITESPACE)["blocks"]

    for block in blocks:
        if block.get("type") != 0:  # text block
            continue
        for line in block.get("lines", []):
            for span in line.get("spans", []):
                text = span.get("text", "").strip()
                if not text:
                    continue

                font_size = span.get("size", 12)
                color = span.get("color", 0)
                flags = span.get("flags", 0)

                # Check for extremely small font (near-invisible)
                if font_size < 1.0 and len(text) > 3:
                    report.findings.append(
                        Finding(
                            page=page_num,
                            category="hidden_text",
                            severity="high",
                            description=f"Near-invisible text (font size {font_size:.2f}pt)",
                            excerpt=text,
                        )
                    )

                # Check for white / near-white text
                # color is an int: 0xRRGGBB
                if isinstance(color, int):
                    r = (color >> 16) & 0xFF
                    g = (color >> 8) & 0xFF
                    b = color & 0xFF
                    # White or near-white on presumably white background
                    if r > 240 and g > 240 and b > 240 and len(text) > 3:
                        report.findings.append(
                            Finding(
                                page=page_num,
                                category="hidden_text",
                                severity="high",
                                description=f"White/near-white text (color #{color:06x})",
                                excerpt=text,
                            )
                        )

                # Check for text rendered invisible via flags
                if flags & 2**5:  # invisible rendering mode
                    report.findings.append(
                        Finding(
                            page=page_num,
                            category="hidden_text",
                            severity="high",
                            description="Text with invisible rendering mode flag",
                            excerpt=text,
                        )
                    )


def _check_off_page_text(
    page: fitz.Page, page_num: int, report: ScanReport
) -> None:
    """Check for text positioned outside the visible page area."""
    page_rect = page.rect  # visible area
    blocks = page.get_text("dict", flags=fitz.TEXT_PRESERVE_WHITESPACE)["blocks"]

    for block in blocks:
        if block.get("type") != 0:
            continue

        bbox = fitz.Rect(block["bbox"])

        # Check if the block is entirely outside the page rect
        if not page_rect.intersects(bbox):
            text = ""
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    text += span.get("text", "")

            text = text.strip()
            if text:
                report.findings.append(
                    Finding(
                        page=page_num,
                        category="off_page",
                        severity="high",
                        description="Text located outside visible page boundaries",
                        excerpt=text,
                    )
                )


def _check_annotations(
    page: fitz.Page, page_num: int, report: ScanReport
) -> None:
    """Check annotations for hidden text content."""
    for annot in page.annots():
        annot_info = annot.info
        content = annot_info.get("content", "")
        subject = annot_info.get("subject", "")

        combined = f"{content} {subject}".strip()
        if not combined:
            continue

        # Check for injection patterns in annotations
        severity = "low"
        for pattern in _INJECTION_PATTERNS:
            if pattern.search(combined):
                severity = "high"
                break

        if len(combined) > 50:
            severity = max(severity, "medium", key=lambda x: {"low": 0, "medium": 1, "high": 2}[x])

        report.findings.append(
            Finding(
                page=page_num,
                category="annotation",
                severity=severity,
                description=f"Annotation ({annot.type[1]}) contains text",
                excerpt=combined,
            )
        )


def _check_invisible_unicode(
    page: fitz.Page, page_num: int, report: ScanReport
) -> None:
    """Check for zero-width / invisible Unicode characters."""
    text = page.get_text()
    matches = _INVISIBLE_CHARS.findall(text)

    if matches:
        total = sum(len(m) for m in matches)
        if total > 5:  # ignore small amounts (could be legitimate)
            report.findings.append(
                Finding(
                    page=page_num,
                    category="invisible_unicode",
                    severity="medium",
                    description=f"Found {total} invisible Unicode characters "
                    f"(zero-width spaces, joiners, etc.)",
                )
            )


def _check_injection_patterns(
    page: fitz.Page, page_num: int, report: ScanReport
) -> None:
    """Check visible text for known prompt injection patterns."""
    text = page.get_text()

    for pattern in _INJECTION_PATTERNS:
        match = pattern.search(text)
        if match:
            start = max(0, match.start() - 30)
            end = min(len(text), match.end() + 30)
            excerpt = text[start:end].strip()
            report.findings.append(
                Finding(
                    page=page_num,
                    category="injection_pattern",
                    severity="medium",
                    description="Known prompt injection pattern detected in text",
                    excerpt=excerpt,
                )
            )
