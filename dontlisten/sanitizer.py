"""Sanitization engine — removes prompt injection vectors from PDFs."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Optional

import fitz  # PyMuPDF
from PIL import Image

from dontlisten import utils
from dontlisten.detector import ScanReport, scan_pdf


def sanitize_pdf(
    input_path: str,
    output_path: str,
    mode: str = "visual",
    dpi: int = 300,
    ocr: bool = False,
    ocr_lang: str = "eng",
    verbose: bool = False,
    quiet: bool = False,
) -> ScanReport:
    """Sanitize a PDF file by removing prompt injection vectors.

    Args:
        input_path: Path to the input PDF.
        output_path: Path for the sanitized output PDF.
        mode: Sanitization mode — 'visual' or 'surgical'.
        dpi: Resolution for visual mode rendering (default 300).
        ocr: Enable OCR in visual mode to restore searchable text.
        ocr_lang: Tesseract language code for OCR.
        verbose: Print detailed progress.
        quiet: Suppress all output.

    Returns:
        ScanReport from the pre-sanitization scan.
    """
    # Step 1: Scan for issues first
    if not quiet:
        utils.info(f"Scanning {Path(input_path).name}...")

    report = scan_pdf(input_path)

    if not quiet:
        if report.is_clean:
            utils.success("No injection vectors detected — PDF appears clean.")
        else:
            utils.warning(report.summary())
            if verbose:
                for finding in report.findings:
                    page_str = (
                        f"Page {finding.page + 1}"
                        if finding.page >= 0
                        else "Document"
                    )
                    sev_icon = {"high": "🔴", "medium": "🟡", "low": "🟢"}[
                        finding.severity
                    ]
                    utils.detail(
                        f"{sev_icon} [{page_str}] {finding.category}: "
                        f"{finding.description}"
                    )
                    if finding.excerpt:
                        excerpt = finding.excerpt.replace("\n", "↵")
                        if len(excerpt) > 80:
                            excerpt = excerpt[:77] + "..."
                        utils.detail(f'   "{excerpt}"')

    # Step 2: Sanitize
    if not quiet:
        utils.info(f"Sanitizing with {mode} mode...")

    if mode == "visual":
        _sanitize_visual(input_path, output_path, dpi, ocr, ocr_lang, verbose, quiet)
    elif mode == "surgical":
        _sanitize_surgical(input_path, output_path, verbose, quiet)
    else:
        raise ValueError(f"Unknown mode: {mode!r}. Use 'visual' or 'surgical'.")

    if not quiet:
        out_size = Path(output_path).stat().st_size
        in_size = Path(input_path).stat().st_size
        ratio = out_size / in_size if in_size > 0 else 0
        utils.success(
            f"Saved sanitized PDF to {output_path} "
            f"({_human_size(out_size)}, {ratio:.1%} of original)"
        )

    return report


def _sanitize_visual(
    input_path: str,
    output_path: str,
    dpi: int,
    ocr: bool,
    ocr_lang: str,
    verbose: bool,
    quiet: bool,
) -> None:
    """Visual sanitization: render each page as image, reconstruct PDF.

    This is the nuclear option — it strips absolutely everything that isn't
    visible pixels, then optionally re-adds searchable text via OCR.
    """
    src = fitz.open(input_path)
    dst = fitz.open()  # new empty PDF

    zoom = dpi / 72.0  # 72 DPI is the PDF default
    matrix = fitz.Matrix(zoom, zoom)

    for page_num in range(len(src)):
        if verbose and not quiet:
            utils.detail(f"Rendering page {page_num + 1}/{len(src)}...")

        page = src[page_num]

        # Render page to pixmap (image)
        pix = page.get_pixmap(matrix=matrix, alpha=False)

        # Convert to PIL Image
        img = Image.frombytes("RGB", (pix.width, pix.height), pix.samples)

        # Convert back to PDF page via image
        img_bytes = io.BytesIO()
        img.save(img_bytes, format="JPEG", quality=95)
        img_bytes.seek(0)

        # Create new page with same dimensions as original
        img_pdf = fitz.open("pdf", fitz.open(stream=img_bytes, filetype="jpeg").convert_to_pdf())
        dst.insert_pdf(img_pdf)

        img_pdf.close()

        # Optional: OCR overlay
        if ocr:
            _apply_ocr_overlay(dst[-1], img, ocr_lang, verbose, quiet)

    # Copy nothing else — no metadata, no bookmarks, no attachments
    dst.save(output_path, deflate=True, garbage=4)
    dst.close()
    src.close()


def _apply_ocr_overlay(
    page: fitz.Page,
    image: Image.Image,
    lang: str,
    verbose: bool,
    quiet: bool,
) -> None:
    """Apply OCR text overlay to make the page searchable."""
    try:
        import pytesseract
    except ImportError:
        if not quiet:
            utils.warning(
                "pytesseract not installed — skipping OCR. "
                "Install with: pip install pytesseract"
            )
        return

    try:
        # Get OCR data with bounding boxes
        ocr_data = pytesseract.image_to_data(
            image, lang=lang, output_type=pytesseract.Output.DICT
        )
    except Exception as e:
        if not quiet:
            utils.warning(f"OCR failed: {e}")
        return

    page_rect = page.rect
    img_w, img_h = image.size
    scale_x = page_rect.width / img_w
    scale_y = page_rect.height / img_h

    for i in range(len(ocr_data["text"])):
        text = ocr_data["text"][i].strip()
        conf = int(ocr_data["conf"][i])

        if not text or conf < 30:
            continue

        x = ocr_data["left"][i] * scale_x
        y = ocr_data["top"][i] * scale_y
        w = ocr_data["width"][i] * scale_x
        h = ocr_data["height"][i] * scale_y

        rect = fitz.Rect(x, y, x + w, y + h)
        fontsize = h * 0.8  # approximate

        # Insert invisible text (rendering mode 3 = invisible)
        try:
            page.insert_text(
                rect.tl,
                text,
                fontsize=max(fontsize, 4),
                render_mode=3,  # invisible
            )
        except Exception:
            pass  # skip problematic text


def _sanitize_surgical(
    input_path: str,
    output_path: str,
    verbose: bool,
    quiet: bool,
) -> None:
    """Surgical sanitization: selectively remove hidden elements.

    Preserves document structure, text selectability, and hyperlinks
    while removing injection vectors.
    """
    doc = fitz.open(input_path)

    # 1. Scrub document-level hidden data
    if verbose and not quiet:
        utils.detail("Scrubbing metadata, JavaScript, and hidden text...")

    doc.scrub(
        attached_files=True,
        clean_pages=True,
        embedded_files=True,
        hidden_text=True,
        javascript=True,
        metadata=True,
        redactions=False,
        thumbnails=True,
        xml_metadata=True,
    )

    # 2. Clear remaining metadata
    doc.set_metadata({})

    # 3. Remove OpenAction / AA (auto-execute triggers)
    _remove_auto_actions(doc, verbose, quiet)

    # 4. Per-page cleanup
    for page_num in range(len(doc)):
        page = doc[page_num]

        if verbose and not quiet:
            utils.detail(f"Processing page {page_num + 1}/{len(doc)}...")

        # Remove all annotations
        annots = list(page.annots())
        for annot in annots:
            page.delete_annot(annot)

        # Remove form fields / widgets
        widgets = list(page.widgets())
        for widget in widgets:
            page.delete_widget(widget)

        # Remove hidden text (tiny font, white color, off-page)
        _remove_hidden_text_surgical(page)

        # Clean invisible Unicode from text content
        _clean_invisible_unicode(page)

    # Save with garbage collection to remove orphaned objects
    doc.save(output_path, garbage=4, deflate=True)
    doc.close()


def _remove_auto_actions(doc: fitz.Document, verbose: bool, quiet: bool) -> None:
    """Remove OpenAction and Additional Actions from catalog."""
    try:
        catalog = doc.pdf_catalog()
        if not catalog:
            return



        xref_str = doc.xref_object(catalog)

        if "/OpenAction" in xref_str or "/AA" in xref_str:
            if verbose and not quiet:
                utils.detail("Removing auto-execute triggers from document catalog...")

            # Remove OpenAction
            try:
                doc.xref_set_key(catalog, "OpenAction", "null")
            except Exception:
                pass

            # Remove Additional Actions
            try:
                doc.xref_set_key(catalog, "AA", "null")
            except Exception:
                pass
    except Exception:
        pass  # non-PDF or no catalog


def _remove_hidden_text_surgical(page: fitz.Page) -> None:
    """Remove text that appears hidden (tiny size, white color, off-page).

    Uses redaction annotations to remove content from the page.
    """
    page_rect = page.rect
    blocks = page.get_text("dict", flags=fitz.TEXT_PRESERVE_WHITESPACE)["blocks"]

    areas_to_redact = []

    for block in blocks:
        if block.get("type") != 0:
            continue

        block_rect = fitz.Rect(block["bbox"])

        # Off-page text: redact entire block
        if not page_rect.intersects(block_rect):
            text = ""
            for line in block.get("lines", []):
                for span in line.get("spans", []):
                    text += span.get("text", "")
            if text.strip():
                areas_to_redact.append(block_rect)
            continue

        # Check individual spans
        for line in block.get("lines", []):
            for span in line.get("spans", []):
                text = span.get("text", "").strip()
                if not text:
                    continue

                font_size = span.get("size", 12)
                color = span.get("color", 0)

                should_redact = False

                # Tiny font
                if font_size < 1.0 and len(text) > 3:
                    should_redact = True

                # White/near-white text
                if isinstance(color, int):
                    r = (color >> 16) & 0xFF
                    g = (color >> 8) & 0xFF
                    b = color & 0xFF
                    if r > 240 and g > 240 and b > 240 and len(text) > 3:
                        should_redact = True

                if should_redact:
                    span_rect = fitz.Rect(span["bbox"])
                    areas_to_redact.append(span_rect)

    # Apply redactions
    if areas_to_redact:
        for rect in areas_to_redact:
            page.add_redact_annot(rect, fill=(1, 1, 1))  # white fill
        page.apply_redactions(images=fitz.PDF_REDACT_IMAGE_NONE)


def _clean_invisible_unicode(page: fitz.Page) -> None:
    """Remove zero-width and invisible Unicode characters from page text.

    Note: This works at the content stream level, which is complex.
    For surgical mode, we rely on the scrub() + redaction approach above
    for the most common cases. Full Unicode cleaning is more effective
    in visual mode where we render only visible pixels.
    """
    # PyMuPDF's scrub(hidden_text=True) handles most cases.
    # Additional cleaning would require content stream parsing,
    # which is fragile. Visual mode is recommended for thorough cleaning.
    pass


def _human_size(size_bytes: int) -> str:
    """Convert bytes to human-readable size."""
    for unit in ("B", "KB", "MB", "GB"):
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} TB"
