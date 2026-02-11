"""Command-line interface for DontListen."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List

from dontlisten import __version__, utils
from dontlisten.detector import scan_pdf
from dontlisten.sanitizer import sanitize_pdf


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dontlisten",
        description=(
            "🛡️  DontListen — Remove prompt injections from PDF files.\n\n"
            "Sanitizes PDFs by detecting and removing hidden text, JavaScript,\n"
            "metadata, annotations, and other vectors used to inject prompts\n"
            "into LLMs and RAG systems."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  %(prog)s document.pdf                        Sanitize with visual mode (default)\n"
            "  %(prog)s document.pdf -o clean.pdf           Specify output file\n"
            "  %(prog)s document.pdf -m surgical            Use surgical mode (faster)\n"
            "  %(prog)s document.pdf --mode visual --ocr    Visual mode with OCR\n"
            "  %(prog)s document.pdf --scan-only            Only scan, don't modify\n"
            "  %(prog)s --batch ./pdfs/ -o ./clean/         Batch process a directory\n"
        ),
    )

    parser.add_argument(
        "input",
        nargs="?",
        help="Input PDF file to sanitize",
    )

    parser.add_argument(
        "-o",
        "--output",
        help=(
            "Output file path. Default: <input>_sanitized.pdf. "
            "For batch mode, specify a directory."
        ),
    )

    parser.add_argument(
        "-m",
        "--mode",
        choices=["visual", "surgical"],
        default="visual",
        help="Sanitization mode (default: visual)",
    )

    parser.add_argument(
        "--dpi",
        type=int,
        default=300,
        help="Resolution for visual mode rendering (default: 300)",
    )

    parser.add_argument(
        "--ocr",
        action="store_true",
        help="Enable OCR in visual mode to restore searchable text (requires Tesseract)",
    )

    parser.add_argument(
        "--ocr-lang",
        default="eng",
        help="Tesseract OCR language code (default: eng). Use 'deu' for German.",
    )

    parser.add_argument(
        "--scan-only",
        action="store_true",
        help="Only scan and report findings, don't sanitize",
    )

    parser.add_argument(
        "--batch",
        metavar="DIR",
        help="Process all PDF files in a directory",
    )

    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Verbose output with detailed findings",
    )

    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress all output except errors",
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    return parser


def _get_output_path(input_path: str, output: str | None) -> str:
    """Determine the output path for a sanitized PDF."""
    if output:
        out = Path(output)
        if out.is_dir():
            return str(out / f"{Path(input_path).stem}_sanitized.pdf")
        return output
    p = Path(input_path)
    return str(p.parent / f"{p.stem}_sanitized.pdf")


def _collect_pdfs(directory: str) -> List[str]:
    """Collect all PDF files from a directory."""
    d = Path(directory)
    if not d.is_dir():
        utils.error(f"Not a directory: {directory}")
        sys.exit(1)
    pdfs = sorted(str(f) for f in d.glob("*.pdf"))
    if not pdfs:
        utils.error(f"No PDF files found in {directory}")
        sys.exit(1)
    return pdfs


def _run_scan_only(input_path: str, verbose: bool, quiet: bool) -> int:
    """Scan a PDF and print the report. Returns exit code."""
    report = scan_pdf(input_path)

    if quiet:
        return 0 if report.is_clean else 1

    if report.is_clean:
        utils.success(f"{Path(input_path).name}: Clean — no issues found ✓")
        return 0

    utils.warning(f"{Path(input_path).name}: {report.summary()}")

    if verbose:
        for finding in report.findings:
            page_str = (
                f"Page {finding.page + 1}" if finding.page >= 0 else "Document"
            )
            sev_colors = {"high": "🔴", "medium": "🟡", "low": "🟢"}
            icon = sev_colors[finding.severity]
            utils.detail(
                f"{icon} [{page_str}] {finding.category}: {finding.description}"
            )
            if finding.excerpt:
                excerpt = finding.excerpt.replace("\n", "↵")
                if len(excerpt) > 100:
                    excerpt = excerpt[:97] + "..."
                utils.detail(f'   "{excerpt}"')

    return 1


def main(argv: list[str] | None = None) -> None:
    """Main entry point."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    # Validate arguments
    if not args.input and not args.batch:
        parser.print_help()
        sys.exit(1)

    if args.verbose and args.quiet:
        utils.error("Cannot use --verbose and --quiet together")
        sys.exit(1)

    if not args.quiet:
        utils.banner()

    # Batch mode
    if args.batch:
        pdfs = _collect_pdfs(args.batch)
        if not args.quiet:
            utils.header(f"Batch processing {len(pdfs)} PDF files...")

        # Prepare output directory
        out_dir = Path(args.output) if args.output else Path(args.batch) / "sanitized"
        out_dir.mkdir(parents=True, exist_ok=True)

        issues_found = 0
        for pdf_path in pdfs:
            if args.scan_only:
                exit_code = _run_scan_only(pdf_path, args.verbose, args.quiet)
                issues_found += exit_code
            else:
                output_path = str(out_dir / f"{Path(pdf_path).stem}_sanitized.pdf")
                report = sanitize_pdf(
                    input_path=pdf_path,
                    output_path=output_path,
                    mode=args.mode,
                    dpi=args.dpi,
                    ocr=args.ocr,
                    ocr_lang=args.ocr_lang,
                    verbose=args.verbose,
                    quiet=args.quiet,
                )
                if not report.is_clean:
                    issues_found += 1

        if not args.quiet:
            utils.header("Done!")
            if args.scan_only:
                if issues_found:
                    utils.warning(
                        f"{issues_found}/{len(pdfs)} files have potential issues"
                    )
                else:
                    utils.success("All files appear clean ✓")
            else:
                utils.success(
                    f"Processed {len(pdfs)} files → {out_dir}/"
                )

        sys.exit(1 if issues_found and args.scan_only else 0)

    # Single file mode
    input_path = args.input
    if not Path(input_path).exists():
        utils.error(f"File not found: {input_path}")
        sys.exit(1)

    if not Path(input_path).suffix.lower() == ".pdf":
        utils.error(f"Not a PDF file: {input_path}")
        sys.exit(1)

    if args.scan_only:
        exit_code = _run_scan_only(input_path, args.verbose, args.quiet)
        sys.exit(exit_code)

    output_path = _get_output_path(input_path, args.output)
    sanitize_pdf(
        input_path=input_path,
        output_path=output_path,
        mode=args.mode,
        dpi=args.dpi,
        ocr=args.ocr,
        ocr_lang=args.ocr_lang,
        verbose=args.verbose,
        quiet=args.quiet,
    )


if __name__ == "__main__":
    main()
