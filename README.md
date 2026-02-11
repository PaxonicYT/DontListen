# 🛡️ DontListen

**Remove prompt injections from PDF files — make your documents safe for LLM processing.**

[![Python 3.9+](https://img.shields.io/badge/python-3.9+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

PDFs can carry **hidden prompt injections** — invisible text, embedded JavaScript, manipulated metadata, and more — that trick AI systems into following malicious instructions. **DontListen** sanitizes your PDFs by stripping all these attack vectors, making documents safe for LLMs, RAG pipelines, and AI-powered workflows.

## 🎯 What It Detects & Removes

| Attack Vector | Description | Detected | Removed |
|---|---|:---:|:---:|
| **Invisible Text** | White-on-white, zero-size fonts | ✅ | ✅ |
| **Off-Page Text** | Content outside visible page boundaries | ✅ | ✅ |
| **Hidden Layers** | Optional content groups, invisible layers | ✅ | ✅ |
| **JavaScript** | Embedded scripts, auto-execute triggers | ✅ | ✅ |
| **Metadata Injection** | Malicious instructions in document properties | ✅ | ✅ |
| **Annotations** | Hidden text in comments, form fields | ✅ | ✅ |
| **Invisible Unicode** | Zero-width spaces, joiners, invisible chars | ✅ | ✅ |
| **Injection Patterns** | Known prompt override phrases | ✅ | ✅ |
| **Malicious Fonts** | Glyphs mapped to blank characters | ✅ | ✅ |

## 📦 Installation

```bash
# Install from source
git clone https://github.com/PaxonicYT/DontListen.git
cd DontListen
pip install .

# Or install in development mode
pip install -e .

# With OCR support (requires Tesseract system package)
pip install -e ".[ocr]"
```

### System Dependencies

For **OCR support** (optional), install Tesseract:

```bash
# Ubuntu/Debian
sudo apt install tesseract-ocr

# macOS
brew install tesseract

# Windows
# Download from https://github.com/tesseract-ocr/tesseract
```

## 🚀 Quick Start

```bash
# Sanitize a PDF (visual mode, most secure)
dontlisten document.pdf

# Scan only — don't modify, just report issues
dontlisten document.pdf --scan-only -v

# Use surgical mode (faster, preserves text selectability)
dontlisten document.pdf --mode surgical

# Visual mode with OCR (preserves searchable text)
dontlisten document.pdf --ocr --ocr-lang deu

# Specify output file
dontlisten document.pdf -o clean_document.pdf

# Batch process an entire directory
dontlisten --batch ./incoming_pdfs/ -o ./clean_pdfs/
```

## ⚙️ Sanitization Modes

### 🖼️ Visual Mode (Default — Most Secure)

Renders each page as a high-resolution image and reconstructs the PDF from scratch. This is the **nuclear option** — it eliminates *everything* that isn't visible pixels.

```bash
dontlisten document.pdf --mode visual --dpi 300
```

| Pros | Cons |
|---|---|
| ✅ Removes *all* hidden content | ❌ Larger file size |
| ✅ Defeats even novel attacks | ❌ Loses text selectability* |
| ✅ No injection can survive | ❌ Slower processing |

*\*Use `--ocr` to restore searchable text via Tesseract OCR*

### 🔬 Surgical Mode (Faster)

Selectively removes known injection vectors while preserving document structure, hyperlinks, and text selectability.

```bash
dontlisten document.pdf --mode surgical
```

| Pros | Cons |
|---|---|
| ✅ Preserves text selectability | ❌ May miss novel attacks |
| ✅ Smaller output files | ❌ Less thorough |
| ✅ Faster processing | ❌ Complex PDFs may retain hidden content |
| ✅ Keeps hyperlinks & bookmarks | |

### Which Mode Should I Use?

- **High-security / untrusted sources** → `visual` (default)
- **Internal documents / speed matters** → `surgical`
- **Need searchable text** → `visual --ocr` or `surgical`

## 📖 CLI Reference

```
usage: dontlisten [-h] [-o OUTPUT] [-m {visual,surgical}] [--dpi DPI]
                  [--ocr] [--ocr-lang OCR_LANG] [--scan-only]
                  [--batch DIR] [-v] [-q] [--version]
                  [input]

Arguments:
  input                    Input PDF file to sanitize

Options:
  -o, --output PATH        Output file or directory (default: <input>_sanitized.pdf)
  -m, --mode MODE          Sanitization mode: visual or surgical (default: visual)
  --dpi DPI                Resolution for visual mode (default: 300)
  --ocr                    Enable OCR in visual mode (requires Tesseract)
  --ocr-lang LANG          Tesseract language code (default: eng)
  --scan-only              Only scan and report, don't sanitize
  --batch DIR              Process all PDFs in a directory
  -v, --verbose            Show detailed findings
  -q, --quiet              Suppress all output except errors
  --version                Show version number
```

## 🐍 Python API

```python
from dontlisten.sanitizer import sanitize_pdf
from dontlisten.detector import scan_pdf

# Scan a PDF for issues
report = scan_pdf("document.pdf")
print(f"Found {len(report.findings)} issues")
for finding in report.findings:
    print(f"  [{finding.severity}] {finding.description}")

# Sanitize a PDF
report = sanitize_pdf(
    input_path="document.pdf",
    output_path="clean.pdf",
    mode="visual",  # or "surgical"
    dpi=300,
    ocr=False,
)
```

## 🤝 Contributing

Contributions are welcome! Here's how to get started:

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Install dev dependencies: `pip install -e ".[dev]"`
4. Make your changes
5. Run tests: `pytest tests/ -v`
6. Submit a pull request

### Ideas for Contributions

- Additional injection pattern detection rules
- Support for more OCR engines
- PDF/A output format
- GUI interface
- Docker image
- CI/CD pipeline

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

<p align="center">
  <b>DontListen</b> — Because your AI shouldn't follow hidden instructions. 🛡️
</p>
