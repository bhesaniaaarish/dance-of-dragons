# Whitepaper PDF generation

Author: Aarish Bhesania

Source: `docs/whitepaper.md`. Output: `docs/whitepaper.pdf`.

Generate with pandoc when available:

```bash
pandoc docs/whitepaper.md -o docs/whitepaper.pdf
```

Or with a Python Markdown-to-PDF tool of your choice. Regenerate after every
whitepaper change and commit the PDF with the Markdown. On 2026-12-26 no PDF
tooling was available in the working environment, so the Markdown whitepaper
was updated and this generation step recorded; the existing PDF remains in
place until regenerated.
