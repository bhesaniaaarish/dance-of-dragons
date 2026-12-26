# Design: Opaline 3 presentation layer

Author: Aarish Bhesania

Dance of Dragons documents use Opaline 3 with neutral branding. The emblem, colours and type in [Brand](brand.md) stay as they are. Opaline governs layout, glass components, diagrams and document structure around them.

## Palette

| Token | Use |
|---|---|
| Clean white | default page ground, light mode |
| Navy family | dark mode ground, deep glass parts, table headings, chart bars |
| Orange | the one highlight, or a warning |
| Green | live, done, good end |
| Teal rim | decisions |
| Gold (brand) | emblem ring, rules, primary accent in brand contexts |
| Fire (brand) | glow and emphasis, sparingly |

Unbranded work takes its seed colour from the subject. Pink and purple stay out unless asked for. A page of all-blue boxes is a fault.

## Glass components

- Ordinary boxes and actors: clear white glass, dark rim, dark words, round lens icon.
- Only the main part: deep midnight glass, white words.
- The one highlight: orange glass. Decisions: teal rim. Good ends: green rim.
- Dark pages: the same parts on frosted white sheets over navy. Only title, lead line and side facts sit on the dark ground.
- Glass is physics: thickness, far and near shadow, lit top edge, bevel, light bending at the rim, return light at the foot, one fine inner line. A flat rectangle of one colour is a fault.
- Fine silk lines on the first and last page only. No pattern, line or texture ever runs over a card, box, diagram or chart.
- Code and sample messages: light words on a near-black card with a title bar, in both modes. Never on white or a pale tint.

## Typography

- Calibri Light for titles and figures, Calibri for body, Consolas for code. Georgia titles only for a formal paper.
- Large and quiet: one big word or figure, names at 20 pt or more, sentences at 17 to 20 pt. Small type only in footers and dense technical drawings, never under 9.5 pt. Split a page before shrinking its words.
- Titles state the finding. Short labels: a name of one to three words, a detail of up to five.
- No em or en dashes.

## Document structure

- First page: logo, title and document details only. No summary, no figures, no card.
- Contents follow in longer files. Logo and page number on every page.
- Word pages stand upright, portrait on every page unless landscape is asked for.
- Prefer a drawing to a table. Two tables in a row means one wants to be cards, a comparison or a sequence.
- Every diagram box carries a line icon behind a round glass lens and, where it helps, a foot line with the one fact that matters.

## README banners and diagrams

- Banner: emblem centred on navy or night ground, gold ring clear space of one tenth of its diameter, title in display type, one lead line. No scenery behind the words.
- Diagrams: clear glass actors, one deep main part, orange only for the single highlight, labelled arrows with a small icon per message.
- Tables: deep glass headings, clear rows, gold rules in brand contexts.

## Whitepaper PDF

The Markdown whitepaper is the source. Regenerate the PDF with Opaline styling:

1. Author content as one JSON file for the Opaline engine, neutral branding, light mode, portrait pages.
2. Build: `python3 opaline.py build content.json --light --to pdf --out out --name Whitepaper`
3. Check: `python3 opaline.py check out/Whitepaper.pdf` and open every page as a picture. Fix overflow in the content, not the checker.
4. Replace `docs/whitepaper.pdf` only when the build ends with nothing to look at and cover plus densest pages pass visual review.

Until that build is run, the existing PDF stays untouched and the Markdown remains authoritative.


## Whitepaper v3

The current whitepaper PDF (`docs/whitepaper.pdf`) is the Opaline v3 edition:
navy deep-glass cover and conclusion, silk lines on first and last pages, glass
cards, stat chips, flow and matrix diagrams, designed tables, code on near-black
cards, footers with page numbers, and the original two-dragons logo unchanged.
It is generated from `docs/whitepaper.md`, which remains the content source;
the PDF and Markdown carry the same sections, including the super-army
enhancement and MCP integration sections. Neutral branding only.
