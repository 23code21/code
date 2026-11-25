# REGALYON — CONTENT3

**Fifty standalone social posts · 16:9 · English · no numbering, no domain, no corner text**

---

## What is in this folder

| File | What it is |
| --- | --- |
| `CONTENT3.pdf` | The master. 50 pages, one post per page, 80 × 45 in (5760 × 3240 pt), vector type, 8K-computed grounds. |
| `jpg-4k/page-01.jpg … page-50.jpg` | Every page of that PDF rasterised at **3840 × 2160**, JPEG quality 100, 4:4:4 chroma. |
| `jpg-8k/page-01.jpg … page-50.jpg` | The same frames at **7680 × 4320**. |
| `contact-sheet.jpg` | All fifty frames on one sheet, for review. |
| `post-copy.md` | The exact text of every post, in reading order. |

The JPEGs are rendered **out of the PDF**, not out of the source document, so each
image is exactly the page it came from — same type, same colour, same layout. The
4K set is a LANCZOS reduction of the 8K raster, so every delivered pixel is a
proper average of four rendered pixels: type edges, 1 px hairlines and the glass
gradients arrive clean.

---

## The system

* **Type** — SF Pro Display for headlines (Black / Heavy / Bold / Medium /
  Regular), SF Pro Text for everything that reads as language, Cascadia Mono for
  the machine's own words: eyebrows, pills, commands. One scale, no exceptions.
* **Colour** — black, white and the greys between them. Nothing else carries
  hue. Emphasis is a value jump, never a colour, which is what makes a
  monochrome read as restraint instead of as a style.
* **Ground** — a near-black sheet (`#050506`) and a warm paper sheet
  (`#F4F3F0`), alternating so the feed has a pulse. One frame carries a
  different light source, so fifty dark frames never read as one long frame.
* **Material** — Apple liquid glass on three frames only: a translucent sheet,
  a rim that is bright at the top and quiet at the bottom, one specular sweep,
  one soft shadow.
* **The mark** — the REGALYON mark from the project folder, rebuilt into a clean
  alpha matte (the two black squares at the circle crossings in the source file
  were generation artefacts; they are inpainted, the strokes now run through the
  crossings). It is used as a mask, so it paints **white on ink and black on
  paper** — never a tint, never a gradient, never another colour. It sits in the
  lockup on every frame and is whispered behind the type on two.
* **Resolution** — the deck is authored at 1920 × 1080 and the whole coordinate
  system is multiplied to 7680 × 4320 before printing, so gradients, hairlines,
  grain and glass are computed at 8K rather than upscaled from 1K. Type stays
  vector in the PDF.

---

## The claim

Every number on these frames is traceable to the repository as it stands today.
Nothing is claimed that the code does not do — and the work that is not finished
is named on frame 29, in the same post as the good news. That is deliberate:
the brief is trust, and trust is built from the seam, not from the gloss.

| On the frame | Where it comes from |
| --- | --- |
| 390,000 lines · 242 files | the workspace, measured |
| 7,325 test functions | `#[test]` / `#[tokio::test]` across crates and apps |
| 194 declared · 144 reachable · 44 staged · 0 unaccounted | `docs/verification/module-surface-check.js` |
| 178 gate scripts · 446 evidence files | `docs/verification/` |
| 109 backend commands · 66 called by the UI · 0 failures | `docs/verification/ui-surface-check.js` |
| 24 boundary shapes · 9 injection strings | the Phase-1 proof's adversarial stages |
| 5 evidence statuses · 5 isolation tiers · 4 ticket properties · 4 chain verdicts | the engine |

---

## Rebuilding

The source lives in `../C3R/`.

```powershell
cd ..\C3R
node build.mjs                 # deck.html (1x) + deck8k.html (8K)
node qa.mjs                    # overflow, clipping, over-wrap, lockup collision
node render-pdf.mjs ..\READY\CONTENT3.pdf
py  pdf2jpg.py  ..\READY\CONTENT3.pdf ..\READY
py  contact.py   ..\READY\jpg-4k ..\READY\contact-sheet.jpg
node copy-sheet.mjs deck.html post-copy.md
py  deliver.py
```

`qa.mjs` has to come back clean before anything ships: it loads all fifty
frames in Chrome and fails on any element that leaves the frame, any text that
overflows its box, any headline that wrapped further than the author wrote, and
any content that collides with the lockup.

---

## Notes

* Chrome's print path drops a CSS mask that sits on an element with opacity —
  the watermark frame would have printed as a slab. The watermark is therefore
  an `<img>`, and the lockup mark keeps its mask because it carries no opacity.
* A CSS mask is a CORS-clean resource, so the mark is inlined into the stylesheet
  as a data URI. It is substituted **after** the pixel scaler runs; base64 can
  contain digit+`px` sequences and would otherwise be rewritten.
* The previous IMPERCEBLE deliverable that lived in this folder is preserved in
  `../_archive/imperceble-content3/`.
* A mirror of this folder is written to `C:\SYSTEME\MYLO\CONTENTLOL\READY`.
