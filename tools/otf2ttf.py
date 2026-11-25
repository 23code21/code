#!/usr/bin/env python3
"""Convert CFF-flavoured OpenType (.otf) to TrueType-outline (.ttf).

Chrome's PDF printer embeds CFF fonts as Type3 (glyph outlines as PDF path
operators): not searchable, not selectable, flagged by PDF validators. TrueType
outlines get embedded natively as /FontFile2. This converts in place.
"""
import sys
import os
from fontTools.ttLib import TTFont, newTable
from fontTools.ttLib.tables._g_l_y_f import table__g_l_y_f
from fontTools.pens.cu2quPen import Cu2QuPen
from fontTools.pens.ttGlyphPen import TTGlyphPen

MAX_ERR = 1.0  # units per em; SF Pro is 1000 upem so this is very tight


def convert(src, dst):
    font = TTFont(src, recalcBBoxes=True, recalcTimestamp=False)
    if "glyf" in font:
        print(f"  skip (already TrueType): {os.path.basename(src)}")
        return False

    glyph_order = font.getGlyphOrder()
    glyph_set = font.getGlyphSet()
    upem = font["head"].unitsPerEm
    max_err = MAX_ERR * upem / 1000.0

    glyf = newTable("glyf")
    glyf.glyphOrder = glyph_order
    glyf.glyphs = {}

    for name in glyph_order:
        glyph = glyph_set[name]
        tt_pen = TTGlyphPen(glyph_set)
        cu2qu = Cu2QuPen(tt_pen, max_err=max_err, reverse_direction=True)
        try:
            glyph.draw(cu2qu)
        except Exception as exc:  # keep a blank glyph rather than abort
            print(f"    ! {name}: {exc}")
        glyf.glyphs[name] = tt_pen.glyph()

    font["glyf"] = glyf

    # loca MUST exist before saving: without it the sfnt directory ends up
    # without a loca entry, the font is invalid and every browser silently
    # falls back to the next family in the stack.
    loca = newTable("loca")
    loca.glyphOrder = glyph_order
    font["loca"] = loca
    # indexToLocFormat is chosen by the glyf compiler based on the real data

    # maxp must describe the new glyf table
    maxp = font["maxp"]
    maxp.tableVersion = 0x00010000
    maxp.numGlyphs = len(glyph_order)
    for attr, default in (
        ("maxPoints", 0), ("maxContours", 0), ("maxCompositePoints", 0),
        ("maxCompositeContours", 0), ("maxZones", 2), ("maxTwilightPoints", 0),
        ("maxStorage", 0), ("maxFunctionDefs", 0), ("maxInstructionDefs", 0),
        ("maxStackElements", 0), ("maxSizeOfInstructions", 0),
        ("maxComponentElements", 0), ("maxComponentDepth", 0),
    ):
        if not hasattr(maxp, attr):
            setattr(maxp, attr, default)
    maxp.maxZones = 1  # no twilight zone after conversion

    # drop the CFF payload, mark sfntVersion as TrueType
    if "CFF " in font:
        del font["CFF "]
    font.sfntVersion = "\x00\x01\x00\x00"

    font.save(dst)
    return True


def main(folder):
    files = sorted(f for f in os.listdir(folder) if f.lower().endswith(".otf"))
    if not files:
        print("no .otf files found")
        return 1
    for f in files:
        src = os.path.join(folder, f)
        dst = os.path.join(folder, f[:-4] + ".ttf")
        try:
            did = convert(src, dst)
            if did:
                print(f"  OK   {f} -> {os.path.basename(dst)} "
                      f"({os.path.getsize(dst)/1024:.0f} KB)")
        except Exception as exc:
            print(f"  FAIL {f}: {exc}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "fonts"))