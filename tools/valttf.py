import sys, os
from fontTools.ttLib import TTFont
d = sys.argv[1]
for f in sorted(os.listdir(d)):
    if not f.lower().endswith('.ttf'): continue
    p = os.path.join(d, f)
    try:
        ft = TTFont(p, checkChecksums=2)
        bad = ft.getReverseGlyphMap() and None
        names = {r.nameID: str(r) for r in ft['name'].names if r.nameID in (1,2,4,6)}
        cm = ft.getBestCmap()
        glyf = ft['glyf']
        print(f"{f}")
        print(f"   tables : {len(ft.keys())} -> {'glyf' in ft and 'glyf OK' or 'NO GLYF'}  {'CFF ' in ft and 'CFF STILL PRESENT' or ''}")
        print(f"   family : {names.get(1)} | {names.get(2)} | {names.get(4)}")
        print(f"   glyphs : {len(cm)} cmap, numGlyphs={ft['maxp'].numGlyphs}, order={len(ft.getGlyphOrder())}")
        print(f"   upem   : {ft['head'].unitsPerEm}  locaFmt={ft['head'].indexToLocFormat}")
        # try compiling the glyf table the way a rasteriser would
        from fontTools.pens.boundsPen import BoundsPen
        gs = ft.getGlyphSet()
        bp = BoundsPen(gs)
        gs['A'].draw(bp)
        print(f"   glyph A bounds: {bp.bounds}")
    except Exception as e:
        print(f"{f}\n   *** BROKEN: {type(e).__name__}: {e}")
