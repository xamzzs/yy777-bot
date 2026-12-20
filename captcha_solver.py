#!/usr/bin/env python3
"""Captcha auto-solver for YY777 (5-glyph captchas: digits or a-b=? math).

Approach (verified on live samples 2026-12-14): every glyph is drawn in its
own solid color on a pale background; the two noise lines span the whole
width. So: quantize colors -> drop background/line/full-width/tiny clusters ->
split clusters by x-gaps -> order glyphs left-to-right -> normalize each to
a fixed bitmap -> k-NN against a template library seeded from labeled
samples. If the read matches '<d><op><d>=?' the answer is the math result,
otherwise the 5 digits themselves.
"""
import os
from PIL import Image

GLYPH_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "captcha_glyphs")
NORM_W, NORM_H = 16, 24
QUANT = 32          # color quantization step (8 levels/channel)
MIN_CLUSTER = 25    # px; smaller = noise
MAX_SPAN = 60       # px; wider = a noise line crossing the image
MAX_GLYPH_W = 26    # px; wider = two glyphs fused -> split at min-ink column

def _safechar(ch):
    return {"?": "qm", "-": "mn", "=": "eq", "+": "pl", "*": "ti",
            "x": "ti", "/": "sl"}.get(ch, ch)

def _quant(v, q=QUANT):
    return (v[0] // q, v[1] // q, v[2] // q)

def _glyph_bitmaps(im):
    """PIL RGB image -> ordered list of (x0, x1, y0, y1, ink-set) glyphs.

    Every captcha has exactly 5 glyphs; each glyph is a solid color blob;
    noise lines span the whole width. Strategy: split color clusters on x
    gaps, then FORCE the group count to 5 -- merge the closest pair while
    over-split, split the widest group at its lightest column while
    under-split. This makes segmentation independent of threshold luck."""
    w, h = im.size
    px = im.load()
    clusters = {}
    for y in range(h):
        for x in range(w):
            r, g, b = px[x, y]
            if r > 200 and g > 200 and b > 200:
                continue
            clusters.setdefault(_quant((r, g, b)), []).append((x, y))
    groups = []  # each: dict(x0,x1,pts)
    for pts in clusters.values():
        if len(pts) < MIN_CLUSTER:
            continue
        xs = [p[0] for p in pts]
        if max(xs) - min(xs) > MAX_SPAN:
            continue  # noise line
        pts.sort()
        run = [pts[0]]
        for p in pts[1:]:
            if p[0] - run[-1][0] >= 2:
                groups.append(run); run = []
            run.append(p)
        groups.append(run)
    groups = [g for g in groups if len(g) >= MIN_CLUSTER]
    groups.sort(key=lambda g: min(p[0] for p in g))
    inkset_all = set()
    for g in groups:
        inkset_all.update(g)

    def x0(g): return min(p[0] for p in g)
    def x1(g): return max(p[0] for p in g)

    while len(groups) > 5:
        best, bi = None, None
        for i in range(len(groups) - 1):
            gap = x0(groups[i + 1]) - x1(groups[i])
            if best is None or gap < best:
                best, bi = gap, i
        groups[bi] = groups[bi] + groups[bi + 1]
        del groups[bi + 1]

    cols = None
    while 0 < len(groups) < 5:
        if cols is None:
            cols = {}
            for y in range(h):
                for x in range(w):
                    if (x, y) in inkset_all:
                        cols[x] = cols.get(x, 0) + 1
        wi = max(range(len(groups)), key=lambda i: x1(groups[i]) - x0(groups[i]))
        g = groups[wi]
        a, b = x0(g), x1(g)
        if b - a < 8:
            break
        interior = range(a + 3, b - 2)
        if not interior:
            break
        cut = min(interior, key=lambda x: cols.get(x, 0))
        left = [p for p in g if p[0] <= cut]
        right = [p for p in g if p[0] > cut]
        if not left or not right:
            break
        groups[wi] = left
        groups.insert(wi + 1, right)

    glyphs = []
    for g in groups:
        xs = [p[0] for p in g]; ys = [p[1] for p in g]
        glyphs.append((min(xs), max(xs), min(ys), max(ys), set(g)))
    glyphs.sort(key=lambda g: g[0])
    return glyphs

def _normalize(im, box, inkset):
    """Crop a glyph and render its ink into a fixed NORM_W x NORM_H bitmap,
    scaled with aspect preserved and centered (a thin '-' must not stretch
    into a solid block that matches digits)."""
    x0, x1, y0, y1 = box
    w, h = x1 - x0 + 1, y1 - y0 + 1
    grid = [[1 if (x, y) in inkset else 0 for x in range(x0, x1 + 1)]
            for y in range(y0, y1 + 1)]
    out = [[0] * NORM_W for _ in range(NORM_H)]
    scale = min(NORM_W / w, NORM_H / h, 1.0) if (w <= NORM_W and h <= NORM_H) \
        else min(NORM_W / w, NORM_H / h)
    nw, nh = max(1, min(NORM_W, round(w * scale))), \
        max(1, min(NORM_H, round(h * scale)))
    ox, oy = (NORM_W - nw) // 2, (NORM_H - nh) // 2
    for ny in range(nh):
        sy = min(h - 1, ny * h // nh)
        for nx in range(nw):
            sx = min(w - 1, nx * w // nw)
            out[oy + ny][ox + nx] = grid[sy][sx]
    return out

def read_glyphs(im):
    """Returns (list of normalized bitmaps, list of (x0,x1) spans)."""
    glyphs = _glyph_bitmaps(im)
    out = []
    for g in glyphs:
        out.append((_normalize(im, g[:4], g[4]), (g[0], g[1])))
    return out, [g[:2] for g in glyphs]

def _diff(a, b):
    return sum(1 for y in range(len(a)) for x in range(len(a[0]))
               if a[y][x] != b[y][x])

_UNSAFE_TO_CHAR = {"mn": "-", "eq": "=", "qm": "?", "pl": "+",
                   "ti": "*", "sl": "/"}

def _library():
    """{char: [normalized bitmaps]} from captcha_glyphs/<char>_<n>.png"""
    lib = {}
    if not os.path.isdir(GLYPH_DIR):
        return lib
    for name in os.listdir(GLYPH_DIR):
        if not name.endswith(".png"):
            continue
        char = name.rsplit("_", 1)[0]
        char = _UNSAFE_TO_CHAR.get(char, char)
        im = Image.open(os.path.join(GLYPH_DIR, name)).convert("L")
        bm = [[1 if im.getpixel((x, y)) > 127 else 0
               for x in range(im.width)] for y in range(im.height)]
        lib.setdefault(char, []).append(bm)
    return lib

def _match(bm, lib):
    """Best char for a bitmap by pixel-difference, with margin info."""
    best, second, best_char = 10 ** 9, 10 ** 9, None
    for char, tmpls in lib.items():
        for t in tmpls:
            d = _diff(bm, t)
            if d < best:
                second, best = best, d
                best_char = char
            elif d < second:
                second = d
    margin = (second - best) / max(1, best)
    return best_char, margin, best

def solve_image(im, lib=None):
    """Solve a captcha PIL RGB image -> string answer, or None if unsure."""
    lib = lib or _library()
    if not lib:
        return None
    bms, _ = read_glyphs(im)
    if len(bms) != 5:
        return None
    reads = []
    min_margin = 1.0
    for bm, _span in bms:
        char, margin, _d = _match(bm, lib)
        if char is None:
            return None
        reads.append(char)
        min_margin = min(min_margin, margin)
    s = "".join(reads)
    # math variant: '<d><op><d>=?' -> answer is the computed value
    s = s.replace("×", "*").replace("x", "*")
    if len(s) == 5 and s[0].isdigit() and s[1] in "+-*" and s[2].isdigit() \
            and s[3] == "=" and s[4] == "?":
        a, op, b = int(s[0]), s[1], int(s[2])
        return str(a + b if op == "+" else a - b if op == "-" else a * b)
    if all(c.isdigit() for c in s):
        return s
    return None

def solve_file(path):
    return solve_image(Image.open(path).convert("RGB"))

def learn(path_or_img, label):
    """Store each glyph of a labeled captcha into the template library."""
    im = (path_or_img if isinstance(path_or_img, Image.Image)
          else Image.open(path_or_img).convert("RGB"))
    os.makedirs(GLYPH_DIR, exist_ok=True)
    n = len(os.listdir(GLYPH_DIR)) if os.path.isdir(GLYPH_DIR) else 0
    glyphs = _glyph_bitmaps(im)
    chars = list(label)
    if len(glyphs) != len(chars):
        return False
    for g, ch in zip(glyphs, chars):
        bm = _normalize(im, g[:4], g[4])
        imout = Image.new("L", (NORM_W, NORM_H))
        for y in range(NORM_H):
            for x in range(NORM_W):
                imout.putpixel((x, y), 255 * bm[y][x])
        imout.save(os.path.join(GLYPH_DIR, "%s_%04d.png" % (_safechar(ch), n)))
        n += 1
    return True

def learn_file(path, label):
    return learn(path, label)
