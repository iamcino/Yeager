#!/usr/bin/env python3
"""Paints Yeager's wing in each of Cino UI's materials, for the app's window,
taskbar button and tray.

    python3 tools/wing.py    # writes crates/app/ui/wing/*.png

Per material and light or dark: the wing (192px), the grey one that waits
while Yeager is off (`-off`), and a flat one for sizes under 32px (`-24`,
drawn at 48px). Needs numpy, scipy and Pillow. The wing's outline is that of
`assets/logo/yeager.svg`; the exe, the installer and the shortcuts keep that
logo, made by make_icons.py.
"""
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter
from scipy import ndimage as nd

N = 1024  # working size for the 512 unit logo space
K = N / 512

def bez(p, n=160):
    p = np.array(p, float); out = []
    t = np.linspace(0, 1, n)[:, None]
    for i in range(0, len(p) - 1, 3):
        a, b, c, d = p[i:i + 4]
        out.append((1-t)**3*a + 3*(1-t)**2*t*b + 3*(1-t)*t*t*c + t**3*d)
    return np.vstack(out)

LEAD = bez([(68,440),(111,298),(193,200),(310,154),(373,130),(430,106),(454,58)])
# Lower edge of each feather: from its tip in to the notch, then along the
# cut that parts it from the next one, down to the root.
F = [
    bez([(454,58),(459,140),(413,200),(313,238),(214,276),(128,344),(74,433)]),
    bez([(437,207),(416,272),(349,310),(255,320),(180,338),(118,380),(74,436)]),
    bez([(380,308),(346,358),(279,382),(193,382),(146,390),(104,412),(72,439)]),
    bez([(293,387),(238,428),(159,440),(68,440)]),
]
UP = [None,
    bez([(437,207),(409,221),(365,233),(313,238),(214,276),(128,344),(74,433)]),
    bez([(380,308),(346,317),(303,322),(255,320),(180,338),(118,380),(74,436)]),
    bez([(293,387),(265,392),(229,389),(193,382),(146,390),(104,412),(72,439)]),
]

def fill(pts, blur=0.0):
    im = Image.new("L", (N, N)); ImageDraw.Draw(im).polygon([tuple(p*K) for p in pts], fill=255)
    a = np.asarray(im, float) / 255
    return nd.gaussian_filter(a, blur) if blur else a

def feathers(gap=0.0):
    ms = []
    for i in range(4):
        up = LEAD if i == 0 else UP[i][::-1]
        ms.append(fill(np.vstack([up, F[i]])))
    if gap:
        for i in range(1, 4):
            im = Image.new("L", (N, N))
            n = 320 # only the inner part of the edge, from the notch to the root
            line = UP[i][n:]
            for j, p in enumerate(line):  # opens softly from the notch, closes at the root
                w = gap * K / 2 * min(1, .25 + j / 70) * min(1, (len(line) - j) / 90 + .25)
                ImageDraw.Draw(im).ellipse([p[0]*K - w, p[1]*K - w, p[0]*K + w, p[1]*K + w], fill=255)
            cut = np.asarray(im, float) / 255
            ms = [np.clip(m - cut, 0, 1) for m in ms]
    return ms

def hexc(h): return np.array([int(h[i:i+2], 16) for i in (1, 3, 5)], float) / 255
def mix(a, b, t): return a + (b - a) * t[..., None]
Y, X = np.mgrid[0:N, 0:N] / K

class Canvas:
    def __init__(s): s.c = np.zeros((N, N, 3)); s.a = np.zeros((N, N))
    def over(s, col, al):
        al = np.clip(al, 0, 1); col = np.broadcast_to(col, (N, N, 3))
        o = al + s.a * (1 - al)
        s.c = (col * al[..., None] + s.c * (s.a * (1 - al))[..., None]) / np.maximum(o, 1e-6)[..., None]; s.a = o
    def out(s, size, crop=(48, 44, 424)):
        """`crop` is the square of the logo space that is shown."""
        # Premultiplied while it shrinks, so edges stay clean.
        p = np.dstack([s.c * s.a[..., None], s.a])
        x0, y0, w = (int(v * K) for v in crop); p = p[y0:y0 + w, x0:x0 + w]
        chans = [np.asarray(Image.fromarray(p[..., i].astype("f")).resize((size, size), Image.LANCZOS)) for i in range(4)]
        a = np.clip(chans[3], 0, 1); rgb = np.dstack(chans[:3]) / np.maximum(a, 1e-4)[..., None]
        return Image.fromarray((np.clip(np.dstack([rgb, a]), 0, 1) * 255 + .5).astype("uint8"), "RGBA")

def pillow(m, r):
    """Height of a soft, rounded body: rises over r units from its edge."""
    d = nd.distance_transform_edt(m > .5) / K
    h = np.sqrt(np.clip(1 - (1 - np.clip(d / r, 0, 1)) ** 2, 0, 1)) * r
    h = nd.gaussian_filter(h, 2.2 * K)
    gy, gx = np.gradient(h, 1 / K)
    n = np.dstack([-gx, -gy, np.ones_like(h)]); n /= np.linalg.norm(n, axis=2, keepdims=True)
    return n, d

def shade_drop(cv, m, col, dy, blur, al):
    s = nd.gaussian_filter(nd.shift(m, (dy * K, dy * .35 * K), order=1), blur * K)
    cv.over(col, s * al)

def porcelain(dark):
    cv = Canvas(); ms = feathers(9)
    L = np.array([-.5, -.68, .54]); L /= np.linalg.norm(L)
    tones = [("#2f6fe0", "#123f9e"), ("#2560cf", "#0f3687"), ("#1b50b6", "#0c2d72"), ("#143f96", "#0a2560")] if not dark else \
            [("#5c93f5", "#2457c4"), ("#4a82e8", "#1f4cad"), ("#3a6fd4", "#1a4197"), ("#2f5fbd", "#163781")]
    allm = np.clip(sum(ms), 0, 1)
    shade_drop(cv, allm, hexc("#0a2358"), 9, 9, .34 if not dark else .6)
    for m, (hi, lo) in zip(ms, tones):
        n, d = pillow(m, 20)
        dif = np.clip((n * L).sum(2), 0, 1)
        col = mix(hexc(lo), hexc(hi), np.clip(dif * 1.35 - .12, 0, 1))
        col = mix(col, hexc(lo) * .62, np.clip(1 - d / 7, 0, 1) * .55)      # glaze pools at the edge
        spec = np.clip((n * (lambda h: h / np.linalg.norm(h))(L + np.array([0, 0, 1]))).sum(2), 0, 1)
        col = mix(col, np.ones(3), np.clip((spec - .972) / .02, 0, 1) * .55)
        cv.over(col, nd.gaussian_filter(m, .5 * K))
    # One small window of light on the leading feather, drawn along its edge.
    c, s = np.cos(-.62), np.sin(-.62)
    u = (X - 300) * c + (Y - 184) * s; v = -(X - 300) * s + (Y - 184) * c
    win = ((np.abs(u) < 26) & (np.abs(v + .0008 * u * u) < 5) & (np.abs(u) > 1.6)).astype(float)
    cv.over(np.ones(3), nd.gaussian_filter(win, .9 * K) * .9 * ms[0])
    return cv

def glass(dark):
    cv = Canvas()
    cols = ["#22d3ff", "#1fa2ff", "#2b74ff", "#3a4dff"]
    allm = np.clip(sum(feathers()), 0, 1)
    shade_drop(cv, allm, hexc("#2a63ff"), 14, 14, .30 if not dark else .45)
    # Each feather reaches under the one above it; where two overlap the
    # colours add up.
    base = feathers()
    for i in (3, 2, 1, 0):
        m = base[i]
        if i:
            grown = nd.shift(m, (-22 * K, -10 * K), order=1)
            m = np.clip(np.maximum(m, grown) * (allm > .5), 0, 1)
        m = nd.gaussian_filter(m, .5 * K)
        n, d = pillow(m, 11)
        t = np.clip((X + (512 - Y) - 150) / 700, 0, 1)
        col = mix(hexc(cols[i]) * .82, np.minimum(hexc(cols[i]) * 1.12 + .06, 1), t)
        cv.over(col, m * .80)
        edge = np.clip(1 - np.abs(d - 2.0) / 2.0, 0, 1) * (m > .5)
        lit = np.clip(-(n[..., 0] * -.5 + n[..., 1] * -.7) * -1.6, 0, 1)
        cv.over(np.ones(3), edge * (.30 + .65 * lit) * .85)
        cv.over(hexc("#dff6ff"), np.clip(1 - d / 26, 0, 1) * (m > .5) * lit * .28)
    return cv

def paper(dark):
    cv = Canvas()
    rng = np.random.default_rng(4)
    tones = [("#f0602f", "#dc4a20"), ("#cf3f1c", "#ba3416"), ("#ab2d14", "#962510"), ("#8a210e", "#771b0b")] if not dark else \
            [("#ffc27d", "#f7ab5e"), ("#f09a55", "#e28643"), ("#d67a3b", "#c46a2f"), ("#b75f29", "#a45222")]
    base = feathers()
    allm = np.clip(sum(base), 0, 1)
    shade_drop(cv, allm, hexc("#3a1408"), 8, 7, .40 if not dark else .6)
    grain = nd.gaussian_filter(rng.normal(size=(N, N)), 1.2) * 1.0
    grain /= np.abs(grain).max()
    for i in (3, 2, 1, 0):
        m = base[i]
        if i < 3:  # the sheet above throws a soft shadow on the one below
            s = nd.gaussian_filter(nd.shift(m, (9 * K, 3 * K), order=1), 5 * K) * allm
            cv.over(hexc("#3a1005"), s * .42)
        # A straight crease from the root to the tip parts two flat faces.
        tip = F[i][0]; root = np.array([70., 440.])
        bow = {0: .11, 1: .12, 2: .10, 3: .05}[i]
        dx, dy = tip - root; ln = np.hypot(dx, dy)
        u = ((X - root[0]) * dx + (Y - root[1]) * dy) / ln / ln
        v = (-(X - root[0]) * dy + (Y - root[1]) * dx) / ln
        side = v + bow * ln * 4 * u * (1 - u)
        up = 1 / (1 + np.exp(side * 1.4))
        col = mix(hexc(tones[i][1]), hexc(tones[i][0]), up)
        col = col * (1 + grain[..., None] * .10)
        cv.over(col, nd.gaussian_filter(m, .4 * K))
        cv.over(np.ones(3), np.exp(-(side / 1.3) ** 2) * m * .30)
        n, d = pillow(m, 6)
        cv.over(np.ones(3), np.clip(1 - np.abs(d - .9) / 1.1, 0, 1) * (m > .5) * np.clip(-n[..., 1] + .2, 0, 1) * .55)
    return cv

def ink(dark):
    cv = Canvas(); rng = np.random.default_rng(11)
    col = hexc("#f2f2f4") if dark else hexc("#101114")
    base = feathers(7)
    for i, m in enumerate(base):
        tip = F[i][0]; root = np.array([70., 440.])
        lead = (LEAD if i == 0 else UP[i])
        # Position across the stroke, so hairs follow the bend of the feather.
        d_low = nd.distance_transform_edt(1 - fill_line(F[i])) / K
        d_up = nd.distance_transform_edt(1 - fill_line(lead)) / K
        across = d_up / np.maximum(d_up + d_low, 1e-3)
        u = np.clip(np.hypot(X - root[0], Y - root[1]) / np.hypot(*(tip - root)), 0, 1.1)
        hairs = np.interp(across * 60, np.arange(64), nd.gaussian_filter1d(rng.random(64), .7))
        fine = np.interp(across * 150, np.arange(160), rng.random(160))
        hairs = (hairs - .5) * 1.5 + (fine - .5) * .5
        patch = nd.zoom(rng.random((9, 9)), N / 9, order=3)[:N, :N]
        dry = np.clip((u - .52) / .55, 0, 1) ** 1.2 * 1.0 + .05
        keep = 1 / (1 + np.exp(-((hairs * .9 + .62 + (patch - .5) * .35) - dry) * 14))
        # A ragged edge: the paper pulls the ink out a little.
        wob = .65 * nd.gaussian_filter(rng.normal(size=(N, N)), 5 * K) * 5 * K * 2 + .35 * nd.gaussian_filter(rng.normal(size=(N, N)), 1.6 * K) * 1.6 * K * 2
        d = nd.distance_transform_edt(m > .5) / K - nd.distance_transform_edt(m <= .5) / K
        edge = np.clip((d + wob * 1.5 + .5) / 1.6, 0, 1)
        wash = nd.gaussian_filter(edge, 7 * K)
        cv.over(col, wash * .13)
        cv.over(col, edge * keep * (.97 - .10 * patch))
    return cv

def fill_line(p):
    im = Image.new("L", (N, N)); ImageDraw.Draw(im).line([tuple(q*K) for q in p], fill=255, width=2)
    return (np.asarray(im) > 0).astype(float)

def wool(dark):
    cv = Canvas()
    base = feathers(0)
    lab = np.zeros((N, N), int)
    for i, m in enumerate(base): lab[(m > .5)] = i + 1
    allm = np.clip(sum(base), 0, 1)
    shade_drop(cv, allm, hexc("#3a0d08"), 8, 8, .36 if not dark else .6)
    sw, sh = 19.0, 14.0   # one stitch
    cols = [hexc(c) for c in ("#d23a2e", "#f7f1e6", "#b3221a", "#2f7a55")]
    out = Image.new("RGBA", (N, N)); dr = ImageDraw.Draw(out)
    for r in range(int(512 / sh) + 2):
        for c in range(int(512 / sw) + 2):
            cx, cy = c * sw + sw / 2, r * sh + sh / 2
            ix, iy = min(int(cx * K), N - 1), min(int((cy + 2) * K), N - 1)
            l = lab[iy, ix]
            if not l: continue
            b = cols[l - 1]
            for s in (-1, 1):
                t = b * (1.0 if s < 0 else .84)
                # One leg of the V: a plump loop that leans in to the column.
                x0, y0, x1, y1 = cx + s * sw * .10, cy + sh * .62, cx + s * sw * .33, cy - sh * .42
                for q in range(9):
                    f = q / 8; r0 = (2.7 + 1.5 * np.sin(np.pi * (f * .8 + .15)))
                    px, py = x0 + (x1 - x0) * f, y0 + (y1 - y0) * f
                    dr.ellipse([(px - r0) * K, (py - r0) * K, (px + r0) * K, (py + r0) * K], fill=tuple(int(v * 255) for v in t) + (255,))
                dr.line([((x0 - 1) * K, (y0 - 3) * K), ((x1 - 1) * K, (y1 - 1) * K)], fill=tuple(int(v * 255) for v in np.minimum(t * 1.12 + .05, 1)) + (255,), width=int(1.8 * K))
    a = np.asarray(out, float) / 255
    al = a[..., 3]
    back = nd.gaussian_filter((nd.binary_closing(al > .5, iterations=int(5 * K))).astype(float), .8 * K)
    bc = np.zeros((N, N, 3))
    idx = nd.distance_transform_edt(lab == 0, return_distances=False, return_indices=True)
    near = lab[idx[0], idx[1]]
    for i in range(4): bc[near == i + 1] = cols[i] * .50
    cv.over(bc, back)
    cv.over(nd.gaussian_filter(a[..., :3], (.6 * K, .6 * K, 0)), nd.gaussian_filter(al, .6 * K))
    return cv

FLAT = {  # up to 24px: three feathers, flat, from light to dark
    "porcelain": ("#2f6fe0", "#1f55c0", "#143f96"), "glass": ("#16bfee", "#1f8dff", "#3a55ff"),
    "paper": ("#e4542a", "#c23a1a", "#93260f"), "ink": ("#101114",) * 3, "wool": ("#d23a2e", "#2f7a55", "#b3221a"),
}
FLAT_DARK = {
    "porcelain": ("#7fadff", "#5c93f5", "#3f77dd"), "glass": ("#5fe2ff", "#4bb2ff", "#6d86ff"),
    "paper": ("#ffc27d", "#f09a55", "#d67a3b"), "ink": ("#f2f2f4",) * 3, "wool": ("#ff7468", "#6fcf9f", "#e0574b"),
}

def small(kind, dark, px):
    cv = Canvas(); ms = feathers(0)
    ms = [ms[0], ms[1], np.maximum(ms[2], ms[3])]
    gap = 424 / px * (1.0 if px <= 20 else .9)
    for i in (1, 2):
        im = Image.new("L", (N, N)); line = UP[i][120:]
        for j, p in enumerate(line):
            w = gap * K / 2 * min(1, (len(line) - j) / 160)
            ImageDraw.Draw(im).ellipse([p[0]*K - w, p[1]*K - w, p[0]*K + w, p[1]*K + w], fill=255)
        cut = np.asarray(im, float) / 255
        ms = [np.clip(m - cut, 0, 1) for m in ms]
    for m, c in zip(ms, (FLAT_DARK if dark else FLAT)[kind]):
        cv.over(hexc(c), m)
    return cv.out(px)

MAKE = dict(porcelain=porcelain, glass=glass, paper=paper, ink=ink, wool=wool)


# The greys of the resting wing: its darkest and its lightest tone.
REST = {
    ("paper", False): ((168, 150, 128), (222, 208, 186)), ("paper", True): ((92, 72, 54), (150, 126, 100)),
    ("wool", False): ((150, 164, 158), (216, 224, 218)), ("wool", True): ((66, 92, 84), (128, 152, 143)),
    ("ink", False): ((160, 160, 164), (212, 212, 215)), ("ink", True): ((66, 66, 72), (120, 120, 128)),
    ("", False): ((150, 158, 172), (214, 219, 228)), ("", True): ((70, 78, 94), (126, 135, 152)),
}


def resting(im, kind, dark):
    a = np.asarray(im.convert("RGBA")).astype(float)
    grey = a[..., :3] @ [.3, .59, .11]
    lo, hi = np.percentile(grey[a[..., 3] > 200], [2, 98])
    grey = np.clip((grey - lo) / (hi - lo + 1), 0, 1)[..., None]
    low, high = (np.array(c, float) for c in REST.get((kind, dark)) or REST["", dark])
    a[..., :3] = low + (high - low) * grey
    return Image.fromarray(a.astype("uint8"), "RGBA")


def main():
    out = Path(__file__).resolve().parent.parent / "crates/app/ui/wing"
    out.mkdir(exist_ok=True)
    fast = Image.Quantize.FASTOCTREE
    for kind, make in MAKE.items():
        for dark, name in ((False, "light"), (True, "dark")):
            wing = make(dark).out(192).quantize(200, method=fast, dither=Image.Dither.NONE)
            wing.save(out / f"{kind}-{name}.png", optimize=True)
            resting(wing, kind, dark).quantize(48, method=fast).save(out / f"{kind}-{name}-off.png", optimize=True)
            small(kind, dark, 48).save(out / f"{kind}-{name}-24.png", optimize=True)


if __name__ == "__main__":
    main()
