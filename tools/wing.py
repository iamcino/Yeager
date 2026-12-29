#!/usr/bin/env python3
"""Paints Yeager's wing in each of Cino UI's materials and for Classic: for the app's window,
taskbar button and tray, and as the icon of the exe and its shortcuts.

    python3 tools/wing.py [material ...]

Writes, per material:
  crates/app/ui/wing/     light and dark: the wing (192px), the grey one that
                          waits while Yeager is off (`-off`), and a flat one
                          for sizes under 32px (`-24`, drawn at 48px)
  assets/icons/yeager-*.ico   the icon, drawn anew for every size
  assets/icons/yeager.png     the icon of this release (`RELEASE`), for the README

The release's icon is also what the exe carries: change `RELEASE` here, in
crates/app/build.rs and crates/levi/build.rs together. The wing's outline is
that of `assets/logo/yeager.svg`. Needs numpy, scipy and Pillow.
"""
import sys
from multiprocessing import Pool
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter
from scipy import ndimage as nd
from scipy.cluster.vq import kmeans2
from scipy.spatial import cKDTree

ROOT = Path(__file__).resolve().parent.parent
RELEASE = "lacquer"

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

def along(i):
    """Position along a feather (0 root, 1 tip) and across it (0 upper edge, 1 lower)."""
    tip = F[i][0]; root = np.array([70., 440.]); lead = LEAD if i == 0 else UP[i]
    a = nd.distance_transform_edt(1 - fill_line(lead)) / K
    b = nd.distance_transform_edt(1 - fill_line(F[i])) / K
    u = np.hypot(X - root[0], Y - root[1]) / np.hypot(*(tip - root))
    return u, a / np.maximum(a + b, 1e-3), a, b

def porcelain(dark):
    """White body, cobalt painted under the glaze."""
    cv = Canvas(); ms = feathers(7); rng = np.random.default_rng(3)
    L = np.array([-.5, -.68, .54]); L /= np.linalg.norm(L)
    H = L + np.array([0, 0, 1]); H /= np.linalg.norm(H)
    cob, deep = hexc("#1d4fc0"), hexc("#0c2a80")
    allm = np.clip(sum(ms), 0, 1)
    shade_drop(cv, allm, hexc("#0a2358"), 9, 9, .36 if not dark else .7)
    mottle = nd.zoom(rng.random((14, 14)), N / 14, order=3)[:N, :N]
    for i, m in enumerate(ms):
        n, d = pillow(m, 24); u, v, _, _ = along(i)
        dif = np.clip((n * L).sum(2), 0, 1)
        col = mix(hexc("#b9cbea"), hexc("#ffffff"), np.clip(dif * 1.7 - .25, 0, 1))
        # A wash that starts strong at the root and thins out to the tip.
        w = np.clip(1.02 - u * 1.12 + (mottle - .5) * .22 + (v - .5) * .30, 0, 1) ** 1.25
        col = mix(col, mix(hexc("#5f8bea"), deep, np.clip(w * 1.15 - .1, 0, 1)), np.clip(w * 1.25, 0, .96))
        # The quill and the outline, one brush each: pressed at the root, light at the tip.
        q = np.exp(-(((v - .50) * np.clip((1.02 - u), .05, 1) * 62) / 1.05) ** 2) * np.clip((.93 - u) / .12, 0, 1)
        col = mix(col, deep, q * .9 * np.clip((u - .22) / .2, 0, 1))
        line = np.clip(1 - np.abs(d - 4.4) / 3.6, 0, 1) ** .55 * (m > .5)
        col = mix(col, mix(cob, deep, mottle), np.clip(line * 1.2, 0, 1) * .95)
        spec = np.clip((n * H).sum(2), 0, 1)
        col = mix(col, np.ones(3), np.clip((spec - .975) / .018, 0, 1) * .62)
        cv.over(col, nd.gaussian_filter(m, .5 * K))
    c, s = np.cos(-.62), np.sin(-.62)
    uu = (X - 268) * c + (Y - 206) * s; vv = -(X - 268) * s + (Y - 206) * c
    win = ((np.abs(uu) < 30) & (np.abs(vv + .0008 * uu * uu) < 7) & (np.abs(uu) > 1.8)).astype(float)
    cv.over(np.ones(3), nd.gaussian_filter(win, .9 * K) * .95 * ms[0])
    return cv

def glass(dark):
    """Four panes of cut crystal; where they overlap, the colours add up."""
    cv = Canvas(); base = feathers(); allm = np.clip(sum(base), 0, 1)
    cols = [("#7df0ff", "#17b4ff"), ("#4cc8ff", "#1c84ff"), ("#5a9bff", "#3557ff"), ("#8a7dff", "#5a35f0")]
    shade_drop(cv, allm, hexc("#2a63ff"), 14, 13, .34 if not dark else .5)
    for i in (3, 2, 1, 0):
        m = base[i]
        if i:
            m = np.clip(np.maximum(m, nd.shift(m, (-24 * K, -10 * K), order=1)) * (allm > .5), 0, 1)
        m = nd.gaussian_filter(m, .5 * K); n, d = pillow(m, 14); u, v, _, _ = along(i)
        hi, lo = (hexc(c) for c in cols[i])
        cv.over(mix(lo, hi, np.clip(u * .85 + (0.5 - v) * .5 + .05, 0, 1)), m * .74)
        tl = np.clip(-(n[..., 0] * .5 + n[..., 1] * .75) * 1.7, 0, 1); br = np.clip((n[..., 0] * .5 + n[..., 1] * .75) * 1.7, 0, 1)
        inside = m > .5
        # A cut facet: a bright bevel to the light, light leaving at the far edge.
        cv.over(np.ones(3), np.clip(1 - d / 15, 0, 1) * inside * tl * .42)
        cv.over(np.ones(3), np.clip(1 - np.abs(d - 1.8) / 1.8, 0, 1) * inside * (.32 + .68 * tl) * .95)
        cv.over(hexc("#c9f6ff"), np.clip(1 - np.abs(d - 7) / 5, 0, 1) * inside * br * .55)
        cv.over(np.ones(3), np.exp(-((v - .52) / .035) ** 2) * inside * np.clip((u - .15) * 2, 0, 1) * np.clip((.95 - u) * 6, 0, 1) * .30)
    return cv

def paper(dark):
    """Origami: every feather is folded out of flat faces with straight edges."""
    cv = Canvas(); rng = np.random.default_rng(4)
    base = [("#f47a45", "#c9401b"), ("#e2592a", "#ab3013"), ("#c8421c", "#8d240d"), ("#a93313", "#701a08")] if not dark else \
           [("#ffd595", "#ec9a4c"), ("#f8b468", "#cf7831"), ("#e6954a", "#ad5e22"), ("#c97735", "#8a4617")]
    grain = nd.gaussian_filter(rng.normal(size=(N, N)), 1.2); grain /= np.abs(grain).max()
    cuts = [(0, .30, .56, .80, 1), (0, .40, .72, 1), (0, .45, .75, 1), (0, .55, 1)]
    sheets = []
    for i in range(4):
        up = LEAD if i == 0 else UP[i][::-1]; lo = F[i][::-1]
        def at(line, t):
            s = np.r_[0, np.cumsum(np.hypot(*np.diff(line, axis=0).T))]; s /= s[-1]
            return np.array([np.interp(t, s, line[:, 0]), np.interp(t, s, line[:, 1])])
        A = [at(up, t) for t in cuts[i]]
        B = [at(lo, t) for t in cuts[i]]
        C = [a * .46 + b * .54 for a, b in zip(A, B)]
        sheets.append((A, B, C))
    full = [fill(np.array(A + B[::-1])) for A, B, _ in sheets]
    allm = np.clip(sum(full), 0, 1)
    shade_drop(cv, allm, hexc("#3a1408"), 9, 7, .40 if not dark else .65)
    for i in (3, 2, 1, 0):
        A, B, C = sheets[i]; hi, lo = (hexc(c) for c in base[i])
        if i < 3:
            s = nd.gaussian_filter(nd.shift(full[i], (10 * K, 4 * K), order=1), 6 * K) * (cv.a > .6)
            cv.over(hexc("#3a1005"), s * .50)
        cv.over((hi + lo) / 2, full[i])
        for j in range(len(A) - 1):
            # Upper faces look at the light, lower ones away; each a little turned.
            for P, t in (((A[j], A[j+1], C[j]), 1.12 - .22 * (j % 2)), ((A[j+1], C[j+1], C[j]), .66 + .20 * (j % 2)),
                         ((C[j], C[j+1], B[j]), .30 - .20 * (j % 2)), ((C[j+1], B[j+1], B[j]), -.12 + .22 * (j % 2))):
                f = fill(np.array(P))
                if f.max() == 0: continue
                cv.over(np.clip((lo + (hi - lo) * t) * (1 + grain[..., None] * .09), 0, 1), f)
        im = Image.new("L", (N, N)); dr = ImageDraw.Draw(im)
        dr.line([tuple(p * K) for p in C], fill=255, width=int(1.6 * K))
        dr.line([tuple(p * K) for p in A], fill=150, width=int(2.4 * K))
        cv.over(np.ones(3), nd.gaussian_filter(np.asarray(im, float) / 255, .5 * K) * full[i] * .42)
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
    # The last feather is the same ink with more water in it: soot gathers at its edge.
    ms = feathers(7)
    low = nd.gaussian_filter((nd.binary_dilation(ms[3] > .5, iterations=int(6 * K)) & ~(ms[2] > .5)).astype(float), .6 * K)
    rim = np.clip(1 - nd.distance_transform_edt(ms[3] > .5) / K / 5, 0, 1)
    cv.a = cv.a * (1 - low * (1 - (.42 + .4 * rim)))
    return cv

def fill_line(p):
    im = Image.new("L", (N, N)); ImageDraw.Draw(im).line([tuple(q*K) for q in p], fill=255, width=2)
    return (np.asarray(im) > 0).astype(float)

def wool(dark):
    """Knitted feather by feather: red, with a Nordic row and cream tips."""
    cv = Canvas()
    red, wine = (hexc(c) for c in (("#d5352b", "#b4231b") if not dark else ("#e2493e", "#c4322a")))
    cream, green = hexc("#fbf5ea"), hexc("#2c7d57" if not dark else "#3c9a6e")
    rgb = lambda t: tuple(int(v * 255) for v in np.clip(t, 0, 1)) + (255,)
    shade_drop(cv, np.clip(sum(feathers(0)), 0, 1), hexc("#3a0d08"), 8, 8, .36 if not dark else .65)
    def even(line, k):
        s = np.r_[0, np.cumsum(np.hypot(*np.diff(line, axis=0).T))]; t = np.linspace(0, s[-1], k)
        return np.c_[np.interp(t, s, line[:, 0]), np.interp(t, s, line[:, 1])]
    for i in (3, 2, 1, 0):
        up = even(LEAD if i == 0 else UP[i][::-1], 400); lo = even(F[i][::-1], 400)
        mid = (up + lo) / 2; length = np.hypot(*np.diff(mid, axis=0).T).sum()
        rows = int(length / 17); tip = (4, 3, 3, 2)[i]; most = np.hypot(*(lo - up).T).max(); cols = max(2, round(most / 21))
        out = Image.new("RGBA", (N, N)); dr = ImageDraw.Draw(out)
        for r in range(rows):
            f0, f1 = r / rows, min((r + 1.32) / rows, 1)
            j0, j1 = int(f0 * 399), int(f1 * 399); left = rows - 1 - r
            wide = np.hypot(*(lo[j0] - up[j0]))
            for c in range(cols):
                b = cream if left < tip else green if left == tip + 1 else cream if left == tip + 3 and c % 2 else (red if i % 2 == 0 else wine)
                w0, w1 = 1 / cols, 1 / cols
                sc = max(wide / cols, 8.0) / 21
                for s in (-1, 1):
                    t = b * (1.0 if s < 0 else .87)
                    p0 = up[j0] + (lo[j0] - up[j0]) * ((c + .5 + s * .07) * w0)
                    p1 = up[j1] + (lo[j1] - up[j1]) * ((c + .5 + s * .33) * w1)
                    for q in range(9):
                        f = q / 8; r0 = sc * (2.7 + 1.9 * np.sin(np.pi * (f * .8 + .15))); p = p0 + (p1 - p0) * f
                        dr.ellipse([(p[0] - r0) * K, (p[1] - r0) * K, (p[0] + r0) * K, (p[1] + r0) * K], fill=rgb(t))
                    d = np.array([-1.2, -1.3]) * sc * 1.2
                    dr.line([tuple((p0 + (p1 - p0) * .2 + d) * K), tuple((p0 + (p1 - p0) * .95 + d) * K)], fill=rgb(t * 1.10 + .06), width=max(1, int(1.9 * sc * K)))
        a = np.asarray(out, float) / 255; al = a[..., 3]
        back = nd.binary_closing(al > .5, iterations=int(4 * K)).astype(float)
        if i < 3:  # each feather lies on the one below
            s = nd.gaussian_filter(nd.shift(back, (8 * K, 3 * K), order=1), 4.5 * K) * (cv.a > .7)
            cv.over(hexc("#2a0603"), s * .55)
        idx = nd.distance_transform_edt(al < .5, return_distances=False, return_indices=True)
        cv.over(a[..., :3][idx[0], idx[1]] * .46, nd.gaussian_filter(back, .7 * K))
        cv.over(a[..., :3], nd.gaussian_filter(al, .5 * K))
    return hat(cv)

def hat(cv):
    """The hat of the season on the foremost feather: felt, a rolled brim and a bobble."""
    turn = np.radians(-24); ox, oy = 214, 190
    u = (X - ox) * np.cos(turn) + (Y - oy) * np.sin(turn); v = -(X - ox) * np.sin(turn) + (Y - oy) * np.cos(turn)
    pts = np.vstack([bez([(-52, 0), (-46, -44), (-22, -86), (22, -98), (52, -104), (84, -84), (96, -52)]), bez([(96, -52), (78, -66), (62, -66), (48, -58), (54, -36), (54, -16), (52, 0)])])
    back = np.array([[np.cos(turn), -np.sin(turn)], [np.sin(turn), np.cos(turn)]])
    felt = fill(pts @ back.T + [ox, oy], .5 * K)
    shade_drop(cv, felt, hexc("#2a0603"), 6, 5, .35)
    n, _ = pillow(felt, 22); lit = np.clip(.62 - n[..., 0] * .5 - n[..., 1] * .5, 0, 1.1)
    cv.over(np.clip(hexc("#d8362b")[None, None] * (.62 + .5 * lit[..., None]), 0, 1), felt)
    rng = np.random.default_rng(5)
    soft = nd.gaussian_filter(rng.normal(size=(N, N)), 2 * K) * 2 * K * 3.2
    for cx, cy, a, b in ((0, 4, 62, 15), (98, -42, 19, 19)):
        d = (1 - np.sqrt(((u - cx) / a) ** 2 + ((v - cy) / b) ** 2)) * min(a, b) + soft
        m = np.clip(d / 1.6, 0, 1)
        shade = np.clip(.88 - ((u - cx) / a * .10 + (v - cy) / b * .16) + soft * .03, 0, 1)
        cv.over(mix(hexc("#cfd9d6"), np.ones(3), np.clip(shade * 2 - .85, 0, 1)), m)
    return cv

def cinder(dark, lit=True):
    """Charcoal, matt and split along the grain. Lit, each piece glows evenly right
    through, hottest at the root where the air comes in; cold, it is only black."""
    cv = Canvas(); ms = feathers(9); rng = np.random.default_rng(8)
    L = np.array([-.55, -.70, .46]); L /= np.linalg.norm(L)
    shade_drop(cv, np.clip(sum(ms), 0, 1), hexc("#1a0c04"), 8, 9, .34 if not dark else .6)
    for i, m in enumerate(ms):
        n, d = pillow(m, 9); u, v, _, _ = along(i)
        grain = np.interp(v * 40, np.arange(48), nd.gaussian_filter1d(rng.random(48), 1.0)) - .5
        dif = np.clip((n * L).sum(2), 0, 1)
        coal = mix(hexc("#1b1716" if not dark else "#2b2523"), hexc("#4a423d" if not dark else "#6a5f59"), np.clip(dif * 1.35 - .12 + grain * .20, 0, 1))
        if lit:
            heat = np.clip(1.0 - u * .62 + i * .02, 0, 1)
            stops = [hexc(c) for c in ("#b8380a", "#e2621a", "#f0802a", "#ffb765")]
            f = np.clip(heat, 0, .999) * 3; k = f.astype(int)
            hot = np.take(np.array(stops), k, 0) * (1 - (f - k))[..., None] + np.take(np.array(stops), np.minimum(k + 1, 3), 0) * (f - k)[..., None]
            col = np.clip(hot * (.90 + .14 * dif + grain * .10)[..., None], 0, 1)
            # The skin is cooler than the heart.
            col = mix(col, hexc("#7a2407"), np.clip(1 - d / 5.5, 0, 1) * .55)
        else:
            col = coal
        cv.over(col, nd.gaussian_filter(m, .5 * K))
    return cv

def lacquer(dark):
    """Coat upon coat, polished through: brown at the root, cinnabar, gold leaf, eggshell at the tip."""
    cv = Canvas(); ms = feathers(7); rng = np.random.default_rng(6)
    L = np.array([-.5, -.68, .54]); L /= np.linalg.norm(L)
    H = L + np.array([0, 0, 1]); H /= np.linalg.norm(H)
    brown, red, gold, egg = (hexc(c) for c in (("#3d140a", "#b5251a", "#dba23a", "#f6ecd6") if not dark else ("#4a1a0d", "#cf3322", "#efb950", "#fff3da")))
    shade_drop(cv, np.clip(sum(ms), 0, 1), hexc("#2a0a04"), 9, 9, .38 if not dark else .7)
    cloudy = lambda k: nd.zoom(rng.random((k, k)), N / k, order=3)[:N, :N]  # noqa: E731
    wave, fine = cloudy(8) - .5, cloudy(26) - .5
    # Shell: cells with cracks between them.
    pts = rng.random((1500, 2)) * 512
    near = cKDTree(pts).query(np.c_[X.ravel(), Y.ravel()], k=2)[0]
    crack = np.clip(1 - (near[:, 1] - near[:, 0]).reshape(N, N) / 1.7, 0, 1)
    leaf = rng.random((20, 20))[(Y / 27).astype(int) % 20, ((X + Y * .2) / 27).astype(int) % 20]
    for i, m in enumerate(ms):
        n, d = pillow(m, 13); u, v, _, _ = along(i)
        f = u + wave * .20 + fine * .07 + (v - .5) * .16
        step = lambda a: np.clip((f - a) / .008 + .5, 0, 1)  # noqa: E731
        ring = lambda a, w: np.clip(1.4 - np.abs(f - a) / w, 0, 1)  # noqa: E731
        col = mix(np.broadcast_to(brown, (N, N, 3)), red * (1 + fine[..., None] * .5), step(.34))
        col = mix(col, gold * (.93 + .14 * leaf[..., None]), step(.66))
        col = mix(col, mix(np.broadcast_to(egg, (N, N, 3)), hexc("#8a5a34"), crack * .75), step(.83))
        for a, w, c in ((.34, .011, gold), (.30, .006, red), (.66, .010, brown), (.62, .006, gold), (.83, .009, red)):
            col = mix(col, c, ring(a, w))
        # The rim is leaf as well, laid over the cut edge.
        col = mix(col, gold, np.clip(1.5 - np.abs(d - 2.6) / 2.2, 0, 1))
        dif = np.clip((n * L).sum(2), 0, 1)
        col = np.clip(col * (.66 + .62 * dif)[..., None], 0, 1)
        spec = np.clip((n * H).sum(2), 0, 1)
        col = mix(col, np.ones(3), np.clip((spec - .972) / .02, 0, 1) * .5)
        cv.over(col, nd.gaussian_filter(m, .5 * K))
    # Polished flat, it mirrors a window over all the feathers at once.
    band = np.clip(1 - np.abs((X * .8 + Y * .6) - 398) / 15, 0, 1) + .6 * np.clip(1 - np.abs((X * .8 + Y * .6) - 432) / 6, 0, 1)
    cv.over(np.ones(3), np.clip(band * 3, 0, 1) * .17 * np.clip(sum(ms), 0, 1))
    return cv

FLAT = {  # up to 24px: three feathers, flat, from light to dark
    "porcelain": ("#2f6fe0", "#1f55c0", "#143f96"), "glass": ("#16bfee", "#1f8dff", "#3a55ff"),
    "paper": ("#e4542a", "#c23a1a", "#93260f"), "ink": ("#101114", "#101114", "#5d5f66"), "wool": ("#d5352b", "#2c7d57", "#b4231b"),
    "lacquer": ("#b5251a", "#b07614", "#7c1c10"), "cinder": ("#b8380a", "#cf4c10", "#9c2f0a"),
    "classic": ("#2a74f5", "#1f5fd6", "#1a4cb0"),
}
FLAT_DARK = {
    "porcelain": ("#7fadff", "#5c93f5", "#3f77dd"), "glass": ("#5fe2ff", "#4bb2ff", "#6d86ff"),
    "paper": ("#ffc27d", "#f09a55", "#d67a3b"), "ink": ("#f2f2f4", "#f2f2f4", "#a2a4ab"), "wool": ("#ff7468", "#6fcf9f", "#e0574b"),
    "lacquer": ("#f6c463", "#ff7a5e", "#e0a03a"), "cinder": ("#ffb765", "#f0802a", "#e2621a"),
    "classic": ("#e4eeff", "#a9c8ff", "#6fa0fb"),
}

# The icons of the exe and the shortcuts lie on any wallpaper or taskbar.
FLAT_ICON = {
    "porcelain": ("#4a82e8", "#3f77dd", "#2f66d0"), "glass": ("#16a5dc", "#1f8dff", "#5a6cff"),
    "paper": ("#e4542a", "#d1461f", "#bd3c1a"), "ink": FLAT["ink"], "wool": ("#dd4238", "#2f8a60", "#cf3a30"),
    "lacquer": ("#d23a26", "#c98d24", "#c2331f"), "cinder": ("#ee7a26", "#d9560f", "#c0400c"),
    "classic": ("#4a86f0", "#2f74ea", "#2767dc"),
}

def small(kind, colours, px):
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
    for m, c in zip(ms, colours[kind]):
        cv.over(hexc(c), m)
    return cv


def classic(dark):
    """`assets/classic/yeager.svg`: the wing on a tile of graphite. The same in
    light and dark, and it fills the picture, so it needs no `crop`."""
    cv = Canvas()
    down = Y / 512
    # A corner that runs into the sides, as the file has it.
    d = np.maximum(np.maximum(np.abs(X - 256), np.abs(Y - 256)) - 90, 0)
    ax, ay = np.maximum(np.abs(X - 256) - 90, 0) / 150, np.maximum(np.abs(Y - 256) - 90, 0) / 150
    away = (1 - (ax**5 + ay**5) ** .2) * 150
    tile = np.clip(away * K + .5, 0, 1) * (d < 151)
    cv.over(mix(hexc("#3a404c"), hexc("#14171d"), down), tile)
    # The wing, a little smaller and in the middle.
    whole = np.clip(sum(feathers(0)), 0, 1)
    k = .86
    at = [(Y - 256) / k + 249, (X - 256) / k + 259]
    wing = nd.map_coordinates(whole, [a * K for a in at], order=1)
    shade = nd.gaussian_filter(nd.shift(wing, (6 * K, 0), order=1), 7 * K)
    cv.over(hexc("#000000"), shade * .26 * tile)
    t = np.clip(((at[1] - 110) * 330 + (at[0] - 430) * -340) / (330**2 + 340**2), 0, 1)
    blue = np.where((t < .55)[..., None], mix(hexc("#2a74f5"), hexc("#8db8ff"), t / .55), mix(hexc("#8db8ff"), hexc("#ffffff"), (t - .55) / .45))
    cv.over(blue, wing * tile)
    rim = np.where(down < .45, .42 + (.06 - .42) * down / .45, .06 + .04 * (down - .45) / .55)
    cv.over(hexc("#ffffff"), rim * tile * np.clip(6 - away + .5, 0, 1))
    cv.over(hexc("#000000"), .28 * tile * np.clip(1.5 - away + .5, 0, 1))
    return cv


MAKE = dict(porcelain=porcelain, glass=glass, paper=paper, ink=ink, wool=wool, lacquer=lacquer, cinder=cinder, classic=classic)


# The greys of the resting wing: its darkest and its lightest tone.
REST = {
    ("paper", False): ((168, 150, 128), (222, 208, 186)), ("paper", True): ((92, 72, 54), (150, 126, 100)),
    ("wool", False): ((150, 164, 158), (216, 224, 218)), ("wool", True): ((66, 92, 84), (128, 152, 143)),
    ("lacquer", False): ((160, 142, 126), (226, 214, 194)), ("lacquer", True): ((88, 62, 48), (152, 126, 102)),
    ("classic", False): ((109, 110, 116), (236, 236, 239)), ("classic", True): ((109, 110, 116), (236, 236, 239)),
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


def faded(cv, crop=(48, 44, 424)):
    """The shadow runs out before the edge of the picture."""
    x, y, side = crop
    edge = np.minimum(np.minimum(X - x, x + side - X), np.minimum(Y - y, y + side - Y))
    cv.a = cv.a * np.maximum(np.clip(edge / 14, 0, 1), np.clip(cv.a * 2 - 1, 0, 1))
    return cv


def edged(cv, wide):
    """A rim of paper, so that black ink shows on a dark taskbar as well."""
    body = nd.distance_transform_edt(cv.a < .5) / K
    out = Canvas()
    out.over(hexc("#fbfaf6"), np.clip(wide - body + .5, 0, 1))
    out.over(cv.c, cv.a)
    return out


def palette(im, colours):
    """The picture in a few well chosen colours, a third of the size."""
    a = np.asarray(im.convert("RGBA")).astype(float)
    flat = a.reshape(-1, 4).copy(); flat[:, :3] *= flat[:, 3:] / 255
    seen = np.unique(flat, axis=0)
    centres, _ = kmeans2(seen, seen[np.linspace(0, len(seen) - 1, colours - 1).astype(int)], iter=12, minit="matrix")
    centres = np.vstack([np.zeros(4), centres])
    at = cKDTree(centres).query(flat)[1].astype("uint8").reshape(a.shape[:2])
    rgba = centres.copy(); rgba[:, :3] /= np.maximum(rgba[:, 3:], 1) / 255
    rgba = np.clip(rgba + .5, 0, 255).astype("uint8")
    out = Image.fromarray(at, "P")
    out.putpalette(rgba[:, :3].tobytes())
    out.info["transparency"] = rgba[:, 3].tobytes()
    return out


def icon(kind):
    """Every size Windows asks for, as (size, picture)."""
    cv = edged(ink(False), 9) if kind == "ink" else classic(False) if kind == "classic" else faded(MAKE[kind](False))
    whole = {"crop": (0, 0, 512)} if kind == "classic" else {}
    sizes = [(px, cv.out(px, **whole)) for px in (32, 40, 48, 64)]
    sizes.append((256, palette(cv.out(256, **whole), 256).convert("RGBA")))
    for px in (24, 20, 16):
        flat = small(kind, FLAT_ICON, px)
        sizes.insert(0, (px, (edged(flat, 424 / px) if kind == "ink" else flat).out(px)))
    return sizes


def paint(job):
    kind, dark = job
    out = ROOT / "crates/app/ui/wing"
    if dark is None:
        sizes = icon(kind)
        big = sizes[-1][1]
        big.save(ROOT / f"assets/icons/yeager-{kind}.ico", format="ICO", sizes=[(px, px) for px, _ in sizes],
                 append_images=[im for _, im in sizes[:-1]])
        if kind == RELEASE:
            palette(big, 256).save(ROOT / "assets/icons/yeager.png", optimize=True)
        return
    name = "dark" if dark else "light"
    wing = classic(dark).out(192, (0, 0, 512)) if kind == "classic" else faded(MAKE[kind](dark)).out(192)
    palette(wing, 256).save(out / f"{kind}-{name}.png", optimize=True)
    cold = faded(cinder(dark, False)).out(192) if kind == "cinder" else resting(wing, kind, dark)
    palette(cold, 64).save(out / f"{kind}-{name}-off.png", optimize=True)
    small(kind, FLAT_DARK if dark else FLAT, 48).out(48).save(out / f"{kind}-{name}-24.png", optimize=True)


def main():
    (ROOT / "crates/app/ui/wing").mkdir(exist_ok=True)
    with Pool() as pool:
        pool.map(paint, [(kind, dark) for kind in (sys.argv[1:] or MAKE) for dark in (False, True, None)])


if __name__ == "__main__":
    main()
