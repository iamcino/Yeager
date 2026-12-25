"""The boards of the signpost on the DNS page, seen from the front: one plain and
one chosen in each material, and the post they hang on. Their words and logos are
laid over them by ui/signs.slint, so nothing here comes under a word but one colour.
"""
import random

import crafts
from scene_blocks import TONES, line, mixed, path, poly

W, H = 400, 44
# The face and what is chosen, light and dark: the colours of the kit's theme-data.slint.
FACE = {
    "porcelain": ("#ffffff", "#22304f"), "glass": ("#f6f9ff", "#20305a"), "paper": ("#fffaf0", "#53351f"), "ink": ("#f8f8f6", "#1b1b20"),
    "cinder": ("#eee8e1", "#2c2725"), "wool": ("#fffdf6", "#274439"), "lacquer": ("#fff6e0", "#48200f"),
}
CHOSEN = {
    "porcelain": ("#1650b8", "#2f62c4"), "glass": ("#0a58d8", "#55adff"), "paper": ("#b23a22", "#f09a55"), "ink": ("#15161a", "#eeeff2"),
    "cinder": ("#ffffff", "#ffffff"),   # ui/signs.slint dyes it with the flame
    "wool": ("#b3221a", "#b8281f"), "lacquer": ("#a5190f", "#e2a745"),
}
# Towards the town, which lies to the left of the sheet.
SHAPE = [(4, 20), (22, 4), (396, 4), (396, 36), (22, 36)]


def inset(d):
    return [(4 + 1.4 * d, 20), (22 + .5 * d, 4 + d), (396 - d, 4 + d), (396 - d, 36 - d), (22 + .5 * d, 36 - d)]


def lower(points, by):
    return [(x, y + by) for x, y in points]


def ridge(points, colour, width, opacity):
    return f'<path d="{path(points)}" fill="none" stroke="{colour}" stroke-width="{width}" stroke-linecap="round" stroke-linejoin="round" opacity="{opacity}"/>'


def board(name, chosen):
    material, tone = name.split("-")
    t, night = TONES[name], tone == "dark"
    c = (CHOSEN if chosen else FACE)[material][night]
    deep = mixed(c, "#000000", .42 if chosen or night else .16)
    soft = poly(lower(SHAPE, 4), f'fill="{t["shadow"]}" opacity="{.34 if night else .16}" filter="url(#soft)"')
    if material == "porcelain":   # thick rounded slip, cobalt that stops short of the edge
        edge = 'stroke-width="7" stroke-linejoin="round"'
        o = soft + poly(lower(inset(3.5), 3), f'fill="{deep}" stroke="{deep}" {edge}') + poly(inset(3.5), f'fill="{c}" stroke="{c}" {edge}')
        o += poly(inset(4), f'fill="none" stroke="{"#ffffff" if chosen else t["mark"]}" stroke-width="1" stroke-linejoin="round" opacity="{.45 if chosen else .5}"')
        return o
    if material == "glass":   # the face stays empty, light gathers in the edges
        o = soft + poly(SHAPE, f'fill="{c}" fill-opacity="{.96 if chosen else .9}"')
        o += ridge([SHAPE[4], SHAPE[0], SHAPE[1], SHAPE[2]], "#ffffff", 1.4, .8 if night else 1) + ridge([SHAPE[2], SHAPE[3], SHAPE[4]], t["joint"] if night else "#7ea6e8", 1, .55)
        return o + crafts.spectrum([(392.5, 9), (392.5, 31)], .8)
    if material == "paper":   # one sheet, folded once near the tip, the corner cut
        cut = SHAPE[:2] + [(388, 4), (396, 12), (396, 36), (22, 36)]
        o = soft + poly(cut, f'fill="{c}"') + poly([SHAPE[0], SHAPE[1], SHAPE[4]], f'fill="{t["fold"]}" opacity=".12"')
        return o + line(SHAPE[1], SHAPE[4], t["fold"], .8, 'opacity=".35"') + ridge([SHAPE[0], SHAPE[1], (388, 4)], "#ffffff", .8, .3 if night else .9)
    if material == "ink":   # nothing but the brush
        ring = SHAPE + SHAPE[:1]
        if chosen:
            o = poly(SHAPE, f'fill="{c}"')
            return o + "".join(crafts.brush([a, b], 4.5, c, 31 + i) for i, (a, b) in enumerate(zip(ring, ring[1:])))
        o = poly(SHAPE, f'fill="{mixed(c, t["mark"], .05 if night else .035)}"')
        return o + "".join(crafts.brush([a, b], 1.5, t["mark"], 11 + i, opacity=.75) for i, (a, b) in enumerate(zip(ring, ring[1:])))
    if material == "cinder":   # matt right to the edge; the chosen one glows evenly
        return ("" if chosen else soft + poly(lower(SHAPE, 2.5), f'fill="{deep}"')) + poly(SHAPE, f'fill="{c}" stroke="{c}" stroke-width="1.5" stroke-linejoin="round"')
    if material == "wool":   # a border of whole stitches, plain where the words are
        edge = 'stroke-width="9" stroke-linejoin="round"'
        o = soft + poly(lower(inset(4.5), 2), f'fill="{deep}" stroke="{deep}" {edge}') + poly(inset(4.5), f'fill="{c}" stroke="{c}" {edge}')
        thread = "#ffffff" if chosen else ("#8fb3a4" if night else "#c23a2e")
        d = "".join(f"M{x} {y}l2.6 3.4l2.6 -3.4" for y in (6.4, 30.2) for x in range(26, 388, 8))
        return o + f'<path d="{d}" fill="none" stroke="{thread}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" opacity=".6"/>'
    # Lacquer: ground flat, the coats show at the foot, one hard line of light.
    o = soft
    for k, coat in enumerate((t["coats"][2], t["coats"][1], t["coats"][0])):
        o += poly(lower(SHAPE, 3.6 - 1.2 * k), f'fill="{coat}"')
    o += poly(SHAPE, f'fill="{c}"')
    rnd = random.Random(7)
    for _ in range(9):   # gold leaf at the far end, clear of the words
        x, y, s = rnd.uniform(384, 392), rnd.uniform(7, 30), rnd.uniform(1.4, 3)
        o += poly([(x, y), (x + s, y - .4), (x + s * .9, y + s), (x + .3, y + s * .8)], f'fill="{t["joint"]}" opacity=".85"')
    return o + ridge([(24, 6.2), (380, 6.2)], "#ffffff" if chosen and not night else t["joint"], .9, .7)


def post(name):
    t, night = TONES[name], name.endswith("dark")
    a, b, c = t["item"]
    if t.get("snow"):   # a candy cane
        o = '<rect x="2" width="12" height="400" fill="#fffaf2"/>'
        return o + "".join(poly([(2, y + 9), (14, y), (14, y + 9), (2, y + 18)], 'fill="#c8362b"') for y in range(-10, 400, 18))
    if t.get("make") == "glass":
        return f'<rect x="2.6" y=".6" width="10.8" height="399" fill="{b}" fill-opacity=".45" stroke="#ffffff" stroke-width="1.2" stroke-opacity=".9"/>'
    if t.get("make") == "ink":
        return crafts.brush([(8, 1), (8.6, 200), (7.6, 399)], 10, t["mark"], 5, dry=.3)
    return f'<rect x="2" width="7" height="400" fill="{b if night else a}"/><rect x="9" width="5" height="400" fill="{c}"/>' + (
        f'<rect x="2.5" width="11" height="400" fill="none" stroke="{t["mark"]}" stroke-width=".8" opacity=".5"/>' if t.get("make") == "porcelain" else "")


def files():
    soft = '<defs><filter id="soft" x="-5%" y="-30%" width="110%" height="170%"><feGaussianBlur stdDeviation="1.8"/></filter></defs>'
    svg = lambda w, h, body: f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}">{body}</svg>\n'  # noqa: E731
    for name in TONES:
        yield f"board-{name}.svg", svg(W, H, soft + board(name, False))
        yield f"board-on-{name}.svg", svg(W, H, soft + board(name, True))
        yield f"post-{name}.svg", svg(16, 400, post(name))
