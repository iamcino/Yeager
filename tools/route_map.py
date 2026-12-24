#!/usr/bin/env python3
"""Draws Home: a small town behind a huge round wall, and the road a connection
takes: from this PC past the signpost (DNS), the checkpoint (ad blocking) and
the lanes (TCP) to the wall (the network, which the engine flies over) and the
web page in the world outside.

    python3 tools/route_map.py          # writes crates/app/ui/scene/*.svg
"""
import math
import sys
import festive
import scene_blocks as hs
import tet
from scene_blocks import OUT, TONES, box, poly, shadow

W, H = 880, 580
hs.W, hs.H, hs.UNIT, hs.ORIGIN = W, H, 23.0, (452.0, 336.0)
at = hs.at


def line(a, b, colour, width, more=""):
    return f'<path d="M{a[0]:.1f} {a[1]:.1f}L{b[0]:.1f} {b[1]:.1f}" stroke="{colour}" stroke-width="{width}" stroke-linecap="round" fill="none" {more}/>'


def ground(t, x, y, dx, dy):
    lift = [at(x, y), at(x + dx, y), at(x + dx, y + dy), at(x, y + dy)]
    return shadow([(px, py + 20) for px, py in lift], t, 9) + box(x, y, -0.45, dx, dy, 0.45, t["ground"], t["rim"])


def page(t, y):
    o = [shadow([at(-1.7, y + .3), at(1.9, y + .3), at(1.9, y + 1.2), at(-1.7, y + 1.2)], t, 4, .9),
         box(-1.7, y, 0, 3.4, .4, 2.7, t["item"], t["rim"])]
    f = lambda u, v: at(-1.7 + u * 3.4, y + .4, v * 2.7)  # noqa: E731
    o.append(poly([f(.07, .92), f(.93, .92), f(.93, .08), f(.07, .08)], f'fill="{t["screen"]}"'))
    for u0, u1, v in ((.16, .5, .76), (.16, .84, .56), (.16, .84, .39), (.16, .66, .22)):
        o.append(line(f(u0, v), f(u1, v), t["mark"], 3, 'opacity=".7"'))
    if t.get("snow"):
        o.append(festive.cap(at(-1.7, y, 2.7), at(1.7, y, 2.7), at(1.7, y + .4, 2.7), at(-1.7, y + .4, 2.7), 3))
    if t.get("tet"):
        o.append(tet.flower(at(-1.7, y + .4, 2.7), 8, tet.DAO) + tet.flower(at(-1.25, y + .4, 2.62), 5.5, tet.DAO, .5))
    return "".join(o)


TOWN = (0.0, 2.6)   # its middle
RING = 9.6          # to the inner face of the wall
THICK, TALL = 1.5, 5.0


def ring(angle, radius, z=0.0):
    a = math.radians(angle)
    return at(TOWN[0] + radius * math.cos(a), TOWN[1] + radius * math.sin(a), z)


def disc(t, radius):
    """The town's ground, a round slab."""
    edge = [ring(a, radius) for a in range(0, 360, 3)]
    low = [ring(a, radius, -.55) for a in range(-45, 136, 3)]
    rim = [ring(a, radius) for a in range(-45, 136, 3)]
    polish = ""
    if t.get("tet"):   # the coats lie on each other at the cut edge
        for i, c in enumerate((*t["coats"], t["ground"][2])):
            z = -.55 * i / 4
            polish += poly([ring(a, radius, z) for a in range(-45, 136, 3)] + [ring(a, radius, z - .55 / 4) for a in range(135, -46, -3)], f'fill="{c}"')
        r = 1.2247 * radius * hs.UNIT   # a circle, seen from this height
        polish += poly(edge, f'fill="{t["ground"][0]}"') + tet.floor(t, at(*TOWN), (r, r / 1.7321), dark(t))
    # A round edge has no corner: its tone runs evenly from the lit side.
    x0, x1 = rim[-1][0], rim[0][0]
    turn = (f'<linearGradient id="edge" gradientUnits="userSpaceOnUse" x1="{x0:.1f}" y1="0" x2="{x1:.1f}" y2="0">'
            f'<stop offset=".08" stop-color="{t["ground"][1]}"/><stop offset=".92" stop-color="{t["ground"][2]}"/></linearGradient>')
    return (shadow([(x, y + 24) for x, y in edge], t, 9)
            + turn + poly(rim + low[::-1], 'fill="url(#edge)"')
            + poly(edge, f'fill="{t["ground"][0]}"') + polish
            + f'<path d="M{"L".join("%.1f %.1f" % q for q in rim)}" fill="none" stroke="{t["rim"]}" stroke-width="1" opacity=".75"/>')


def tone(t, light):
    """Between the wall's shaded and lit face."""
    a, b = (tuple(int(c[i:i + 2], 16) for i in (1, 3, 5)) for c in (t["wall"][2], t["wall"][1]))
    return "#" + "".join(f"{round(p + (q - p) * light):02x}" for p, q in zip(a, b))


def end(t, a):
    """The wall cut through at angle `a`, facing the viewer."""
    outer, c = RING + THICK, t["wall"][1]
    return poly([ring(a, RING, 0), ring(a, outer, 0), ring(a, outer, TALL), ring(a, RING, TALL)], f'fill="{c}" stroke="{c}" stroke-width="1"')


def gate_in_wall(t):
    """The closed gate, where the road ends."""
    f = lambda u, z: at(u, TOWN[1] - math.sqrt(RING ** 2 - u * u) + .02, z)  # noqa: E731
    arch = [f(-1.5, 0)] + [f(-1.5 * math.cos(math.radians(k)), 1.7 + 1.1 * math.sin(math.radians(k))) for k in range(0, 181, 12)] + [f(1.5, 0)]
    o = [poly(arch, f'fill="{t["wall"][2]}" stroke="{t["joint"]}" stroke-width="1.6" stroke-opacity=".7" stroke-linejoin="round"')]
    for u in (-1, -.5, 0, .5, 1):
        o.append(line(f(u, .1), f(u, 1.65 + 1.0 * math.sqrt(1 - (u / 1.5) ** 2)), t["joint"], 1.4, 'opacity=".5"'))
    for z in (.7, 1.5):
        o.append(line(f(-1.45, z), f(1.45, z), t["joint"], 1.4, 'opacity=".5"'))
    return o


def wall(t, _y):
    """A huge arc, far higher than the houses, closed where the road meets it."""
    clear, stitch = t.get("clear", 1.0), t.get("stitch")
    outer = RING + THICK
    first, last, step = -172, 4, 4
    o = [shadow([ring(a, RING - 1.7) for a in range(first, last + 1, 4)] + [ring(a, RING) for a in range(last, first - 1, -4)], t, 4, .9),
         group := f'<g opacity="{(clear + 1) / 2}">']
    line_of = lambda pts: "M" + "L".join("%.1f %.1f" % q for q in pts)  # noqa: E731
    # The inner face, lit where it turns to the left.
    for a in range(first, last, step):
        mid = math.radians(a + step / 2)
        if math.cos(mid) + math.sin(mid) < 0:
            face = [ring(a, RING, 0), ring(a + step, RING, 0), ring(a + step, RING, TALL), ring(a, RING, TALL)]
            c = tone(t, min(1, .55 + .5 * -math.sin(mid) - .35 * -math.cos(mid)))
            o.append(poly(face, f'fill="{c}" stroke="{c}" stroke-width="1"'))
    # Courses and joints.
    joints, rows = [], 9
    seen = range(first, -44, 4)
    for r in range(1, rows):
        joints.append(line_of([ring(a, RING, TALL * r / rows) for a in seen]))
    for r in range(rows):
        for a in range(first + (4 if r % 2 else 8), -46, 8):
            joints.append(line_of([ring(a, RING, TALL * r / rows), ring(a, RING, TALL * (r + 1) / rows)]))
    dash = ' stroke-linecap="round" stroke-dasharray="3 3.4"' if stitch else ""
    o.append(f'<path d="{"".join(joints)}" fill="none" stroke="{t["joint"]}" stroke-width="{1.4 if stitch else .9}" opacity="{.8 if stitch else .34}"{dash}/>')
    o += gate_in_wall(t)
    if t.get("snow"):
        o.append(festive.garland([ring(a, RING, TALL - .25) for a in range(first + 4, -47, 12)]))
        o.append(festive.wreath(at(0, TOWN[1] - RING + .05, 1.75), 11))
    if t.get("tet"):
        o.append(tet.lanterns([ring(a, RING, TALL - .25) for a in range(first + 6, -47, 13)]))
        f = lambda u, z: at(u, TOWN[1] - math.sqrt(RING ** 2 - u * u) + .03, z)  # noqa: E731
        for u in (-2.45, 1.75):
            o.append(tet.scroll(lambda k, v, u=u: f(u + k * .7, .5 + v * 2.5)))
        o.append(tet.flower(f(0, 1.7), 9, tet.MAI))
    # The far end is cut square as well, and shows how thick the wall is.
    o.append(end(t, first))
    # The houses stand before the inner face and behind the near part.
    o.append("</g>" + town(t) + group)
    # The outer face, seen only past the edge on the right.
    for a in range(first, last, step):
        mid = math.radians(a + step / 2)
        if math.cos(mid) + math.sin(mid) > 0:
            face = [ring(a, outer, 0), ring(a + step, outer, 0), ring(a + step, outer, TALL), ring(a, outer, TALL)]
            c = tone(t, max(0, (math.sin(mid) - math.cos(mid)) * .35))
            o.append(poly(face, f'fill="{c}" stroke="{c}" stroke-width="1"'))
    # The end that faces the viewer.
    o.append(end(t, last))
    # The top, a walkway with a low parapet on the far side.
    top = [ring(a, RING, TALL) for a in range(first, last + 1, 2)] + [ring(a, outer, TALL) for a in range(last, first - 1, -2)]
    o.append(poly(top, f'fill="{t["wall"][0]}"'))
    if t.get("snow"):
        o.append(poly([ring(a, RING + .2, TALL + .16) for a in range(first, last + 1, 2)] + [ring(a, outer, TALL + .16) for a in range(last, first - 1, -2)], 'fill="#ffffff"'))
        for a in (first, last):   # its edge above the ends
            o.append(poly([ring(a, RING + .2, TALL), ring(a, outer, TALL), ring(a, outer, TALL + .16), ring(a, RING + .2, TALL + .16)], 'fill="#dfe5e2"'))
    if t.get("tet"):   # leaf by leaf, no two of one tone
        for i, a in enumerate(range(first, last, 8)):
            for k in (0, 1):
                r0, r1, b = RING + THICK * k / 2, RING + THICK * (k + 1) / 2, min(a + 8, last)
                c = ("#ffffff", "#7a3a12")[(i * 5 + k * 3) % 7 % 2]
                o.append(poly([ring(q, r0, TALL) for q in (a, (a + b) / 2, b)] + [ring(q, r1, TALL) for q in (b, (a + b) / 2, a)],
                              f'fill="{c}" fill-opacity="{.05 + .03 * ((i * 3 + k) % 4):.2f}" stroke="#fff0b8" stroke-width=".8" stroke-opacity=".6"'))
    o.append(f'<path d="{line_of([ring(a, RING, TALL) for a in range(first, last + 1, 2)])}" fill="none" stroke="{t["rim"]}" stroke-width="1.2" opacity=".85"/>')
    for a in range(first + 4, last - 2, 12):
        o.append(f'<path d="{line_of([ring(a, RING + .75, TALL), ring(min(a + 6, last), RING + .75, TALL)])}" fill="none" stroke="{t["joint"]}" stroke-width="1" opacity=".3"/>')
    # The New Year's pole stands inside and rises past the far wall.
    return "".join(o) + "</g>" + (tet.pole(-8.3, -.9, 8.2) if t.get("tet") else "")


def dark(t):
    return t["shadow"] == "#000000"


def tiles(t, ridge, eave):
    """Rows of tiles from the ridge to the eave, and the ridge in plaster."""
    mix = lambda p, q, k: (p[0] + (q[0] - p[0]) * k, p[1] + (q[1] - p[1]) * k)  # noqa: E731
    rows = "".join(line(mix(*ridge, k / 7), mix(*eave, k / 7), t["roof"][0], 1, 'opacity=".7"') for k in range(1, 7))
    return rows + line(*ridge, t["rim"], 2)


def house(t, x, y, w, d, h, turn=False):
    """A block with a pitched roof, low beside the wall."""
    c, roof = t.get("house", t["item"]), t.get("roof", t["wall"])
    lit = t.get("snow") or t.get("tet")
    o = [shadow([at(x, y + d * .5), at(x + w + .25, y + d * .5), at(x + w + .25, y + d + .35), at(x, y + d + .35)], t, 4, .5),
         box(x, y, 0, w, d, h, c, t["rim"])]
    k = .55 * (w if turn else d)
    e = .1
    if turn:   # the ridge runs along y
        m = x + w / 2
        o += [poly([at(x - e, y - e, h), at(m, y - e, h + k), at(m, y + d + e, h + k), at(x - e, y + d + e, h)], f'fill="{roof[0]}"'),
              poly([at(x, y + d, h), at(x + w, y + d, h), at(m, y + d, h + k)], f'fill="{c[1]}"'),
              poly([at(x + w + e, y - e, h), at(m, y - e, h + k), at(m, y + d + e, h + k), at(x + w + e, y + d + e, h)], f'fill="{roof[2]}"')]
        ridge = (at(m, y - e, h + k), at(m, y + d + e, h + k))
        if t.get("snow"):
            o.append(festive.roof_snow(ridge, (at(x + w + e, y - e, h), at(x + w + e, y + d + e, h)), True))
        if t.get("tet"):
            o.append(tiles(t, ridge, (at(x + w + e, y - e, h), at(x + w + e, y + d + e, h))))
        if lit:
            o += [festive.window(*(at(x + w * u, y + d, h * v) for u, v in ((.32, .25), (.68, .25), (.68, .72), (.32, .72))), dark(t))]
    else:
        m = y + d / 2
        o += [poly([at(x - e, y - e, h), at(x - e, m, h + k), at(x + w + e, m, h + k), at(x + w + e, y - e, h)], f'fill="{roof[0]}"'),
              poly([at(x + w, y, h), at(x + w, y + d, h), at(x + w, m, h + k)], f'fill="{c[2]}"'),
              poly([at(x - e, y + d + e, h), at(x - e, m, h + k), at(x + w + e, m, h + k), at(x + w + e, y + d + e, h)], f'fill="{roof[1]}"')]
        ridge = (at(x - e, m, h + k), at(x + w + e, m, h + k))
        if t.get("snow"):
            o.append(festive.roof_snow(ridge, (at(x - e, y + d + e, h), at(x + w + e, y + d + e, h)), True))
        if t.get("tet"):
            o.append(tiles(t, ridge, (at(x - e, y + d + e, h), at(x + w + e, y + d + e, h))))
        if lit:
            o += [festive.window(*(at(x + w, y + d * u, h * v) for u, v in ((.68, .25), (.32, .25), (.32, .72), (.68, .72))), dark(t))]
    return "".join(o)


HOUSES = [(-3.6, -4.0, 1.3, 1.1, .9, 0), (-5.6, -2.7, 1.2, 1.5, .8, 1), (3.0, -4.2, 1.5, 1.1, .9, 0),
          (-3.5, -1.6, 1.1, 1.4, 1.0, 1), (-7.4, .2, 1.4, 1.1, .8, 0), (-5.2, .5, 1.2, 1.4, 1.0, 1), (-7.6, -2.2, 1.0, 1.0, .7, 0)]


def town(t):
    things = [(x + y, house(t, x, y, *more)) for x, y, *more in HOUSES]
    if t.get("snow"):
        # The tree stands before the wall, with presents under it.
        x, y = -5.0, -4.6
        gifts = [festive.present(x - .9, y + .9, 0, .6, .6, .5, festive.GIFTS["cream"], festive.BERRY, t["rim"]),
                 festive.present(x + .5, y + .6, 0, .55, .55, .7, festive.GIFTS["red"], festive.GOLD, t["rim"])]
        things += [(x + y, festive.tree(t, x, y, 4.3, dark(t), True) + "".join(gifts)), (3.6, festive.tree(t, 6.2, -2.6, 2.4, dark(t)))]
    if t.get("tet"):
        things += [(-9.6, tet.blossom(t, -5.0, -4.6, 4.3, tet.MAI, 21, 5)), (3.6, tet.blossom(t, 6.0, -2.5, 2.6, tet.DAO, 4, 0, False))]
    return "".join(drawn for _, drawn in sorted(things, key=lambda it: it[0]))


def lanes(t, y0, y1):
    o = []
    y = y0
    while y > y1:
        o.append(f'<path d="M{"L".join("%.1f %.1f" % at(px, py) for px, py in ((-.62, y), (0, y - .62), (.62, y)))}" fill="none" stroke="{t["mark"]}" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round" opacity=".42"/>')
        y -= .95
    return "".join(o)


def gate(t, y):
    """Two posts, a beam and a grille: what is stopped piles up beside it."""
    o = [box(-2.15, y, 0, .5, .5, 2.6, t["item"], t["rim"])]
    for i in range(1, 7):
        x = -1.65 + i * .47
        o.append(line(at(x, y + .25, 2.4), at(x, y + .25, 1.25), t["mark"], 2.6, 'opacity=".55"'))
    o.append(box(1.65, y, 0, .5, .5, 2.6, t["item"], t["rim"]))
    o.append(box(-2.3, y - .08, 2.6, 4.6, .66, .42, t["item"], t["rim"]))
    if t.get("snow"):
        o.insert(1, festive.cane(-2.15, y, 0, .5, 2.6))
        o.insert(-1, festive.cane(1.65, y, 0, .5, 2.6))
        o.append(festive.cap(at(-2.3, y - .08, 3.02), at(2.3, y - .08, 3.02), at(2.3, y + .58, 3.02), at(-2.3, y + .58, 3.02), 3.4))
    if t.get("tet"):   # a village gate: red posts, scrolls and a tiled roof
        for i, x in ((1, -2.15), (len(o), 1.65)):
            o.insert(i, box(x, y, 0, .5, .5, 2.6, ("#d8402c", "#bf2c1c", "#8f1d11"), tet.GOLD) + tet.scroll(lambda k, v, x=x: at(x + .06 + k * .38, y + .5, .35 + v * 1.9), 3))
        o.append(tet.eaves(at(-2.6, y - .3, 3.02), at(2.6, y - .3, 3.02), at(2.6, y + .8, 3.02), at(-2.6, y + .8, 3.02), 15, t["roof"], t["rim"]))
        o.append(tet.lantern(at(-2.1, y + .8, 2.95), 6.5) + tet.lantern(at(2.1, y + .8, 2.95), 6.5))
    return "".join(o)


def junk(t, y):
    c = t["wall"]
    if t.get("tet"):
        return tet.cakes(t, 2.8, y)
    if t.get("snow"):   # what the gate stops lies there wrapped
        g, r = festive.GIFTS, t["rim"]
        return "".join([shadow([at(2.8, y), at(4.6, y), at(4.6, y + 1.9), at(2.8, y + 1.9)], t, 4, .8),
                        festive.present(2.8, y, 0, .8, .8, .8, g["green"], festive.GOLD, r), festive.present(3.75, y + .25, 0, .75, .75, .75, g["cream"], festive.BERRY, r),
                        festive.present(3.0, y + 1, 0, .75, .75, .7, g["red"], "#fff4e0", r)])
    return "".join([shadow([at(2.8, y), at(4.6, y), at(4.6, y + 1.9), at(2.8, y + 1.9)], t, 4, .8),
                    box(2.8, y, 0, .75, .75, .75, c, t["rim"]), box(3.7, y + .25, 0, .75, .75, .75, c, t["rim"]),
                    box(3.0, y + 1, 0, .7, .7, .7, c, t["rim"]), box(3.15, y + .35, .75, .65, .65, .65, c, t["rim"])])


def signpost(t, y):
    o = [shadow([at(-2.9, y), at(-1.8, y), at(-1.8, y + 1), at(-2.9, y + 1)], t, 4, .8),
         box(-2.6, y, 0, .26, .26, 3.9, t["item"], t["rim"])]
    for z, right in ((2.9, True), (2.05, False)):
        x = -3.6
        w = 2.5
        tip = .5
        f = [(x, z), (x + w, z), (x + w + tip, z + .32), (x + w, z + .64), (x, z + .64)] if right else \
            [(x, z), (x + w, z), (x + w, z + .64), (x, z + .64), (x - tip, z + .32)]
        o.append(poly([at(px, y + .26, pz) for px, pz in f], f'fill="{t["item"][2]}" stroke="{t["item"][2]}" stroke-width="3" stroke-linejoin="round"'))
        o.append(poly([at(px, y + .42, pz) for px, pz in f], f'fill="{t["item"][0]}" stroke="{t["rim"]}" stroke-width="1" stroke-linejoin="round"'))
        o.append(line(at(x + .35, y + .42, z + .32), at(x + w - .35, y + .42, z + .32), t["mark"], 3, 'opacity=".7"'))
    if t.get("snow"):
        o.append(festive.cap(at(-3.6, y + .2, 3.54), at(-1.1, y + .2, 3.54), at(-1.1, y + .42, 3.54), at(-3.6, y + .42, 3.54), 2.6))
        o.append(festive.blob([(p[0] + dx, p[1] + dy) for p in (at(-2.47, y + .13, 3.9),) for dx, dy in ((-7, 3), (-6, -5), (0, -8), (6, -5), (7, 3), (0, 6))], festive.SNOW))
    if t.get("tet"):
        o.append(tet.flower(at(-3.6, y + .42, 3.52), 7, tet.MAI) + tet.flower(at(-3.15, y + .42, 3.6), 4.8, tet.MAI, .5) + tet.envelope((at(-1.2, y + .42, 2.0)[0], at(-1.2, y + .42, 2.0)[1] + 9), 9, 13))
    return "".join(o)


def pc(t, y):
    o = [shadow([at(-1.5, y + .3), at(2.1, y + .3), at(2.1, y + 1.7), at(-1.5, y + 1.7)], t, 4, .9),
         box(-.75, y, 0, 1.5, 1.0, .16, t["item"], t["rim"]),
         box(-.2, y + .3, .16, .4, .28, .5, t["item"], t["rim"]),
         box(-1.8, y + .3, .6, 3.6, .36, 2.2, t["item"], t["rim"])]
    f = lambda u, v: at(-1.8 + u * 3.6, y + .66, .6 + v * 2.2)  # noqa: E731
    o.append(poly([f(.06, .91), f(.94, .91), f(.94, .09), f(.06, .09)], f'fill="{t["screen"]}"'))
    if t.get("snow"):
        o.append(festive.cap(at(-1.8, y + .3, 2.8), at(1.8, y + .3, 2.8), at(1.8, y + .66, 2.8), at(-1.8, y + .66, 2.8), 3.2))
        for low, half, up in ((.18, .19, .42), (.36, .15, .60), (.54, .11, .78)):
            o.append(poly([f(.5 - half, low), f(.5 + half, low), f(.5, up)], f'fill="{t["mark"]}"'))
        o.append(festive.dot(f(.5, .81), 3, festive.GOLD))
    if t.get("tet"):   # a red envelope on the screen, a sprig on the frame
        o.append(poly([f(.33, .82), f(.67, .82), f(.67, .18), f(.33, .18)], f'fill="{tet.RED}"') + poly([f(.33, .82), f(.67, .82), f(.5, .62)], f'fill="{tet.DEEP}"'))
        o.append(tet.flower(f(.5, .44), 7.5, tet.MAI) + tet.flower(f(0, 1), 8, tet.DAO) + tet.flower(f(.11, 1.02), 5.5, tet.DAO, .5))
    return "".join(o)


DEFS = ('<defs><filter id="b9" x="-40%" y="-40%" width="180%" height="180%"><feGaussianBlur stdDeviation="10"/></filter>'
        '<filter id="b4" x="-60%" y="-60%" width="220%" height="220%"><feGaussianBlur stdDeviation="4.5"/></filter>'
        '<filter id="i" x="-5%" y="-5%" width="110%" height="110%"><feTurbulence type="fractalNoise" baseFrequency=".03" numOctaves="2" seed="3"/>'
        '<feDisplacementMap in="SourceGraphic" scale="4" xChannelSelector="R" yChannelSelector="G"/></filter></defs>')

# Each object stands on its own, so it can answer a touch: its drawing and the
# part of the map it needs (left, top, width, height). Far to near.
OBJECTS = {
    "page": (lambda t: page(t, -15.2), (690, 60, 130, 165)),
    "wall": (lambda t: wall(t, 0), (195, 5, 535, 510)),
    "lanes": (lambda t: lanes(t, -1.6, -5.2), (470, 262, 100, 60)),
    "gate": (lambda t: gate(t, .8) + junk(t, .9), (355, 230, 185, 215)),
    "sign": (lambda t: signpost(t, 5.2), (235, 262, 110, 150)),
    "pc": (lambda t: pc(t, 8.8), (190, 345, 135, 165)),
}


def svg(name, body, area=(0, 0, W, H)):
    x, y, w, h = area
    look = ' filter="url(#i)"' if TONES[name].get("brush") else ""
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="{x} {y} {w} {h}">'
            f"{DEFS}<g{look}>{body}</g></svg>\n")


def yard(t):
    """The free ground in front, in the season."""
    if t.get("tet"):
        return tet.kumquat(t, 9.98, 5.31, .82) + tet.drum(t, 7.45, 7.75)
    return festive.tree(t, 9.3, 5.4, 1.7, dark(t)) + festive.tree(t, 8.9, 6.7, 1.45, dark(t)) + festive.snowman(t, 7.45, 7.85)


def grounds(t):
    path = lambda y0, y1: poly([at(-1.4, y0), at(1.4, y0), at(1.4, y1), at(-1.4, y1)], f'fill="{t["ground"][1]}" opacity=".55"')  # noqa: E731
    far = ground(t, -3, -16.6, 6, 4.2) + ground(t, -1.4, -12.4, 2.8, 4.0)
    return far + disc(t, RING + THICK + .5) + path(-6.9, 11.2) + (yard(t) if t.get("snow") or t.get("tet") else "")


def files():
    for name, t in TONES.items():
        yield f"ground-{name}.svg", svg(name, grounds(t), (0, 0, W, H + 40))
        for what, (draw, area) in OBJECTS.items():
            yield f"{what}-{name}.svg", svg(name, draw(t), area)
    yield "drop.svg", hs.drop()
    yield "sleigh.svg", festive.sleigh()
    yield "swallows.svg", tet.swallows()


if __name__ == "__main__":
    drawn = dict(files())
    if "--check" in sys.argv:
        stale = [n for n, text in drawn.items() if not (OUT / n).is_file() or (OUT / n).read_text() != text]
        if stale:
            sys.exit(f"out of date, run tools/route_map.py: {', '.join(stale)}")
    else:
        for name, text in drawn.items():
            (OUT / name).write_text(text)
