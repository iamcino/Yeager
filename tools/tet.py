"""Tết in the town of tools/route_map.py: the yellow apricot tree of the south
and the peach of the north, lanterns along the wall, the New Year's pole, red
scrolls, rice cakes, a kumquat, the drum of the festival, and swallows above it
all. Only the lacquer material has it.
"""
import math
import random

import festive
import scene_blocks as hs
from festive import blob, dot
from scene_blocks import poly, shadow

GOLD, OLD_GOLD, RED, DEEP = "#f0c04e", "#c48a26", "#cf2f1e", "#8c1a10"
MAI, DAO = ("#ffd23c", "#f4b21e", "#c9601a"), ("#f7a3b0", "#ec6f86", "#b3243c")


def at(x, y, z=0.0):
    return hs.at(x, y, z)


def stroke(points, colour, width, more=""):
    return f'<path d="M{"L".join("%.1f %.1f" % p for p in points)}" fill="none" stroke="{colour}" stroke-width="{width}" stroke-linecap="round" stroke-linejoin="round" {more}/>'


def flower(p, r, tones, turn=0.0):
    """Five petals and a heart."""
    o = [dot((p[0] + r * .62 * math.cos(turn + k * 1.2566), p[1] + r * .56 * math.sin(turn + k * 1.2566)), r * .52, tones[k % 2]) for k in range(5)]
    return "".join(o) + dot(p, r * .26, tones[2])


def blossom(t, x, y, high, tones, seed, envelopes=0, pot=True):
    """An old tree in flower, its twigs grown from one bent trunk."""
    rng = random.Random(seed)
    foot, u = at(x, y), hs.UNIT
    o = [shadow([at(x - 1, y - .3), at(x + 1.1, y - .7), at(x + 1.5, y + .6), at(x, y + 1.1)], t, 4, 1.0)]
    top = foot[1]
    if pot:   # glazed, as those of Bát Tràng
        w, h = 11, 13
        o += [f'<path d="M{foot[0] - w:.1f} {foot[1] - h:.1f}Q{foot[0] - w * .95:.1f} {foot[1] + 1:.1f} {foot[0] - w * .6:.1f} {foot[1] + 3:.1f}H{foot[0] + w * .6:.1f}Q{foot[0] + w * .95:.1f} {foot[1] + 1:.1f} {foot[0] + w:.1f} {foot[1] - h:.1f}Z" fill="#f4efe2"/>',
              f'<path d="M{foot[0] + w * .15:.1f} {foot[1] - h:.1f}H{foot[0] + w:.1f}Q{foot[0] + w * .95:.1f} {foot[1] + 1:.1f} {foot[0] + w * .6:.1f} {foot[1] + 3:.1f}H{foot[0]:.1f}Z" fill="#cfc6b2"/>',
              f'<path d="M{foot[0] - w * .92:.1f} {foot[1] - h * .55:.1f}q3 -4 6 0t6 0t6 0" stroke="#2f56a8" stroke-width="1.6" fill="none"/>',
              f'<ellipse cx="{foot[0]:.1f}" cy="{foot[1] - h:.1f}" rx="{w}" ry="3.4" fill="#5b3a22" stroke="#f4efe2" stroke-width="1.4"/>']
        top -= h
    ends, wood = [], []

    def grow(p, angle, length, width, left):
        bend = angle + rng.uniform(-.28, .28)
        q = (p[0] + math.sin(bend) * length, p[1] - math.cos(bend) * length)
        wood.append((p, q, width))
        for k in (.45, 1):
            if left < 3:
                ends.append((p[0] + (q[0] - p[0]) * k, p[1] + (q[1] - p[1]) * k))
        if left:
            for side in (-1, 1, rng.choice((-.2, .25))):
                if side in (-1, 1) or left > 1:
                    grow(q, bend * .72 + side * rng.uniform(.42, .85), length * rng.uniform(.62, .8), width * .62, left - 1)
    grow((foot[0], top), rng.uniform(-.12, .12), high * u * .29, 5.2 if high > 3 else 3.4, 4 if high > 3 else 3)
    for a, b, w in wood:
        o.append(stroke([a, b], "#4a2a1a", f"{w:.1f}"))
    for a, b, w in wood:
        if w > 1.8:
            o.append(stroke([(a[0] - w * .22, a[1]), (b[0] - w * .22, b[1])], "#8a5a38", f"{w * .28:.1f}"))
    rng.shuffle(ends)
    r = 3.7 if high > 3 else 3.0
    for p in ends:
        q = (p[0] + rng.uniform(-3, 3), p[1] + rng.uniform(-3, 3))
        kind = rng.random()
        o.append(flower(q, r * rng.uniform(.85, 1.2), tones, rng.random()) if kind < .66 else
                 dot(q, 1.5, tones[1]) if kind < .86 else
                 f'<ellipse cx="{q[0]:.1f}" cy="{q[1]:.1f}" rx="3" ry="1.3" fill="#7fa04a" transform="rotate({rng.randint(-70, 70)} {q[0]:.1f} {q[1]:.1f})"/>')
    # Red envelopes on the lower twigs.
    low = sorted(ends, key=lambda p: -p[1])
    hung = []
    for p in low:
        if len(hung) < envelopes and all(abs(p[0] - h[0]) > 11 for h in hung):
            hung.append(p)
            o.append(envelope((p[0], p[1] + 8 + 5 * (len(hung) % 2)), 7, 10))
    return "".join(o)


def envelope(p, w, h):
    """Lì xì: red paper with a gold coin."""
    x, y = p[0] - w / 2, p[1] - h / 2
    return (stroke([(p[0], y - 4), (p[0], y)], GOLD, .8)
            + f'<rect x="{x:.1f}" y="{y:.1f}" width="{w}" height="{h}" rx=".8" fill="{RED}"/>'
            + f'<path d="M{x:.1f} {y:.1f}h{w}l{-w / 2} {h * .3:.1f}Z" fill="{DEEP}"/>' + dot((p[0], p[1] + h * .1), w * .22, GOLD))


def lantern(p, r):
    """Red silk over ribs, hung from the top at `p`."""
    c = (p[0], p[1] + 3 + r * .92)
    o = [stroke([p, (p[0], p[1] + 4)], OLD_GOLD, 1),
         dot(c, r * 1.7, "#ff8a3c", 'opacity=".22" filter="url(#b4)"'),
         f'<ellipse cx="{c[0]:.1f}" cy="{c[1]:.1f}" rx="{r:.1f}" ry="{r * .86:.1f}" fill="#dc3a22"/>',
         f'<ellipse cx="{c[0] - r * .25:.1f}" cy="{c[1] - r * .1:.1f}" rx="{r * .45:.1f}" ry="{r * .66:.1f}" fill="#ff7a45" opacity=".7"/>']
    for k in (.38, .8):
        o.append(f'<ellipse cx="{c[0]:.1f}" cy="{c[1]:.1f}" rx="{r * k:.1f}" ry="{r * .86:.1f}" fill="none" stroke="{GOLD}" stroke-width=".7" opacity=".75"/>')
    for y in (c[1] - r * .86, c[1] + r * .86):
        o.append(f'<rect x="{c[0] - r * .42:.1f}" y="{y - 1.2:.1f}" width="{r * .84:.1f}" height="2.4" rx="1" fill="{GOLD}"/>')
    foot = c[1] + r * .86 + 1
    o.append(stroke([(c[0], foot), (c[0], foot + r * .55)], RED, 1.2))
    o.append(stroke([(c[0], foot + r * .5), (c[0], foot + r * 1.05)], GOLD, 2.2))
    return "".join(o)


def lanterns(posts):
    """A rope from post to post, with a lantern in each bay."""
    o = []
    for i, (a, b) in enumerate(zip(posts, posts[1:])):
        m = ((a[0] + b[0]) / 2, (a[1] + b[1]) / 2 + 13)
        o.append(f'<path d="M{a[0]:.1f} {a[1]:.1f}Q{m[0]:.1f} {m[1]:.1f} {b[0]:.1f} {b[1]:.1f}" fill="none" stroke="{OLD_GOLD}" stroke-width="1.3"/>')
        # Seen aslant where the wall turns away, they stand closer together.
        near = math.hypot(b[0] - a[0], b[1] - a[1])
        o.append(lantern(((a[0] + b[0]) / 2, (a[1] + b[1]) / 2 + 6.5), min(8.6, max(5.5, near * .22))))
    return "".join(o)


def scroll(quad, marks=4):
    """A red scroll with gold brush marks, on the face `quad(u, v)`."""
    o = [poly([quad(0, 0), quad(1, 0), quad(1, 1), quad(0, 1)], f'fill="{RED}" stroke="{GOLD}" stroke-width="1"')]
    for i in range(marks):
        v = 1 - (i + .5) / marks
        k = .42 / marks
        o.append(poly([quad(.5, v + k), quad(.82, v), quad(.5, v - k), quad(.18, v)], f'fill="{GOLD}"'))
    return "".join(o)


def pole(x, y, high):
    """Cây nêu: a bamboo with its tuft, a paper carp and a streamer."""
    a = at(x, y)
    top = (a[0] + 5, a[1] - high * hs.UNIT)
    tip = (top[0] + 24, top[1] + 5)
    o = [f'<path d="M{a[0]:.1f} {a[1]:.1f}L{top[0]:.1f} {top[1] + 22:.1f}Q{top[0] + 2:.1f} {top[1] - 6:.1f} {tip[0]:.1f} {tip[1]:.1f}" fill="none" stroke="#6f8a34" stroke-width="3" stroke-linecap="round"/>',
         f'<path d="M{a[0] - .8:.1f} {a[1]:.1f}L{top[0] - .8:.1f} {top[1] + 22:.1f}" fill="none" stroke="#a9c25a" stroke-width="1"/>']
    for i in range(1, 9):
        k = i / 9
        o.append(stroke([(a[0] + 5 * k - 2, a[1] + (top[1] + 22 - a[1]) * k), (a[0] + 5 * k + 2, a[1] + (top[1] + 22 - a[1]) * k)], "#4f6524", 1.2))
    for dx, dy, r in ((-6, 6, -40), (3, -2, 25), (11, -3, 10), (18, 0, 35), (-4, 14, -60), (24, 5, 60)):
        p = (top[0] + dx, top[1] + dy + 4)
        o.append(f'<ellipse cx="{p[0]:.1f}" cy="{p[1]:.1f}" rx="6" ry="1.7" fill="{"#7fa03e" if r > 0 else "#5d7a2c"}" transform="rotate({r} {p[0]:.1f} {p[1]:.1f})"/>')
    # The carp that carries the Kitchen God, and the streamer.
    c = (tip[0], tip[1] + 14)
    o += [stroke([tip, (c[0], c[1] - 5)], OLD_GOLD, 1),
          blob([(c[0] - 9, c[1]), (c[0] - 4, c[1] - 6), (c[0] + 5, c[1] - 5), (c[0] + 9, c[1] - 1), (c[0] + 16, c[1] - 6), (c[0] + 14, c[1] + 1), (c[0] + 16, c[1] + 6), (c[0] + 8, c[1] + 2), (c[0] - 3, c[1] + 6)], RED),
          stroke([(c[0] - 1, c[1] - 3), (c[0] + 1, c[1]), (c[0] - 1, c[1] + 3)], GOLD, 1), stroke([(c[0] + 4, c[1] - 3), (c[0] + 6, c[1]), (c[0] + 4, c[1] + 2)], GOLD, 1), dot((c[0] - 5, c[1] - 1), 1, "#fff1d8")]
    s = (top[0] - 1, top[1] + 26)
    o.append(f'<path d="M{s[0]:.1f} {s[1]:.1f}l-10 3l0 34l5 -4l5 6z" fill="{RED}"/><path d="M{s[0] - 5:.1f} {s[1] + 8:.1f}v18" stroke="{GOLD}" stroke-width="2.6" stroke-dasharray="3 3"/>')
    return "".join(o)


CAKE = ("#6f9440", "#4f7430", "#3a5a24")


def cake(x, y, z, side, high, rim):
    """Bánh chưng: a square parcel of leaves, tied with split bamboo."""
    o = [hs.box(x, y, z, side, side, high, CAKE, "#a8c46a")]
    tie = "#f1e2a8"
    for k in (.32, .68):
        a = side * k
        o += [stroke([at(x + a, y, z + high), at(x + a, y + side, z + high), at(x + a, y + side, z)], tie, 1.5),
              stroke([at(x, y + a, z + high), at(x + side, y + a, z + high), at(x + side, y + a, z)], tie, 1.5)]
    return "".join(o)


def label(x, y, z, side):
    """The square of red paper on the top cake."""
    m, k = side / 2, side * .24
    return (poly([at(x + m - k, y + m - k, z), at(x + m + k, y + m - k, z), at(x + m + k, y + m + k, z), at(x + m - k, y + m + k, z)], f'fill="{RED}" stroke="{GOLD}" stroke-width="1"')
            + flower(at(x + m, y + m, z), 3.4, MAI))


def cakes(t, x, y):
    """What the gate stops, wrapped for the feast."""
    o = [shadow([at(x, y), at(x + 1.9, y), at(x + 1.9, y + 2), at(x, y + 2)], t, 4, .8)]
    o += [cake(x + .05, y, 0, .95, .5, t["rim"]), cake(x + 1.0, y + .15, 0, .9, .5, t["rim"]), cake(x + .15, y + 1.05, 0, .95, .5, t["rim"]),
          cake(x + .3, y + .3, .5, .95, .5, t["rim"]), label(x + .3, y + .3, 1.0, .95)]
    return "".join(o)


def kumquat(t, x, y, size):
    """A clipped kumquat in a red pot."""
    rng = random.Random(8)
    foot, p = at(x, y), (0.0, 0.0)
    ground = shadow([at(x - .6, y - .2), at(x + .9, y - .5), at(x + 1.2, y + .5), at(x, y + .8)], t, 4, 1.1)
    o = []
    crown = [(p[0] + r * math.sin(a), p[1] - 40 - r * 1.45 * math.cos(a)) for a, r in ((k * math.pi / 7, 17 + (2.4 if k % 2 else 0) + 3 * math.sin(k * math.pi / 14)) for k in range(14))]
    o += [stroke([(p[0], p[1] - 8), (p[0], p[1] - 22)], "#5b3a22", 3),
          blob(crown, "#3f7a3a"), blob([(q[0] * .55 + (p[0] + 7) * .45, q[1] * .62 + (p[1] - 34) * .38) for q in crown], "#2f6130", 'opacity=".7"')]
    spots = []
    while len(spots) < 19:
        a, k = rng.random() * 6.283, math.sqrt(rng.random())
        q = (p[0] + 16 * k * math.sin(a), p[1] - 40 - 23 * k * math.cos(a))
        if all(math.hypot(q[0] - s[0], q[1] - s[1]) > 5.6 for s in spots):
            spots.append(q)
    for i, q in enumerate(spots):
        o += [dot(q, 2.7, "#f39a1e"), dot((q[0] - .8, q[1] - .9), .9, "#ffd98a")] if i % 6 else [flower(q, 2.2, ("#fff8ea", "#f1e6cc", "#f0c04e"))]
    w, h = 12, 15
    o += [f'<path d="M{p[0] - w} {p[1] - h}L{p[0] - w * .7:.1f} {p[1] + 2:.1f}Q{p[0]:.1f} {p[1] + 6:.1f} {p[0] + w * .7:.1f} {p[1] + 2:.1f}L{p[0] + w} {p[1] - h}Z" fill="{RED}"/>',
          f'<path d="M{p[0] + 2:.1f} {p[1] - h}L{p[0] + 1:.1f} {p[1] + 4:.1f}Q{p[0] + 5:.1f} {p[1] + 4:.1f} {p[0] + w * .7:.1f} {p[1] + 2:.1f}L{p[0] + w} {p[1] - h}Z" fill="{DEEP}" opacity=".65"/>',
          f'<ellipse cx="{p[0]:.1f}" cy="{p[1] - h:.1f}" rx="{w}" ry="3.6" fill="{DEEP}" stroke="{GOLD}" stroke-width="1.4"/>',
          flower((p[0] - 2, p[1] - 6), 3.6, MAI)]
    return f'{ground}<g transform="translate({foot[0]:.1f} {foot[1]:.1f}) scale({size})">{"".join(o)}</g>'


def drum(t, x, y):
    """The drum of the festival on its stand, facing the viewer."""
    p = at(x, y)
    c = (p[0], p[1] - 27)
    o = [shadow([at(x - .7, y - .2), at(x + 1, y - .6), at(x + 1.3, y + .5), at(x, y + .9)], t, 4, 1.1)]
    for s in (-1, 1):
        o.append(stroke([(p[0] + s * 17, p[1] + 1 - (3 if s > 0 else 0)), (p[0] + s * 13, c[1] + 3)], "#5a2413", 4))
    o += [stroke([(p[0] - 16, p[1] - 5), (p[0] + 16, p[1] - 7)], "#7c3418", 3),
          f'<path d="M{c[0] - 1:.1f} {c[1] - 19:.1f}Q{c[0] + 15:.1f} {c[1] - 24:.1f} {c[0] + 17:.1f} {c[1] - 15:.1f}Q{c[0] + 25:.1f} {c[1]:.1f} {c[0] + 17:.1f} {c[1] + 13:.1f}Q{c[0] + 12:.1f} {c[1] + 20:.1f} {c[0] - 1:.1f} {c[1] + 18:.1f}Z" fill="{DEEP}"/>',
          f'<path d="M{c[0] + 13:.1f} {c[1] - 20:.1f}Q{c[0] + 21:.1f} {c[1] - 2:.1f} {c[0] + 13:.1f} {c[1] + 17:.1f}" stroke="{GOLD}" stroke-width="1.6" fill="none"/>',
          f'<ellipse cx="{c[0] - 2:.1f}" cy="{c[1]:.1f}" rx="16" ry="18.5" fill="{RED}"/>',
          f'<ellipse cx="{c[0] - 2:.1f}" cy="{c[1]:.1f}" rx="13" ry="15.4" fill="#f6e3b8"/>',
          f'<ellipse cx="{c[0] - 2:.1f}" cy="{c[1]:.1f}" rx="8.4" ry="10" fill="none" stroke="{RED}" stroke-width="1.3"/>',
          flower((c[0] - 2, c[1]), 5.2, (RED, "#b3241a", GOLD), -1.57)]
    for k in range(14):
        a = k * 2 * math.pi / 14
        o.append(dot((c[0] - 2 + 14.6 * math.cos(a), c[1] + 17 * math.sin(a)), .9, GOLD))
    # Two sticks across the top.
    o += [stroke([(c[0] - 15, c[1] - 24), (c[0] + 6, c[1] - 15)], "#c98d4a", 2.4), dot((c[0] + 6, c[1] - 15), 2.6, RED)]
    return "".join(o)


def eaves(a, b, c, d, up, tones, rim):
    """A tiled roof over the flat top a b c d (far, right, near, left), its corners swept up."""
    lift = lambda p, k: (p[0], p[1] - k)  # noqa: E731
    mid = lambda p, q: ((p[0] + q[0]) / 2, (p[1] + q[1]) / 2)  # noqa: E731
    r0, r1 = lift(mid(a, d), up), lift(mid(b, c), up)   # the ridge
    front = f'<path d="M{r0[0]:.1f} {r0[1]:.1f}L{r1[0]:.1f} {r1[1]:.1f}Q{(r1[0] + c[0]) / 2:.1f} {c[1] - 1:.1f} {c[0] + 5:.1f} {c[1] - 5:.1f}Q{c[0] - 7:.1f} {c[1] + 1.5:.1f} {(c[0] * 3 + d[0]) / 4:.1f} {(c[1] * 3 + d[1]) / 4 + 2:.1f}L{(d[0] * 3 + c[0]) / 4:.1f} {(d[1] * 3 + c[1]) / 4 + 2:.1f}Q{d[0] + 3:.1f} {d[1] + 1:.1f} {d[0] - 6:.1f} {d[1] - 7:.1f}Q{d[0] + 1:.1f} {(d[1] + r0[1]) / 2 + 2:.1f} {r0[0]:.1f} {r0[1]:.1f}Z" fill="{tones[1]}"/>'
    o = [poly([a, b, r1, r0], f'fill="{tones[0]}"'), poly([r1, b, c], f'fill="{tones[2]}"'), front]
    for i in range(1, 12):
        k = i / 12
        p, q = (r0[0] + (r1[0] - r0[0]) * k, r0[1] + (r1[1] - r0[1]) * k), (d[0] + (c[0] - d[0]) * k, d[1] + (c[1] - d[1]) * k + 1)
        o.append(stroke([p, q], tones[0], 1.1, 'opacity=".8"'))
    o.append(stroke([r0, r1], rim, 2.6))
    for p, s in ((r0, -1), (r1, 1)):
        o.append(f'<path d="M{p[0]:.1f} {p[1]:.1f}q{s * 5} -1 {s * 5} -7" stroke="{rim}" stroke-width="2.4" stroke-linecap="round" fill="none"/>')
    return "".join(o)


def floor(t, centre, reach, dark):
    """The round ground, polished: rings of the coats below, eggshell or gold dust."""
    rng = random.Random(5)
    cx, cy = centre
    ring = lambda k: f'cx="{cx:.1f}" cy="{cy:.1f}" rx="{reach[0] * k:.1f}" ry="{reach[1] * k:.1f}"'  # noqa: E731
    o = [f'<ellipse {ring(.985)} fill="none" stroke="{t["coats"][0]}" stroke-width="2.2"/>', f'<ellipse {ring(.967)} fill="none" stroke="{t["coats"][1]}" stroke-width="1.6"/>',
         f'<ellipse {ring(.953)} fill="none" stroke="{t["coats"][2]}" stroke-width=".9"/>']
    if dark:
        for _ in range(150):
            a, k = rng.random() * 2 * math.pi, .93 * math.sqrt(rng.random())
            o.append(dot((cx + reach[0] * k * math.cos(a), cy + reach[1] * k * math.sin(a)), rng.uniform(.4, 1.1), GOLD, f'opacity="{rng.uniform(.12, .32):.2f}"'))
        return "".join(o)
    # Pieces of shell: a honeycomb pushed out of order, lying on the ground.
    size, knots = 17.0, {}

    def knot(i, j):
        if (i, j) not in knots:
            x = (i * .866 + rng.uniform(-.34, .34)) * size
            y = (j * 1.5 + (.25 if (i + j) % 2 else -.25) + rng.uniform(-.3, .3)) * size * .5774
            knots[i, j] = (cx + x, cy + y)
        return knots[i, j]
    inside = lambda p: ((p[0] - cx) / reach[0]) ** 2 + ((p[1] - cy) / reach[1]) ** 2 < .95 ** 2  # noqa: E731
    cracks = []
    for i in range(-24, 25):
        for j in range(-14, 15):
            for q in ((i + 1, j), (i, j + 1) if (i + j) % 2 else None):
                if q and inside(knot(i, j)) and inside(knot(*q)):
                    cracks.append("M%.0f %.0fL%.0f %.0f" % (*knot(i, j), *knot(*q)))
    return f'<path d="{"".join(cracks)}" stroke="{t["ground"][2]}" stroke-width=".9" opacity=".42" fill="none"/>' + "".join(o)


def swallow(p, size, turn):
    c, s = math.cos(turn), math.sin(turn)
    f = lambda x, y: (p[0] + (x * c - y * s) * size, p[1] + (x * s + y * c) * size)  # noqa: E731

    def path(d, attrs):
        out = "".join(k + " ".join("%.1f %.1f" % f(x, y) for x, y in pts) for k, pts in d)
        return f'<path d="{out}" {attrs}/>'
    edge = f'stroke="{OLD_GOLD}" stroke-width=".9" stroke-linejoin="round"'
    far = path([("M", [(4, -2)]), ("Q", [(2, -16), (-14, -26)]), ("Q", [(-9, -12), (-8, -1)]), ("Z", [])], f'fill="#24345f" {edge}')
    body = path([("M", [(19, -1)]), ("Q", [(12, -7), (2, -4)]), ("L", [(-13, -1)]), ("L", [(-33, -7)]), ("L", [(-19, 1)]), ("L", [(-31, 6)]), ("L", [(-10, 4)]), ("Q", [(6, 8), (13, 2)]), ("Z", [])], f'fill="#2f4378" {edge}')
    belly = path([("M", [(12, 2)]), ("Q", [(4, 7), (-9, 3.4)]), ("Q", [(2, 1), (12, 2)]), ("Z", [])], 'fill="#fff1d8"')
    throat = path([("M", [(17, -.6)]), ("Q", [(12, 3), (8, 1)]), ("Q", [(11, -2), (17, -.6)]), ("Z", [])], f'fill="{RED}"')
    near = path([("M", [(6, -1)]), ("Q", [(-1, 12), (-20, 21)]), ("Q", [(-13, 9), (-9, 0)]), ("Z", [])], f'fill="#3b5290" {edge}')
    return far + body + belly + throat + near


def swallows():
    """Three of them come with the spring, 140 x 62."""
    birds = swallow((102, 24), .95, -.22) + swallow((58, 40), .74, -.12) + swallow((26, 20), .58, -.3)
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="140" height="62" viewBox="0 0 140 62">{birds}</svg>\n'


def polished(spot, first, last, tall, t):
    """The red board of the wall: no joints. The coats show at its foot, torn
    squares of gold leaf lie over them, and the lamp draws one hard line."""
    o, line = [], lambda z, step=2: "M" + "L".join("%.1f %.1f" % spot(a, z) for a in range(first, last + 1, step))
    wave = lambda a, k: .16 * math.sin(a / 7 + k) + .09 * math.sin(a / 2.9 + 2 * k)  # noqa: E731
    for k, (z, c) in enumerate(((.95, t["coats"][2]), (.72, t["coats"][1]), (.5, "#3d140a"))):
        up = [spot(a, z + wave(a, k)) for a in range(first, last + 1, 2)]
        o.append("<path d=\"M" + "L".join("%.1f %.1f" % q for q in up + [spot(a, 0) for a in range(last, first - 1, -2)]) + f'Z" fill="{c}"/>')
    rnd = random.Random(19)
    for _ in range(24):
        a, z = rnd.uniform(first + 2, last - 4), rnd.uniform(.95, 1.3) + rnd.random() ** 3 * 1.8
        s = rnd.uniform(.5, 1)
        pts = [(a, z), (a + 2.6 * s, z + rnd.uniform(-.05, .05)), (a + 2.5 * s, z + .40 * s), (a + rnd.uniform(.6, 1.6) * s, z + rnd.uniform(.3, .42) * s), (a, z + .38 * s)]
        o.append("<path d=\"M" + "L".join("%.1f %.1f" % spot(*q) for q in pts) + f'Z" fill="{t["joint"]}" opacity="{rnd.uniform(.55, .95):.2f}"/>')
    o.append(f'<path d="{line(tall - .5)}" fill="none" stroke="{t["joint"]}" stroke-width="1.6" opacity=".9"/>')
    return "".join(o)
