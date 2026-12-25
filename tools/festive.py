"""Christmas in the town of tools/route_map.py: the tree, the lights on the
wall, snow, presents, a snowman, and the sleigh above it all. Only the wool
material has it. Father Christmas, his sleigh and the reindeer are the figures
of Cino UI's Christmas scene, standing still in mid-gallop.
"""
import math
import random

import scene_blocks as hs
from scene_blocks import poly, shadow

SNOW, SHADE, GOLD, BERRY = "#ffffff", "#dbe6e1", "#f3c65f", "#d9372c"


def at(x, y, z=0.0):
    return hs.at(x, y, z)


def dot(p, r, colour, more=""):
    return f'<circle cx="{p[0]:.1f}" cy="{p[1]:.1f}" r="{r:.1f}" fill="{colour}" {more}/>'


def blob(points, colour, more=""):
    """A closed shape with soft corners."""
    mid = [((a[0] + b[0]) / 2, (a[1] + b[1]) / 2) for a, b in zip(points, points[1:] + points[:1])]
    d = f"M{mid[-1][0]:.1f} {mid[-1][1]:.1f}" + "".join(f"Q{p[0]:.1f} {p[1]:.1f} {m[0]:.1f} {m[1]:.1f}" for p, m in zip(points, mid))
    return f'<path d="{d}Z" fill="{colour}" {more}/>'


def cap(a, b, c, d, thick=4.0):
    """Snow on the flat top a b c d (far, right, near, left), hanging over its near edges."""
    drip = []
    for p, q, drops in ((b, c, 5), (c, d, 7)):
        for i in range(drops):
            t = i / drops
            x, y = p[0] + (q[0] - p[0]) * t, p[1] + (q[1] - p[1]) * t
            drip.append((x, y + thick * (1.5 if i % 2 else .55)))
    up = lambda p: (p[0], p[1] - thick * .7)  # noqa: E731
    return blob([a, b] + drip + [d], SHADE) + poly([up(a), up(b), up(c), up(d)], f'fill="{SNOW}" stroke="{SNOW}" stroke-width="2.4" stroke-linejoin="round"')


def roof_snow(ridge, eave, lit):
    """Snow from the ridge (two points) halfway down to the eave (the same way round)."""
    (r0, r1), (e0, e1) = ridge, eave
    mix = lambda p, q, k: (p[0] + (q[0] - p[0]) * k, p[1] + (q[1] - p[1]) * k)  # noqa: E731
    low = []
    for i in range(7):
        t = i / 6
        low.append(mix(mix(r0, r1, t), mix(e0, e1, t), .62 if i % 2 else .42))
    return poly([r0, r1], f'stroke="{SNOW if lit else SHADE}" stroke-width="2.6" stroke-linecap="round" fill="none"') + \
        blob([r0, r0, r1, r1] + low[::-1], SNOW if lit else SHADE)


def window(a, b, c, d, dark):
    glow = f'<g filter="url(#b4)" opacity=".7">{poly([a, b, c, d], "fill=%r" % GOLD)}</g>' if dark else ""
    return glow + poly([a, b, c, d], 'fill="#ffd77a" stroke="#b98427" stroke-width=".8"')


def tree(t, x, y, high, dark, dressed=False):
    """A fir in tiers, lit from the left; the big one carries lights and a star."""
    foot, u = at(x, y), hs.UNIT
    lit, dim = ("#4f9d76", "#2f6f50") if dark else ("#3a8a62", "#256247")
    wide = high * (.36 if dressed else .42) * u
    o = [shadow([at(x - .7, y - .1), at(x + .9, y - .5), at(x + 1.3, y + .5), at(x, y + .9)], t, 4, 1.0),
         poly([(foot[0] - 3, foot[1] - high * u * .14), (foot[0] + 3, foot[1] - high * u * .14), (foot[0] + 3, foot[1]), (foot[0] - 3, foot[1])], 'fill="#7a5236"')]
    tiers = 5 if dressed else 3
    lights = []
    for i in range(tiers):   # from the foot up
        k = i / tiers
        base = foot[1] - high * u * (.10 + .80 * k)
        half = wide * (1 - k) ** .85 * .98
        top = base - high * u * (.80 / tiers) * 1.75
        n = 8 if dressed else 6
        hem = [(foot[0] - half + 2 * half * j / n, base + (half * .22) * math.sin(math.pi * j / n) + (2.6 if j % 2 else 0)) for j in range(n + 1)]
        o.append(blob([(foot[0], top), (foot[0], top)] + hem, lit))
        right = [p for p in hem if p[0] >= foot[0] + half * .12]
        o.append(blob([(foot[0], top), (foot[0], top), (foot[0] + half * .12, base + half * .2)] + right, dim, 'opacity=".75"'))
        # Snow lies on the tips of the branches.
        for j in range(1, n, 2):
            o.append(f'<ellipse cx="{hem[j][0]:.1f}" cy="{hem[j][1] - 2.4:.1f}" rx="{half / n * 1.15:.1f}" ry="{1.9 if dressed else 1.6}" fill="{SNOW}"/>')
        if dressed:
            lights.append((base, half))
    if dressed:
        for i, (base, half) in enumerate(lights):
            pts = [(foot[0] - half * .74 + half * 1.48 * j / 5, base - 8 + half * .26 * math.sin(math.pi * j / 5)) for j in range(6)]
            o.append(f'<path d="M{"L".join("%.1f %.1f" % p for p in pts)}" fill="none" stroke="{GOLD}" stroke-width="1.1" opacity=".85"/>')
            for j, p in enumerate(pts):
                c = (GOLD, BERRY, "#fff4e0")[(i + j) % 3]
                o.append(dot(p, 2.7 if c == BERRY else 2.2, c))
        s = (foot[0], foot[1] - high * u * 1.09)
        star = [(s[0] + (8.5 if q % 2 == 0 else 3.6) * math.sin(math.pi * q / 5), s[1] - (8.5 if q % 2 == 0 else 3.6) * math.cos(math.pi * q / 5)) for q in range(10)]
        o += [dot(s, 13, GOLD, 'opacity=".45" filter="url(#b4)"'), poly(star, 'fill="#ffd45e" stroke="#e0a53a" stroke-width="1" stroke-linejoin="round"')]
    return "".join(o)


def present(x, y, z, dx, dy, dz, faces, ribbon, rim):
    """A box with a ribbon across it and a bow."""
    m, w = .5, .11
    o = [hs.box(x, y, z, dx, dy, dz, faces, rim)]
    a, b = x + dx * (m - w), x + dx * (m + w)
    c, d = y + dy * (m - w), y + dy * (m + w)
    top, front, side = z + dz, y + dy, x + dx
    dim = "#e9d9b8" if ribbon == "#fff4e0" else "#d29f3a"
    o += [poly([at(a, front, z), at(b, front, z), at(b, front, top), at(a, front, top)], f'fill="{ribbon}"'),
          poly([at(side, c, z), at(side, d, z), at(side, d, top), at(side, c, top)], f'fill="{dim}"'),
          poly([at(a, y, top), at(b, y, top), at(b, front, top), at(a, front, top)], f'fill="{ribbon}"'),
          poly([at(x, c, top), at(side, c, top), at(side, d, top), at(x, d, top)], f'fill="{ribbon}"')]
    k = at(x + dx / 2, y + dy / 2, top)
    for s in (-1, 1):
        o.append(blob([(k[0], k[1]), (k[0] + s * 5, k[1] - 8), (k[0] + s * 11, k[1] - 5), (k[0] + s * 8, k[1] + 1)], ribbon, f'stroke="{dim}" stroke-width=".8"'))
    return "".join(o) + dot((k[0], k[1] - 1), 2.2, dim)


GIFTS = {"red": ("#e2574b", "#c23a2e", "#9a261c"), "green": ("#4a9a72", "#2f7a55", "#215c3f"), "cream": ("#fffaf0", "#efe4cd", "#d8c8a8")}


def snowman(t, x, y):
    p = at(x, y)
    f = lambda dx, dy: (p[0] + dx, p[1] + dy)  # noqa: E731
    edge = 'stroke="#c3d2cc" stroke-width="1"'
    o = [shadow([at(x - .6, y - .2), at(x + .9, y - .5), at(x + 1.2, y + .5), at(x, y + .8)], t, 4, 1.1)]
    for dy, r in ((-11, 13), (-30, 9.5)):
        o += [dot(f(0, dy), r, SNOW, edge), f'<path d="M{p[0] + r * .2:.1f} {p[1] + dy + r * .93:.1f}A{r * .95:.1f} {r * .95:.1f} 0 0 0 {p[0] + r * .93:.1f} {p[1] + dy - r * .1:.1f}A{r * 1.2:.1f} {r * 1.2:.1f} 0 0 1 {p[0] + r * .2:.1f} {p[1] + dy + r * .93:.1f}Z" fill="{SHADE}"/>']
    o.append(f'<path d="M{p[0] - 11:.1f} {p[1] - 16:.1f}l-9 -8m3 3l-4 0M{p[0] + 11:.1f} {p[1] - 16:.1f}l9 -7m-3 2l4 1" stroke="#6b4a32" stroke-width="1.8" stroke-linecap="round" fill="none"/>')
    # Scarf, face, hat.
    o += [blob([f(-9, -24), f(0, -20), f(9, -24), f(9, -20), f(0, -16), f(-9, -20)], BERRY),
          blob([f(3, -20), f(8, -20), f(9, -8), f(4, -8)], "#b3231b"),
          dot(f(-3.4, -33), 1.3, "#23302c"), dot(f(3.4, -33), 1.3, "#23302c"),
          poly([f(-.6, -31), f(-.6, -28.4), f(-8, -28.6)], 'fill="#ee8a3a"'),
          dot(f(0, -13), 1.2, "#23302c"), dot(f(0, -7.5), 1.2, "#23302c"),
          blob([f(-9, -38), f(-5, -50), f(8, -54), f(13, -46), f(7, -45), f(9, -38)], BERRY),
          f'<path d="M{p[0] - 8.5:.1f} {p[1] - 37.5:.1f}Q{p[0]:.1f} {p[1] - 41:.1f} {p[0] + 8.5:.1f} {p[1] - 37.5:.1f}" stroke="{SNOW}" stroke-width="5" stroke-linecap="round" fill="none"/>',
          dot(f(13, -45), 3.4, SNOW, edge)]
    return "".join(o)


def garland(posts, seed=0):
    """Lights hung from post to post."""
    o, bulbs = [], ["#ffd45e", "#6fc79b", "#fff4e0", "#ff9d86"]
    n = seed
    for a, b in zip(posts, posts[1:]):
        sag = 9
        m = ((a[0] + b[0]) / 2, (a[1] + b[1]) / 2 + sag * 2)
        o.append(f'<path d="M{a[0]:.1f} {a[1]:.1f}Q{m[0]:.1f} {m[1]:.1f} {b[0]:.1f} {b[1]:.1f}" fill="none" stroke="#1f4d3a" stroke-width="1.8"/>')
        count = max(2, round(math.hypot(b[0] - a[0], b[1] - a[1]) / 11))
        for i in range(count):
            t = (i + .5) / count
            x = (1 - t) ** 2 * a[0] + 2 * t * (1 - t) * m[0] + t * t * b[0]
            y = (1 - t) ** 2 * a[1] + 2 * t * (1 - t) * m[1] + t * t * b[1]
            c = bulbs[n % 4]
            n += 1
            o += [dot((x, y + 3), 6, c, 'opacity=".28"'), dot((x, y + 3), 2.7, c)]
    return "".join(o)


def wreath(p, r):
    o = [f'<ellipse cx="{p[0]:.1f}" cy="{p[1]:.1f}" rx="{r * .82:.1f}" ry="{r:.1f}" fill="none" stroke="#256247" stroke-width="{r * .5:.1f}"/>',
         f'<ellipse cx="{p[0] - .8:.1f}" cy="{p[1] - .8:.1f}" rx="{r * .82:.1f}" ry="{r:.1f}" fill="none" stroke="#4a9a72" stroke-width="{r * .24:.1f}" stroke-dasharray="3 2.4"/>']
    for i in range(7):
        a = 2 * math.pi * i / 7 + .4
        o.append(dot((p[0] + r * .82 * math.cos(a), p[1] + r * math.sin(a)), 1.9, GOLD if i % 2 else "#fff4e0"))
    k = (p[0], p[1] + r)
    for s in (-1, 1):
        o += [blob([k, (k[0] + s * 4, k[1] - 6), (k[0] + s * 10, k[1] - 4), (k[0] + s * 8, k[1] + 3)], GOLD),
              poly([k, (k[0] + s * 2, k[1] + 11), (k[0] + s * 6, k[1] + 10)], f'fill="{GOLD}"')]
    return "".join(o) + dot(k, 2.4, "#d29f3a")


def cane(x, y, z, wide, high):
    """Red bands around a square post, as on a candy cane."""
    o, step = [], .62
    n = int(high / step)
    for i in range(n):
        a, h = z + i * step + .06, step * .5
        for face, colour in ((lambda k, v: at(x + wide * k, y + wide, v), "#d9372c"), (lambda k, v: at(x + wide, y + wide * (1 - k), v), "#ad241b")):
            up = .22
            lo = a if colour == "#d9372c" else a + up
            pts = [face(0, min(lo, z + high)), face(1, min(lo + up, z + high)), face(1, min(lo + up + h, z + high)), face(0, min(lo + h, z + high))]
            o.append(poly(pts, f'fill="{colour}"'))
    return "".join(o)


# Father Christmas: (colour, corners), from the kit's src/scene/sleigh.rs.
SLEIGH = [
    (0xd8a13c, [(-84, 38.6), (58, 38.6), (58, 33.4), (-84, 33.4)]),
    (0xe8b64f, [(59, 38.4), (82.9, 28.2), (81.1, 23.8), (57, 33.6)]),
    (0xf3c65f, [(84.2, 27), (91.8, 8.8), (88.2, 7.2), (79.8, 25)]),
    (0xf3c65f, [(91.6, 6.8), (83.2, -3), (80.8, -1), (88.4, 9.2)]),
    (0xd8a13c, [(-82.3, 34), (-89.1, 29.9), (-90.9, 32.1), (-85.7, 38)]),
    (0xb98427, [(-54.1, 17.3), (-60.1, 35.3), (-55.9, 36.7), (-49.9, 18.7)]),
    (0xb98427, [(31.9, 18.7), (37.9, 36.7), (42.1, 35.3), (36.1, 17.3)]),
    (0x7d5a3a, [(-74, -30), (-80, -62), (-62, -88), (-38, -90), (-24, -68), (-22, -20)]),
    (0x9a724c, [(-80, -62), (-62, -88), (-38, -90), (-52, -62)]),
    (0x664729, [(-52, -62), (-38, -90), (-24, -68), (-22, -20), (-40, -24)]),
    (0x1f7a56, [(-78, -74), (-58, -84), (-50, -66), (-70, -56)]),
    (0xf3c65f, [(-70.5, -77.7), (-65.7, -80.2), (-57.7, -62.2), (-62.5, -59.7)]),
    (0xd9372c, [(-50, -104), (-32, -100), (-36, -82), (-54, -86)]),
    (0xfff1d2, [(-43.5, -102.6), (-38.5, -101.5), (-42.5, -83.4), (-47.5, -84.5)]),
    (0x4f7fd0, [(-34, -92), (-20, -84), (-28, -70), (-42, -78)]),
]
FRONT = [
    (0xc3271f, [(-90, -52), (-76, -56), (-62, -22), (24, -22), (46, -38), (70, -46), (78, -36), (66, -4), (40, 18), (-58, 18), (-80, -4)]),
    (0xde3f31, [(-90, -52), (-76, -56), (-62, -22), (24, -22), (20, -6), (-66, -6)]),
    (0xa51d18, [(-58, 18), (40, 18), (66, -4), (20, -6), (-66, -6), (-80, -4)]),
    (0xb8241d, [(24, -22), (46, -38), (70, -46), (78, -36), (66, -4), (20, -6)]),
    (0xf3c65f, [(-90.3, -50.5), (-75.3, -54.5), (-76.7, -59.5), (-91.7, -55.5)]),
    (0xf3c65f, [(-78.2, -56.1), (-63.2, -21.1), (-58.8, -22.9), (-73.8, -57.9)]),
    (0xffd97a, [(-61, -19.6), (24, -19.6), (24, -24.4), (-61, -24.4)]),
    (0xf3c65f, [(25.5, -20.1), (47.5, -37.1), (44.5, -40.9), (22.5, -23.9)]),
    (0xffd97a, [(46.7, -36.7), (72.7, -44.7), (71.3, -49.3), (45.3, -41.3)]),
    (0xf3c65f, [(81, -47), (80.3, -44.5), (78.5, -42.7), (76, -42), (73.5, -42.7), (71.7, -44.5), (71, -47), (71.7, -49.5), (73.5, -51.3), (76, -52), (78.5, -51.3), (80.3, -49.5)]),
    (0xf3c65f, [(-40, 0), (-30, -8), (-20, 0), (-30, 8)]),
    (0xf3c65f, [(-10, 0), (0, -8), (10, 0), (0, 8)]),
    (0xf3c65f, [(20, 0), (30, -8), (40, 0), (30, 8)]),
]
SANTA = [
    (0xcf2e24, [(-32, -18), (-30, -54), (-14, -76), (10, -76), (24, -56), (28, -18)]),
    (0xe5493a, [(-32, -18), (-30, -54), (-14, -76), (-6, -50), (-10, -18)]),
    (0xa92019, [(10, -76), (24, -56), (28, -18), (12, -18), (8, -50)]),
    (0x2b1a18, [(-32, -29.6), (28, -29.6), (28, -38.4), (-32, -38.4)]),
    (0xf3c65f, [(-5, -40), (7, -40), (7, -28), (-5, -28)]),
    (0xf2b893, [(18, -87), (16.6, -80.9), (12.7, -76.1), (7.1, -73.4), (0.9, -73.4), (-4.7, -76.1), (-8.6, -80.9), (-10, -87), (-8.6, -93.1), (-4.7, -97.9), (0.9, -100.6), (7.1, -100.6), (12.7, -97.9), (16.6, -93.1)]),
    (0xfffaf2, [(-12, -90), (-6, -86), (2, -80), (14, -80), (20, -88), (21, -72), (13, -54), (3, -46), (-8, -56), (-15, -72)]),
    (0xe6ddd2, [(2, -80), (14, -80), (20, -88), (21, -72), (13, -54), (3, -46), (5, -66)]),
    (0xfffdf8, [(2, -79), (11, -83), (21, -78), (14, -74), (8, -76)]),
    (0xe58a70, [(18.2, -86), (17.6, -84.1), (16, -83), (14, -83), (12.4, -84.1), (11.8, -86), (12.4, -87.9), (14, -89), (16, -89), (17.6, -87.9)]),
    (0x2b1a18, [(10, -91), (9.6, -89.9), (8.5, -89.5), (7.4, -89.9), (7, -91), (7.4, -92.1), (8.5, -92.5), (9.6, -92.1)]),
    (0xd9372c, [(-14, -97), (17, -99), (10, -116), (-8, -126), (-28, -116), (-32, -100), (-22, -106)]),
    (0xee5847, [(-14, -97), (-22, -106), (-8, -126), (-2, -108)]),
    (0xb3231b, [(17, -99), (10, -116), (-2, -108), (0, -98)]),
    (0xfffaf2, [(-14.7, -91), (19.3, -93), (18.7, -103), (-15.3, -101)]),
    (0xfffaf2, [(-26.6, -97), (-27.5, -93.8), (-29.8, -91.5), (-33, -90.6), (-36.2, -91.5), (-38.5, -93.8), (-39.4, -97), (-38.5, -100.2), (-36.2, -102.5), (-33, -103.4), (-29.8, -102.5), (-27.5, -100.2)]),
]
TRUNK = [
    (0xf0dfc6, [(-40, -12), (-55, -22), (-45, -2)]),
    (0x8f5d3f, [(-42, -10), (-26, -20), (4, -19), (26, -22), (36, -6), (24, 14), (-14, 11), (-36, 12)]),
    (0xab7450, [(-42, -10), (-26, -20), (4, -19), (26, -22), (8, -8), (-22, -8)]),
    (0x6b422c, [(-36, 12), (-14, 11), (24, 14), (8, 5), (-20, 3)]),
    (0x9a6545, [(10, -20), (34, -52), (50, -42), (38, 2), (26, 12)]),
    (0xeedcc2, [(50, -42), (38, 2), (26, 12), (36, -22)]),
    (0xb47c56, [(10, -20), (34, -52), (36, -22)]),
    (0x7a4c33, [(36, -54), (24, -62), (41, -60)]),
]
HEAD = [
    (0xa26c4a, [(33, -52), (42, -62), (56, -60), (78, -43), (78, -36), (70, -33), (48, -38)]),
    (0xbd865e, [(42, -62), (56, -60), (78, -43), (56, -48)]),
    (0xeedcc2, [(70, -33), (78, -36), (78, -43), (66, -42)]),
]
HARNESS = [
    (0xc3271f, [(20, -34), (42, -13), (39, -6), (15, -28)]),
    (0xf3c65f, [(20, -34), (42, -13), (41, -10.5), (18.4, -32)]),
]


class Pen:
    """Draws in the figures' own units at a place, a size and a turn."""
    def __init__(self, x, y, size, turn=0.0):
        self.x, self.y, self.size, self.turn, self.out = x, y, size, turn, []

    def point(self, p):
        s, c = math.sin(self.turn), math.cos(self.turn)
        x, y = p[0] * self.size, p[1] * self.size
        return self.x + x * c - y * s, self.y + x * s + y * c

    def then(self, at_, turn):
        p = Pen(*self.point(at_), self.size, self.turn + turn)
        p.out = self.out
        return p

    def face(self, points, colour):
        c = f"#{colour:06x}"
        self.out.append(f'<path d="M{"L".join("%.2f %.2f" % self.point(p) for p in points)}Z" fill="{c}" stroke="{c}" stroke-width=".3"/>')

    def faces(self, items):
        for colour, points in items:
            self.face(points, colour)

    def bar(self, a, b, wa, wb, colour):
        size = max(math.hypot(b[0] - a[0], b[1] - a[1]), 1e-4)
        n = (a[1] - b[1]) / size, (b[0] - a[0]) / size
        self.face([(a[0] + n[0] * wa, a[1] + n[1] * wa), (b[0] + n[0] * wb, b[1] + n[1] * wb),
                   (b[0] - n[0] * wb, b[1] - n[1] * wb), (a[0] - n[0] * wa, a[1] - n[1] * wa)], colour)

    def disc(self, p, r, colour):
        q = self.point(p)
        self.out.append(f'<circle cx="{q[0]:.2f}" cy="{q[1]:.2f}" r="{r * self.size:.2f}" fill="#{colour:06x}"/>')

    def rope(self, a, m, b, wide, colour):
        # `m` is on the rope, not its handle.
        h = (2 * m[0] - (a[0] + b[0]) / 2, 2 * m[1] - (a[1] + b[1]) / 2)
        a, h, b = self.point(a), self.point(h), self.point(b)
        self.out.append(f'<path d="M{a[0]:.2f} {a[1]:.2f}Q{h[0]:.2f} {h[1]:.2f} {b[0]:.2f} {b[1]:.2f}" fill="none" stroke="#{colour:06x}" stroke-width="{max(wide * self.size * 1.6, .7):.2f}"/>')

    def leg(self, hip, thigh, shin, colour):
        go = lambda p, a, n: (p[0] + math.sin(a) * n, p[1] + math.cos(a) * n)  # noqa: E731
        knee = go(hip, thigh, 21)
        foot = go(knee, shin, 21)
        self.bar(hip, knee, 6.6, 3.2, colour[0])
        self.bar(knee, foot, 3.0, 1.9, colour[1])
        self.bar(foot, go(foot, shin, 6), 2.3, 2.9, 0x2a1a16)


def deer(p, t, leader):
    s, c = math.sin(t), math.cos(t)
    far, near = (0x5b3626, 0x4a2b1f), (0x8b5a3c, 0x6f452e)
    p.leg((-28, 4), -.55 + .65 * s, -1.15 + .55 * c, far)
    p.leg((24, 6), .75 - .60 * s, .05 - .76 * c, far)
    p.faces(TRUNK[:7])

    def antler(x, y, k, colour):
        for a, b, wa, wb in (((0, 0), (-9, -19), 2.2, 1.9), ((-9, -19), (-4, -37), 1.9, 1.2), ((-9, -19), (-22, -30), 1.7, .9),
                             ((-3, -9), (10, -20), 1.6, .9), ((-6, -28), (6, -36), 1.4, .8)):
            p.bar((x + a[0] * k, y + a[1]), (x + b[0] * k, y + b[1]), wa * 1.3, wb * 1.5, colour)
    antler(47, -56, .8, 0xc9a572)
    p.faces(TRUNK[7:])
    p.faces(HEAD)
    antler(43, -59, 1, 0xecd2a0)
    p.disc((56, -52), 2.1, 0x24140f)
    p.disc((79, -41), 6.4 if leader else 3.8, 0xff3b30 if leader else 0x3a231c)
    p.faces(HARNESS)
    p.disc((35, -8), 4, 0xf3c65f)
    p.bar((-14, -20), (-10, 12), 2.2, 2.2, 0xc3271f)
    p.leg((-33, 2), -.35 + .65 * c, -1.0 - .55 * s, near)
    p.leg((18, 6), .95 - .60 * c, .25 + .75 * s, near)


def sleigh():
    """The whole team on its way up, 140 x 62."""
    p, t = Pen(28, 46, .28, -.10), .6
    b1, b2 = math.sin(t + 1.2) * 5, math.sin(t + .2) * 5
    p.rope((74, -6), (110, 4), (150, -2 + b1), 2, 0x7a4a2c)
    deer(p.then((165, -7 + b1), -.05), t + 1.5, False)
    p.rope((176, -8 + b1), (225, 2), (270, -6 + b2), 2, 0x7a4a2c)
    deer(p.then((285, -7 + b2), -.07), t, True)
    man = p.then((-2, 2), 0)
    p.faces(SLEIGH)
    man.faces(SANTA)
    p.faces(FRONT)
    man.bar((6, -64), (24, -50), 8, 6.5, 0xe5493a)
    man.bar((24, -50), (42, -52), 6.5, 5.5, 0xd9372c)
    man.bar((40, -52), (45, -52), 6.6, 6.6, 0xfffaf2)
    man.disc((50, -52), 5.6, 0x1d5c43)
    p.rope((48, -50), (110, -34), (186, -31 + b1), 1.5, 0xf3c65f)
    p.rope((186, -31 + b1), (250, -36), (306, -31 + b2), 1.5, 0xf3c65f)
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="140" height="62" viewBox="0 0 140 62">' + "".join(p.out) + "</svg>\n")


def flakes():
    """Where the snow comes to rest, clear of every label: (x, y, size, laps)."""
    rng = random.Random(24)
    text = [(-60, -40, 330, 215), (-20, 195, 290, 60), (90, 395, 110, 60), (290, 445, 140, 65), (475, 420, 80, 60),
            (720, 235, 200, 150), (700, 380, 220, 240),
            (235, 385, 105, 110), (425, 385, 100, 60), (440, 495, 150, 75), (230, 235, 300, 120)]
    out = []
    while len(out) < 44:
        x, y = rng.uniform(-30, 890), rng.uniform(-30, 575)
        if any(a <= x <= a + w and b <= y <= b + h for a, b, w, h in text):
            continue
        out.append((round(x), round(y), rng.choice((2, 3, 3, 4, 5)), rng.choice((1, 1, 2, 2, 3))))
    return out


if __name__ == "__main__":
    print(", ".join(f"{{ x: {x}px, y: {y}px, size: {s}px, laps: {n} }}" for x, y, s, n in flakes()))


def knitted(spot, first, last, tall, t):
    """The wall in stocking stitch: rows of small Vs, each of two threads."""
    light, deep, rows, wide = [], [], 17, 2.4
    for r in range(rows):
        z0, z1 = tall * r / rows, tall * (r + 1.25) / rows
        for i in range(int((last - first) / wide)):
            a = first + (i + .5) * wide
            for way, out in ((-1, light), (1, deep)):
                (x0, y0), (x1, y1) = spot(a + way * .14, z0 + .03), spot(a + way * wide * .42, min(tall, z1) - .05)
                out.append(f"M{x0:.1f} {y0:.1f}L{x1:.1f} {y1:.1f}")
    draw = lambda d, c, o: f'<path d="{"".join(d)}" stroke="{c}" stroke-width="2.3" stroke-linecap="round" fill="none" opacity="{o}"/>'  # noqa: E731
    return draw(light, t["wall"][0], .62) + draw(deep, t["wall"][2], .55)
