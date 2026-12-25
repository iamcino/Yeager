"""How the town of tools/route_map.py is made in each material. The shapes and
places are the same everywhere; what a face, an edge, a roof, the ground and the
wall consist of is not. It follows the kit's theory of each theme
(themes/*/theory.md in Cino UI):

  porcelain  white glazed pieces, painted in cobalt that stops short of the edge
  glass      clear pieces: the face stays empty, the cut edges carry the light
  paper      flat folded faces with a crease, one tone each, and no shine
  ink        washes and brush strokes on the sheet, no lamp and no shadow
  cinder     blocks of charcoal on ash: matt, without a rim, a sawn edge lighter
"""
import math
import random
import scene_blocks as hs
from scene_blocks import RING, TALL, THICK, TOWN, at, line, mixed, path, poly, ring, shadow

FIRST, LAST = -172, 4   # degrees the wall spans


def make(t):
    return t["make"]


def dark(t):
    return t["shadow"] == "#000000"


def lerp(p, q, k):
    return p[0] + (q[0] - p[0]) * k, p[1] + (q[1] - p[1]) * k


def inside(points, by):
    """The outline moved in towards its middle, by about `by` pixels."""
    cx, cy = (sum(p[i] for p in points) / len(points) for i in (0, 1))
    r = max(math.dist(p, (cx, cy)) for p in points)
    return [lerp(p, (cx, cy), min(.45, by / r)) for p in points]


def gradient(name, stops, way="x1='0' y1='0' x2='0' y2='1'"):
    return f'<linearGradient id="{name}" {way}>' + "".join(
        f'<stop offset="{at_}" stop-color="{c}" stop-opacity="{o}"/>' for at_, c, o in stops) + "</linearGradient>"


def defs(t):
    """The fills of the faces, by the kind of thing and the side."""
    out = []
    for what in ("item", "ground", "wall"):
        top, left, right = t[what]
        for side, c in (("top", top), ("left", left), ("right", right)):
            name = f"{what}-{side}"
            if make(t) == "porcelain":   # glaze is thick and blue where it ran down
                out.append(gradient(name, ((0, mixed(c, t["rim"], .35), 1), (.7, c, 1), (1, mixed(c, t["pool"], .45), 1)) if side != "top" else ((0, c, 1), (1, c, 1))))
            if make(t) == "glass":
                a, b = {"top": (.50, .30), "left": (.30, .52), "right": (.42, .66)}[side]
                out.append(gradient(name, ((0, c, a), (1, c, b)), "x1='0' y1='0' x2='1' y2='1'"))
            if make(t) == "ink":   # wet above, run out below
                a, b = {"top": (.0, .06), "left": (.34, .05), "right": (.66, .22)}[side]
                out.append(gradient(name, ((0, t["mark"], a), (1, t["mark"], b))))
    return "".join(out)


def brush(points, width, colour, seed=1, dry=0.0, opacity=1.0):
    """One stroke: set down, drawn along the points and lifted."""
    rnd = random.Random(seed)
    lengths = [0.0]
    for a, b in zip(points, points[1:]):
        lengths.append(lengths[-1] + math.dist(a, b))
    whole = lengths[-1] or 1
    n = max(8, int(whole / 5))
    a, b, c = (rnd.uniform(0, 6.28) for _ in range(3))
    up, low = [], []
    for i in range(n + 1):
        s = whole * i / n
        j = max(k for k, v in enumerate(lengths[:-1]) if v <= s)
        p = lerp(points[j], points[j + 1], (s - lengths[j]) / max(1e-6, lengths[j + 1] - lengths[j]))
        dx, dy = points[j + 1][0] - points[j][0], points[j + 1][1] - points[j][1]
        d = math.hypot(dx, dy) or 1
        k = i / n
        w = width / 2 * min(1, .55 + k * 7) * min(1, (1 - k) * 4 + .12) * (1 + .22 * math.sin(s / 17 + a) + .13 * math.sin(s / 6.1 + b))
        off = .5 * math.sin(s / 23 + c)
        up.append((p[0] - dy / d * (w + off), p[1] + dx / d * (w + off)))
        low.append((p[0] + dy / d * (w - off), p[1] - dx / d * (w - off)))
    out = poly(up + low[::-1], f'fill="{colour}" fill-opacity="{opacity}"')
    if dry and whole > 30:   # hairs of the brush that ran out
        for _ in range(3):
            k0 = rnd.uniform(.55, .8)
            i0, i1 = int(k0 * n), min(n, int((k0 + rnd.uniform(.1, .2)) * n))
            f = rnd.uniform(.25, .75)
            hair = [lerp(up[i], low[i], f) for i in range(i0, i1 + 1)]
            if len(hair) > 1:
                out += f'<path d="{path(hair)}" fill="none" stroke="{dry}" stroke-width="{max(.6, width * .16):.1f}" opacity=".8"/>'
    return out


def seed_of(points):
    return int(sum(p[0] * 7 + p[1] * 13 for p in points))


def face(t, points, what, side, fold=True):
    """One flat side of a thing."""
    c, m = t[what][("top", "left", "right").index(side)], make(t)
    fill = f'fill="url(#{what}-{side})"'
    size = max(math.dist(a, b) for a in points for b in points)
    if m == "porcelain":
        o = poly(points, f'fill="{c}" stroke="{mixed(c, t["rim"], .5)}" stroke-width="1.6" stroke-linejoin="round"') + poly(points, fill)
        return o
    if m == "glass":
        return poly(points, fill)
    if m == "paper":
        o = poly(points, f'fill="{c}" stroke="{c}" stroke-width=".8" stroke-linejoin="miter"')
        if fold and len(points) == 4 and size > 26 and min(math.dist(points[0], points[1]), math.dist(points[1], points[2])) > size * .4:   # where the sheet was folded once
            a, b = points[0], points[2]
            o += poly([points[0], points[1], points[2]], f'fill="{t["fold"]}" fill-opacity=".05"') + line(a, b, t["fold"], .7, 'opacity=".28"')
        return o
    if m == "ink":
        return poly(points, f'fill="{t["sheet"]}" stroke="{t["sheet"]}" stroke-width="1"') + poly(points, fill)
    # Charcoal: no two faces took the fire alike, and none of them shines.
    k = ((seed_of(points) % 7) - 3) * .016
    c = mixed(c, "#ffffff" if k > 0 else "#000000", abs(k))
    return poly(points, f'fill="{c}" stroke="{c}" stroke-width=".8" stroke-linejoin="round"')


def edges(t, left, corner, right, low=None):
    """The upper edge of a block, from its left end over the front corner to the
    right end, and the front edge down from the corner to `low`."""
    m, o = make(t), []
    if m == "porcelain":
        o.append(f'<path d="{path([left, corner, right])}" fill="none" stroke="{t["rim"]}" stroke-width="1.6" stroke-linejoin="round" stroke-linecap="round"/>')
    if m == "glass":   # near edges mirror the lamp, the far one parts the colours
        o.append(f'<path d="{path([left, corner, right])}" fill="none" stroke="{t["rim"]}" stroke-width="1.3" stroke-linejoin="round" opacity=".95"/>')
        if low:
            o.append(line(corner, low, t["rim"], 1.1, 'opacity=".7"'))
            if math.dist(corner, right) > 9:
                foot = (low[0] + right[0] - corner[0], low[1] + right[1] - corner[1])
                o.append(spectrum([lerp(right, foot, .06), lerp(right, foot, .94)], .7))
    if m == "paper":
        o.append(f'<path d="{path([left, corner, right])}" fill="none" stroke="{t["rim"]}" stroke-width=".9" opacity=".8"/>')
    if m == "ink":
        s = seed_of([left, corner])
        o.append(brush([left, corner], 1.9, t["mark"], s))
        o.append(brush([corner, right], 1.5, t["mark"], s + 1))
        if low:
            o.append(brush([corner, low], 1.5, t["mark"], s + 2, opacity=.85))
    if m == "cinder":
        o.append(f'<path d="{path([left, corner, right])}" fill="none" stroke="{t["cut"]}" stroke-width="1" stroke-linejoin="round" opacity=".7"/>')
    return "".join(o)


def spectrum(points, width):
    """White light parted at the shoulder of the glass, red bent least."""
    o = []
    for i, c in enumerate(("#ff7a6b", "#7ff0b0", "#6d7bff")):
        o.append(f'<path d="{path([(x + (i - 1) * width, y) for x, y in points])}" fill="none" stroke="{c}" stroke-width="{width:.1f}" stroke-linecap="round" opacity=".5"/>')
    return "".join(o)


def cast(t, points, blur, share=1.0):
    """The shadow of a thing. Ink has none, and glass lets light into it."""
    if make(t) == "ink":
        return ""
    o = shadow(points, t, blur, share)
    if make(t) == "glass":
        o += poly(inside(points, 7), f'fill="{"#3f6fe0" if dark(t) else "#ffffff"}" fill-opacity="{.30 if dark(t) else .75}" filter="url(#b4)"')
    return o


def lamp(t, points):
    """The window of the room in the glaze: small, sharp, upper left."""
    if make(t) != "porcelain":
        return ""
    a, b, c, d = points   # clockwise from the upper left
    q = lambda u, v: lerp(lerp(a, b, u), lerp(d, c, u), v)  # noqa: E731
    return poly([q(.10, .10), q(.30, .10), q(.30, .26), q(.10, .26)], f'fill="#ffffff" fill-opacity="{.4 if dark(t) else .95}"')


def painted(t, points, by=4.0, width=1.0):
    """A cobalt line under the glaze, short of the edge."""
    if make(t) != "porcelain":
        return ""
    return poly(inside(points, by), f'fill="none" stroke="{t["mark"]}" stroke-width="{width}" stroke-linejoin="round" opacity=".6"')


def board(t, back, front):
    """A thin board with its edge showing behind."""
    m, c = make(t), t["item"]
    if m == "glass":
        return (poly(front, f'fill="{c[1]}" fill-opacity=".55" stroke="{t["rim"]}" stroke-width="1.3" stroke-linejoin="round"')
                + f'<path d="{path(back)}Z" fill="none" stroke="{t["rim"]}" stroke-width=".7" opacity=".6"/>')
    if m == "ink":
        s = seed_of(front)
        ring_ = front + front[:1]
        return poly(front, f'fill="{t["sheet"]}"') + "".join(brush([a, b], 2.0, t["mark"], s + i) for i, (a, b) in enumerate(zip(ring_, ring_[1:])))
    edge = {"porcelain": t["rim"], "paper": t["rim"], "cinder": t.get("cut")}[m]
    o = poly(back, f'fill="{c[2]}" stroke="{c[2]}" stroke-width="2"') + poly(front, f'fill="{c[0]}" stroke="{edge}" stroke-width="{1.6 if m == "porcelain" else .8}" stroke-linejoin="round" stroke-opacity=".8"')
    return o + painted(t, front, 3, .8)


def roof(t, points, side, ridge, eave):
    """A slope of a roof; `ridge` and `eave` are its long edges."""
    m = make(t)
    c = t.get("roof", t["wall"])[("top", "left", "right").index(side)]
    if m == "glass":
        return poly(points, f'fill="{c}" fill-opacity=".62"') + line(*ridge, t["rim"], 1.2, 'opacity=".95"') + line(*eave, t["rim"], .8, 'opacity=".5"')
    if m == "ink":   # black roofs over white walls, each a few wet strokes
        o = poly(points, f'fill="{t["sheet"]}"') + poly(points, f'fill="{t["mark"]}" fill-opacity="{.30 if side == "top" else .72}"')
        s = seed_of(points)
        return o + brush([ridge[0], ridge[1]], 2.6, t["mark"], s) + brush([eave[0], eave[1]], 1.8, t["mark"], s + 1)
    o = poly(points, f'fill="{c}" stroke="{c}" stroke-width=".8" stroke-linejoin="round"')
    if m == "porcelain":   # tiles, painted
        for k in range(1, 6):
            o += line(lerp(*ridge, k / 6), lerp(*eave, k / 6), t["mark"], .9, 'opacity=".55"')
        o += line(*ridge, t["rim"], 2)
    if m == "paper":
        o += line(lerp(ridge[0], eave[0], .5), lerp(ridge[1], eave[1], .5), t["fold"], .7, 'opacity=".35"') + line(*ridge, t["rim"], .8, 'opacity=".6"')
    if m == "cinder":
        o += line(*ridge, t["cut"], 1, 'opacity=".55"')
    return o


# --- the ground ---------------------------------------------------------------

def rounded(radius, z=0.0, step=3, first=0, last=360):
    return [ring(a, radius, z) for a in range(first, last, step)]


def disc(t, radius):
    """What the town stands on."""
    m = make(t)
    if m == "ink":   # a pale wash; the soot gathers where the water dried last
        def edge(k, seed):
            r = random.Random(seed)
            a, b, c = (r.uniform(0, 6.28) for _ in range(3))
            return [ring(i, radius * k * (1 + .010 * math.sin(math.radians(i * 3) + a) + .008 * math.sin(math.radians(i * 7) + b) + .004 * math.sin(math.radians(i * 17) + c))) for i in range(0, 360, 3)]
        o = poly(edge(1, 5), f'fill="{t["sheet"]}"')
        o += poly(edge(1, 5), f'fill="{t["mark"]}" fill-opacity=".05" stroke="{t["mark"]}" stroke-width="2.2" stroke-opacity=".30" stroke-linejoin="round"')
        return o + poly(edge(.985, 5), f'fill="none" stroke="{t["mark"]}" stroke-width="5" stroke-opacity=".07"')
    step = 30 if m == "paper" else 3   # a sheet has corners, they are cut
    low_z = -.16 if m == "paper" else -.28 if m == "glass" else -.55
    edge = rounded(radius * (1.02 if m == "paper" else 1), 0, step)
    front = [ring(a, radius * (1.02 if m == "paper" else 1), 0) for a in range(-60 if m == "paper" else -45, 151 if m == "paper" else 136, step)]
    low = [ring(a, radius * (1.02 if m == "paper" else 1), low_z) for a in range(-60 if m == "paper" else -45, 151 if m == "paper" else 136, step)]
    top, left, right = t["ground"]
    x0, x1 = front[-1][0], front[0][0]
    turn = (f'<linearGradient id="edge" gradientUnits="userSpaceOnUse" x1="{x0:.1f}" y1="0" x2="{x1:.1f}" y2="0">'
            f'<stop offset=".08" stop-color="{left}"/><stop offset=".92" stop-color="{right}"/></linearGradient>')
    clear = ' fill-opacity=".72"' if m == "glass" else ""
    o = [cast(t, [(x, y + (14 if m in ("paper", "cinder") else 24)) for x, y in edge], 9), turn,
         poly(front + low[::-1], f'fill="url(#edge)"{clear}'), poly(edge, f'fill="{top}"{clear}')]
    if m == "porcelain":   # a plate: two rings of cobalt inside a white lip
        for k, w in ((.962, 1.8), (.945, .8)):
            o.append(poly(rounded(radius * k), f'fill="none" stroke="{t["mark"]}" stroke-width="{w}" opacity=".7"'))
        o.append(f'<path d="{path(front)}" fill="none" stroke="{t["rim"]}" stroke-width="1.6"/>')
    if m == "glass":
        o.append(poly(edge, f'fill="none" stroke="{t["rim"]}" stroke-width="1.4" opacity=".9"'))
        o.append(poly(rounded(radius * .975), f'fill="none" stroke="{t["rim"]}" stroke-width=".7" opacity=".5"'))
        o.append(spectrum([ring(a, radius * .99, -.1) for a in range(-28, 40, 4)], .9))
    if m == "paper":   # it was folded in quarters once
        for a in (0, 90):
            p, q = ring(a, radius), ring(a + 180, radius)
            o.append(line(p, q, t["fold"], .8, 'opacity=".16"') + line((p[0], p[1] + 1), (q[0], q[1] + 1), "#ffffff", .8, f'opacity="{.08 if dark(t) else .6}"'))
        o.append(f'<path d="{path(front)}" fill="none" stroke="{t["rim"]}" stroke-width=".9" opacity=".7"/>')
    if m == "cinder":   # ash is a fine powder: hardly a grain, a soft bank at the rim
        o.append(poly(rounded(radius * .97), f'fill="none" stroke="{t["cut"]}" stroke-width="7" opacity=".10" filter="url(#b4)"'))
    return "".join(o)


# --- the wall -----------------------------------------------------------------

def smooth(t, outer=False):
    """The wall's round face as one, in the light of the lamp."""
    o, r = [], RING + THICK if outer else RING
    for a in range(FIRST, LAST, 4):
        mid = math.radians(a + 2)
        if (math.cos(mid) + math.sin(mid) > 0) != outer:
            continue
        lit = max(0, (math.sin(mid) - math.cos(mid)) * .35) if outer else min(1, .55 + .5 * -math.sin(mid) - .35 * -math.cos(mid))
        c = mixed(t["wall"][2], t["wall"][1], lit)
        o.append(poly([ring(a, r), ring(a + 4, r), ring(a + 4, r, TALL), ring(a, r, TALL)], f'fill="{c}" stroke="{c}" stroke-width="1"'))
    return "".join(o)


def on_wall(a, z):
    return ring(a, RING - .02, z)


def curve(points, n=14):
    """Smooth through the points (Catmull-Rom)."""
    p = [points[0], *points, points[-1]]
    out = []
    for i in range(1, len(p) - 2):
        for k in range(n):
            s = k / n
            out.append(tuple(.5 * (2 * p[i][d] + (p[i + 1][d] - p[i - 1][d]) * s + (2 * p[i - 1][d] - 5 * p[i][d] + 4 * p[i + 1][d] - p[i + 2][d]) * s * s
                                   + (3 * p[i][d] - p[i - 1][d] - 3 * p[i + 1][d] + p[i + 2][d]) * s ** 3) for d in (0, 1)))
    return out + [points[-1]]


def swan(a, z, size, way, t):
    """A swan on the water, in two tones of cobalt. `a` in degrees, `z` in units."""
    f = lambda pts: [on_wall(a + way * x * size * 5.6, z + y * size) for x, y in curve(pts)]  # noqa: E731
    body = [(-1.25, .42), (-1.0, .1), (-.4, -.05), (.3, -.02), (.72, .2), (.8, .5), (.55, .78), (.5, 1.1), (.72, 1.42), (1.02, 1.5), (1.16, 1.36),
            (1.05, 1.62), (.72, 1.7), (.38, 1.48), (.24, 1.1), (.3, .72), (.1, .62), (-.45, .8), (-.95, .72), (-1.25, .42)]
    wing = [(.05, .5), (-.35, .68), (-.8, .66), (-1.12, .46), (-.7, .36), (-.2, .3), (.05, .5)]
    return (poly(f(body), f'fill="{t["glaze"]}" stroke="{t["mark"]}" stroke-width="1.5" stroke-linejoin="round"')
            + poly(f([(1.06, 1.60), (1.42, 1.38), (1.12, 1.42), (1.06, 1.60)]), f'fill="{t["mark"]}"')
            + poly(f(wing), f'fill="{t["mark"]}" fill-opacity=".55"')
            + "".join(f'<path d="{path(f([(-1.5 + k * .5, -.16 - k * .13), (-.2, -.2 - k * .13), (1.3 - k * .5, -.14 - k * .13)]))}" fill="none" stroke="{t["mark"]}" stroke-width="1.1" stroke-linecap="round" opacity=".7"/>' for k in range(2)))


def bamboo(a, foot, top, t, lean=2.0, seed=2):
    rnd, o = random.Random(seed), []
    stem = lambda k: (a + lean * k * k, foot + (top - foot) * k)  # noqa: E731
    for k in range(6):
        p, q = stem(k / 6 + .008), stem((k + 1) / 6 - .008)
        o.append(line(on_wall(*p), on_wall(*q), t["mark"], 2.6 - k * .22, 'opacity=".85"'))
    for k in (.4, .52, .64, .75, .86, .97):
        x, z = stem(k)
        for _ in range(3):
            way, drop, far = rnd.choice((-1, 1)), rnd.uniform(-1.0, -.45), rnd.uniform(2.2, 4.6)
            tip, mid = (x + way * far, z + drop), (x + way * far * .5, z + drop * .4 + .05)
            o.append(poly([on_wall(*p) for p in (*curve([(x, z), mid, tip], 6), *curve([tip, (mid[0], mid[1] - .22), (x, z)], 6))], f'fill="{t["mark"]}" fill-opacity="{rnd.choice((.45, .8))}"'))
    return "".join(o)


def top_and_ends(t, near_only=False):
    """The walkway of a solid wall, and where the wall is cut at both ends."""
    outer = RING + THICK
    walk = [ring(a, RING, TALL) for a in range(FIRST, LAST + 1, 2)] + [ring(a, outer, TALL) for a in range(LAST, FIRST - 1, -2)]
    ends = [[ring(a, RING, TALL), ring(a, outer, TALL), ring(a, outer), ring(a, RING)] for a in (FIRST, LAST)]
    return walk, ends


def gate_shape(t):
    f = lambda u, z: at(u, TOWN[1] - math.sqrt(RING ** 2 - u * u) + .02, z)  # noqa: E731
    arch = [f(-1.5, 0)] + [f(-1.5 * math.cos(math.radians(k)), 1.7 + 1.1 * math.sin(math.radians(k))) for k in range(0, 181, 12)] + [f(1.5, 0)]
    bars = [[f(u, .1), f(u, 1.65 + 1.0 * math.sqrt(1 - (u / 1.5) ** 2))] for u in (-1, -.5, 0, .5, 1)] + [[f(-1.45, z), f(1.45, z)] for z in (.7, 1.5)]
    return arch, bars


def wall_porcelain(t):
    walk, ends = top_and_ends(t)
    back, front = [smooth(t)], [smooth(t, True)]
    # The glaze ran down and stands deeper at the foot.
    for k in range(9):
        z = 1.3 * (1 - k / 9)
        back.append(poly([on_wall(a, 0) for a in range(FIRST, -44, 2)] + [on_wall(a, z) for a in range(-46, FIRST - 1, -2)], f'fill="{t["pool"]}" fill-opacity=".055"'))
    for z, w in ((TALL - .3, 1.7), (TALL - .46, .8)):
        back.append(f'<path d="{path([on_wall(a, z) for a in range(FIRST + 3, -46, 2)])}" fill="none" stroke="{t["mark"]}" stroke-width="{w}" opacity=".75"/>')
    # One picture with air around it: two swans, water and bamboo.
    back += [bamboo(-160, .6, 4.3, t, 3, 4), bamboo(-152, .5, 3.5, t, 4, 9), swan(-128, 2.55, .92, 1, t), swan(-111, 2.3, .74, -1, t)]
    arch, bars = gate_shape(t)
    back.append(poly(arch, f'fill="{mixed(t["wall"][2], t["pool"], .35)}" stroke="{t["mark"]}" stroke-width="1.8"'))
    back += [line(p, q, t["mark"], 1.2, 'opacity=".55"') for p, q in bars]
    back.append(poly(ends[0], f'fill="{t["wall"][1]}"') + painted(t, ends[0], 6))
    front.append(poly(ends[1], f'fill="url(#wall-left)" stroke="{t["rim"]}" stroke-width="1.4"') + painted(t, ends[1], 6, 1.3) + lamp(t, ends[1]))
    front.append(poly(walk, f'fill="{t["wall"][0]}" stroke="{t["rim"]}" stroke-width="1.6" stroke-linejoin="round"'))
    front.append(f'<path d="{path([ring(a, RING + THICK / 2, TALL) for a in range(FIRST + 2, LAST - 1, 2)])}" fill="none" stroke="{t["mark"]}" stroke-width="1.1" opacity=".45"/>')
    return "".join(back), "".join(front), ""


def wall_glass(t):
    """Cut crystal: tall facets, clear faces, light only at the edges."""
    walk, ends = top_and_ends(t)
    outer, back, front = RING + THICK, [], []
    a0 = "#ffffff"
    for i, a in enumerate(range(FIRST, LAST, 11)):
        b = a + 11
        far = math.cos(math.radians(a + 5.5)) + math.sin(math.radians(a + 5.5)) < 0
        for r in ((outer, RING) if far else (RING, outer)):   # seen through both faces
            q = [ring(a, r), ring(b, r), ring(b, r, TALL), ring(a, r, TALL)]
            part = back if far or r == RING else front
            near = r == (RING if far else outer)
            part.append(poly(q, f'fill="{t["wall"][1 + i % 2]}" fill-opacity="{(.30 if i % 2 else .20) if near else .13}"'))
            if near:
                part.append(poly(q, 'fill="url(#pane)"'))
                part.append(line(q[1], q[2], a0, 1.0, f'opacity="{.40 if dark(t) else .85}"'))
    arch, bars = gate_shape(t)
    back.append(poly(arch, f'fill="{t["wall"][2]}" fill-opacity=".34" stroke="{t["rim"]}" stroke-width="1.6"'))
    back += [line(p, q, t["rim"], 1.1, 'opacity=".75"') for p, q in bars]
    back.append(poly(ends[0], f'fill="{t["wall"][1]}" fill-opacity=".35" stroke="{t["rim"]}" stroke-width="1.2" stroke-opacity=".8"'))
    front.append(poly(ends[1], f'fill="url(#wall-left)" stroke="{t["rim"]}" stroke-width="1.5" stroke-linejoin="round"'))
    e = inside(ends[1], 9)   # the bevel of the cut
    front.append(poly(e, f'fill="none" stroke="{t["rim"]}" stroke-width=".9" opacity=".7"') + spectrum([lerp(ends[1][1], ends[1][2], .04), lerp(ends[1][1], ends[1][2], .96)], 1.1))
    front.append(poly(walk, f'fill="{t["wall"][0]}" fill-opacity="{.34 if dark(t) else .5}" stroke="{t["rim"]}" stroke-width="1.5" stroke-linejoin="round"'))
    front.append(spectrum([ring(a, outer - .12, TALL) for a in range(-58, LAST, 4)], .9))
    return "".join(back), "".join(front), gradient("pane", ((0, "#ffffff", .30 if dark(t) else .7), (.35, "#ffffff", 0), (1, "#ffffff", .04)))


def wall_paper(t):
    """A strip folded like a fan and stood on its edge; flat only at the gate."""
    marks = [(a, RING + (THICK * .92 if i % 2 else 0)) for i, a in enumerate(range(FIRST, -100, 8))]
    marks += [(-100, RING), (-80, RING)] if marks[-1][1] > RING else [(-80, RING)]
    marks += [(a, RING + (THICK * .92 if i % 2 == 0 else 0)) for i, a in enumerate(range(-72, LAST + 1, 8))]
    folds = []
    for (a, r), (b, s) in zip(marks, marks[1:]):
        p, q = ring(a, r), ring(b, s)
        # Which way the panel looks, on the ground.
        x0, y0, x1, y1 = (r * math.cos(math.radians(a)), r * math.sin(math.radians(a)), s * math.cos(math.radians(b)), s * math.sin(math.radians(b)))
        nx, ny = y1 - y0, x0 - x1
        d = math.hypot(nx, ny)
        nx, ny = nx / d, ny / d
        if nx + ny < 0:   # the side that is seen
            nx, ny = -nx, -ny
        lit = .5 + .5 * (ny - nx)   # the lamp is at the left
        folds.append(((x0 + y0 + x1 + y1) / 2, math.cos(math.radians((a + b) / 2)) + math.sin(math.radians((a + b) / 2)) > .05, (p, q, ring(b, s, TALL), ring(a, r, TALL)), lit))
    parts = {False: [], True: []}
    for _, near, q, lit in sorted(folds, key=lambda f: f[0]):
        c = mixed(t["wall"][2], t["wall"][0], lit)
        body = "url(#lantern)" if dark(t) else None
        parts[near].append(poly(q, f'fill="{c}" stroke="{c}" stroke-width=".6"') + (poly(q, f'fill="{body}"') if body else "")
                           + line(q[2], q[3], t["rim"], 1.3, 'opacity=".9"') + line(q[1], q[2], t["fold"], .7, 'opacity=".3"'))
    arch, bars = gate_shape(t)
    parts[False].append(poly(arch, f'fill="{t["fold"]}" fill-opacity=".42"') + "".join(line(p, q, t["wall"][0], 2.2) for p, q in bars))
    return "".join(parts[False]), "".join(parts[True]), gradient("lantern", ((0, "#ffb45e", 0), (.45, "#ffb45e", .06), (1, "#ffb45e", .42)))


def wall_ink(t):
    """A rampart in the mist: its crest set down in one stroke, its foot left out."""
    outer, back, front, k = RING + THICK, [], [], t["mark"]
    face_ = lambda r, a, b: [ring(q, r) for q in range(a, b + 1, 2)] + [ring(q, r, TALL) for q in range(b, a - 1, -2)]  # noqa: E731
    back.append(poly(face_(RING, FIRST, -44), f'fill="{t["sheet"]}"'))
    x0, x1 = ring(FIRST, RING)[0], ring(-46, RING)[0]
    bend = gradient("bend", ((0, "#ffffff", .30), (.35, "#ffffff", .22), (.62, "#ffffff", .30), (.9, "#ffffff", .80), (1, "#ffffff", .9)),
                    f"gradientUnits='userSpaceOnUse' x1='{x0:.0f}' y1='0' x2='{x1:.0f}' y2='0'")   # wetter towards the far bend
    back.append(f'<g mask="url(#wet)">{poly(face_(RING, FIRST, -44), 'fill="url(#mist)"')}</g>')
    rnd = random.Random(8)   # a few courses, only where the brush had time
    for _ in range(26):
        a, z = rnd.randint(FIRST + 6, -56), rnd.uniform(1.6, 4.4)
        back.append(brush([ring(a + i, RING, z) for i in range(0, rnd.randint(4, 9))], rnd.uniform(1.1, 2.0), k, rnd.randint(0, 999), opacity=round(rnd.uniform(.35, .7), 2)))
    arch, bars = gate_shape(t)
    back.append(poly(arch, f'fill="{k}" fill-opacity=".62"') + "".join(line(p, q, t["sheet"], 1.5, 'opacity=".75"') for p, q in bars))
    walk, ends = top_and_ends(t)
    back.append(poly(ends[0], f'fill="{t["sheet"]}"') + poly(ends[0], 'fill="url(#mist)" opacity=".34"') + brush([ends[0][1], ends[0][2]], 2.4, k, 3, t["sheet"]) + brush([ends[0][0], ends[0][3]], 1.6, k, 4, opacity=.7))
    front.append(poly(face_(outer, -44, LAST), f'fill="{t["sheet"]}"') + poly(face_(outer, -44, LAST), 'fill="url(#mist)" opacity=".85"'))
    front.append(poly(ends[1], f'fill="{t["sheet"]}"') + poly(ends[1], 'fill="url(#mist)" opacity=".5"'))
    front.append(poly(walk, f'fill="{t["sheet"]}"'))
    front.append(brush([ring(a, outer, TALL) for a in range(FIRST, LAST + 1, 3)], 3.4, k, 21, t["sheet"]))
    front.append(brush([ring(a, RING, TALL) for a in range(LAST, FIRST - 1, -3)], 5.2, k, 22, t["sheet"]))
    front.append(brush([ends[1][0], ends[1][3]], 3.2, k, 31, t["sheet"]) + brush([ends[1][1], ends[1][2]], 3.8, k, 32, t["sheet"]) + brush([ends[1][0], ends[1][1]], 2.6, k, 33))
    return "".join(back), "".join(front), gradient("mist", ((0, k, .95), (.4, k, .62), (.8, k, .14), (1, k, 0))) + bend + '<mask id="wet" maskUnits="userSpaceOnUse" x="0" y="0" width="880" height="620"><rect width="880" height="620" fill="url(#bend)"/></mask>'


def wall_cinder(t):
    """Logs of charcoal on end, sawn off: none quite like the next."""
    rnd = random.Random(12)
    logs, a = [], FIRST
    while a < LAST:
        w = min(rnd.choice((7, 8, 9, 10)), LAST - a)
        if LAST - a - w < 5:
            w = LAST - a
        logs.append((a, a + w, TALL + rnd.uniform(-.32, .22), rnd.uniform(-1, 1)))
        a += w
    outer = RING + THICK
    gap = lambda r, a, b: poly([ring(q, r) for q in range(a, b + 1, 2)] + [ring(q, r, TALL - .4) for q in range(b, a - 1, -2)], f'fill="{t["wall"][2]}"')  # noqa: E731
    parts = {False: [gap(RING + .3, FIRST + 1, -42)], True: [gap(outer - .3, -42, LAST - 1)]}
    for a, b, tall, k in sorted(logs, key=lambda g: math.cos(math.radians((g[0] + g[1]) / 2)) + math.sin(math.radians((g[0] + g[1]) / 2))):
        mid = math.radians((a + b) / 2)
        near = math.cos(mid) + math.sin(mid) > 0
        a, b = a + .35, b - .35   # they stand close, with the dark between them
        tone = lambda c: mixed(c, "#ffffff" if k > 0 else "#000000", abs(k) * .035)  # noqa: E731
        r, o = (outer if near else RING), []
        lit = (max(0, (math.sin(mid) - math.cos(mid)) * .35) if near else min(1, .55 + .5 * -math.sin(mid) - .35 * -math.cos(mid)))
        c = tone(mixed(t["wall"][2], t["wall"][1], lit))
        side = tone(t["wall"][2])
        for q in (a, b):   # the flanks, where one stands higher than the next
            flank = [ring(q, RING), ring(q, outer), ring(q, outer, tall), ring(q, RING, tall)]
            o.append(poly(flank, f'fill="{side if q == a else tone(t["wall"][1])}"'))
        steps = [a + (b - a) * i / 4 for i in range(5)]
        o.append(poly([ring(q, r) for q in steps] + [ring(q, r, tall) for q in steps[::-1]], f'fill="{c}"'))
        o.append(poly([ring(q, r) for q in steps] + [ring(q, r, tall) for q in steps[::-1]], 'fill="url(#log)"'))
        cut = [ring(q, RING, tall) for q in steps] + [ring(q, outer, tall) for q in steps[::-1]]
        o.append(poly(cut, f'fill="{tone(t["wall"][0])}"'))
        o.append(poly(inside(cut, 4.5), f'fill="none" stroke="{t["cut"]}" stroke-width=".8" opacity=".35"'))
        parts[near].append("".join(o))
    arch, bars = gate_shape(t)
    parts[False].append(poly(arch, f'fill="{t["wall"][2]}"') + "".join(line(p, q, t["cut"], 1.5, 'opacity=".45"') for p, q in bars))
    return "".join(parts[False]), "".join(parts[True]), gradient("log", ((0, "#000000", 0), (.6, "#000000", .05), (1, "#000000", .30 if dark(t) else .16)))


WALLS = {"porcelain": wall_porcelain, "glass": wall_glass, "paper": wall_paper, "ink": wall_ink, "cinder": wall_cinder}


def foot_light(t):
    """What the wall does to the ground before it."""
    reach = 2.6 if make(t) == "glass" else 1.7
    area = [ring(a, RING - reach) for a in range(FIRST, LAST + 1, 4)] + [ring(a, RING) for a in range(LAST, FIRST - 1, -4)]
    o = cast(t, area, 4, .9)
    if make(t) == "glass":   # light gathered by the facets, thrown on the ground
        for a in range(FIRST + 5, -50, 11):
            o += poly([ring(a, RING - .2), ring(a + 5, RING - .2), ring(a + 9, RING - 2.6)], f'fill="{"#8fb8ff" if dark(t) else "#ffffff"}" fill-opacity="{.16 if dark(t) else .7}" filter="url(#b1)"')
    if make(t) == "paper" and dark(t):
        o += poly([ring(a, RING - 1.4) for a in range(FIRST, -40, 4)] + [ring(a, RING) for a in range(-44, FIRST - 1, -4)], 'fill="#ffb45e" fill-opacity=".20" filter="url(#b4)"')
    return o


def wall(t, town):
    back, front, fills = WALLS[make(t)](t)
    return f"<defs>{fills}</defs>" + foot_light(t) + back + town + front
