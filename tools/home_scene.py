#!/usr/bin/env python3
"""Draws the scene on Yeager's Home: this PC, the network as a wall, the web
behind it, and the route a connection takes over the wall.

    python3 tools/home_scene.py          # writes crates/app/ui/scene/*.svg
    python3 tools/home_scene.py --check  # fails when the files are out of date

There is one scene for each material of Cino UI, light and dark. The route is a
single-colour shape that Slint tints. The wing over it is drawn by wing.py.
"""
import math
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "crates/app/ui/scene"
W, H = 380, 236
UNIT = 21.0
ORIGIN = (184.0, 148.0)

# Faces: top, left (towards the viewer's left), right; then rim and shadow.
TONES = {
    "porcelain-light": dict(
        ground=("#fdfeff", "#dbe4f3", "#c5d2e8"), wall=("#ffffff", "#e6eefb", "#c3d3ee"), item=("#ffffff", "#e3ebf8", "#c6d4ea"),
        rim="#ffffff", joint="#1650b8", shadow="#1b3f86", shade=0.20, mark="#1650b8", screen="#edf3fd"),
    "porcelain-dark": dict(
        ground=("#2b3850", "#1c273b", "#141d2e"), wall=("#4a5f86", "#2f4163", "#1f2e4a"), item=("#465a80", "#2c3d5d", "#1f2d48"),
        rim="#93acd8", joint="#86b2ff", shadow="#000000", shade=0.5, mark="#86b2ff", screen="#16223a"),
    "glass-light": dict(
        ground=("#ffffff", "#c9dcfb", "#b0caf6"), wall=("#eaf4ff", "#9cc4ff", "#7aa8fb"), item=("#f4f9ff", "#b9d5ff", "#94bbfb"),
        rim="#ffffff", joint="#ffffff", shadow="#2a63ff", shade=0.18, mark="#0a58d8", screen="#f3f8ff", clear=0.72),
    "glass-dark": dict(
        ground=("#39486a", "#1e2a47", "#172138"), wall=("#6f9be8", "#345aa6", "#24437f"), item=("#5f86cd", "#2f4f90", "#223c70"),
        rim="#cfe4ff", joint="#bcd8ff", shadow="#000000", shade=0.5, mark="#9fd0ff", screen="#152140", clear=0.62),
    "paper-light": dict(
        ground=("#fff6e2", "#ecd6b2", "#dcc094"), wall=("#f7c39a", "#e59a6c", "#cc7a4c"), item=("#fffaf0", "#f0dfc0", "#ddc49a"),
        rim="#fffaf0", joint="#b9653a", shadow="#5a3412", shade=0.26, mark="#a5341d", screen="#fff8ea"),
    "paper-dark": dict(
        ground=("#4a3925", "#33261a", "#271c12"), wall=("#a8683a", "#7d4a27", "#5f361b"), item=("#6b5335", "#4a3823", "#372918"),
        rim="#d8a873", joint="#4d2b14", shadow="#000000", shade=0.5, mark="#ffb878", screen="#2a1f13"),
    "ink-light": dict(
        ground=("#fafaf8", "#e6e6e4", "#cfcfcd"), wall=("#efefed", "#c4c5c6", "#96989b"), item=("#fbfbfa", "#dcdcdb", "#b8b9ba"),
        rim="#2a2b2f", joint="#3a3b40", shadow="#121317", shade=0.16, mark="#2a2b2f", screen="#ffffff", brush=True),
    "ink-dark": dict(
        ground=("#2a2a30", "#1f1f24", "#19191d"), wall=("#55565d", "#3b3c42", "#2a2b30"), item=("#4a4b52", "#34353b", "#27282d"),
        rim="#e6e6ea", joint="#c0c0c6", shadow="#000000", shade=0.45, mark="#e6e6ea", screen="#1c1c21", brush=True),
    "wool-light": dict(
        ground=("#fbfaf4", "#dfe7de", "#c8d5cb"), wall=("#e2574b", "#c23a2e", "#9a261c"), item=("#fffdf6", "#e6e4d6", "#cdccbb"),
        rim="#ffffff", joint="#fff4e4", shadow="#14302a", shade=0.22, mark="#2f7a55", screen="#fffdf6", stitch=True, snow=True),
    "wool-dark": dict(
        ground=("#2f5046", "#213b33", "#182d27"), wall=("#c9443a", "#9b2c23", "#741d16"), item=("#4b6f63", "#345248", "#263f37"),
        rim="#e9f1ec", joint="#ffe6d6", shadow="#000000", shade=0.45, mark="#b7ccc3", screen="#17302a", stitch=True, snow=True),
}


def at(x, y, z=0.0):
    c = math.cos(math.radians(30))
    return ORIGIN[0] + (x - y) * c * UNIT, ORIGIN[1] + (x + y) * 0.5 * UNIT - z * UNIT


def poly(points, attrs):
    return f'<path d="M{"L".join(f"{x:.1f} {y:.1f}" for x, y in points)}Z" {attrs}/>'


def box(x, y, z, dx, dy, dz, faces, rim, clear=1.0):
    """A block with its corner at (x, y, z), lit from the upper left."""
    top, left, right = faces
    join = 'stroke-linejoin="round" stroke-width="1.6"'
    a = [at(x, y + dy, z + dz), at(x + dx, y + dy, z + dz), at(x + dx, y + dy, z), at(x, y + dy, z)]
    b = [at(x + dx, y + dy, z + dz), at(x + dx, y, z + dz), at(x + dx, y, z), at(x + dx, y + dy, z)]
    t = [at(x, y, z + dz), at(x + dx, y, z + dz), at(x + dx, y + dy, z + dz), at(x, y + dy, z + dz)]
    edge = [at(x, y + dy, z + dz), at(x + dx, y + dy, z + dz), at(x + dx, y, z + dz)]
    line = "L".join(f"{px:.1f} {py:.1f}" for px, py in edge)
    g = f'<g opacity="{clear}">' if clear < 1 else "<g>"
    return "".join([
        g,
        poly(a, f'fill="{left}" stroke="{left}" {join}'),
        poly(b, f'fill="{right}" stroke="{right}" {join}'),
        poly(t, f'fill="{top}" stroke="{top}" {join}'),
        f'<path d="M{line}" fill="none" stroke="{rim}" stroke-width="1" stroke-linejoin="round" opacity=".75"/></g>',
    ])


def shadow(points, tone, blur, share=1.0):
    return poly(points, f'fill="{tone["shadow"]}" opacity="{tone["shade"] * share:.2f}" filter="url(#b{blur})"')


def blocks(name):
    t = TONES[name]
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        '<defs><filter id="b9" x="-40%" y="-40%" width="180%" height="180%"><feGaussianBlur stdDeviation="9"/></filter>'
        '<filter id="b4" x="-60%" y="-60%" width="220%" height="220%"><feGaussianBlur stdDeviation="4"/></filter>'
        # A brush does not draw a straight line.
        '<filter id="i" x="-5%" y="-5%" width="110%" height="110%"><feTurbulence type="fractalNoise" baseFrequency=".035" numOctaves="2" seed="3"/>'
        '<feDisplacementMap in="SourceGraphic" scale="3.6" xChannelSelector="R" yChannelSelector="G"/></filter></defs>',
    ]
    if t.get("brush"):
        out.append('<g filter="url(#i)">')
    clear = t.get("clear", 1.0)
    # The ground: one low slab.
    gx, gy, gw, gd = -2.6, -4.7, 5.2, 9.4
    out.append(shadow([(px, py + 17) for px, py in (at(gx, gy), at(gx + gw, gy), at(gx + gw, gy + gd), at(gx, gy + gd))], t, 9))
    out.append(box(gx, gy, -0.42, gw, gd, 0.42, t["ground"], t["rim"]))

    # The web, behind the wall: a page standing up.
    out.append(shadow([at(-1.2, -3.2), at(1.5, -3.2), at(1.5, -2.5), at(-1.2, -2.5)], t, 4, 0.9))
    out.append(box(-1.25, -3.5, 0, 2.5, 0.34, 1.95, t["item"], t["rim"]))
    face = lambda u, v: at(-1.25 + u * 2.5, -3.16, v * 1.95)  # noqa: E731
    out.append(poly([face(0.09, 0.90), face(0.91, 0.90), face(0.91, 0.10), face(0.09, 0.10)], f'fill="{t["screen"]}"'))
    for u0, u1, v in ((0.18, 0.56, 0.72), (0.18, 0.82, 0.50), (0.18, 0.70, 0.29)):
        (x1, y1), (x2, y2) = face(u0, v), face(u1, v)
        out.append(f'<path d="M{x1:.1f} {y1:.1f}L{x2:.1f} {y2:.1f}" stroke="{t["mark"]}" stroke-width="2.6" stroke-linecap="round" opacity=".7"/>')

    # The wall: two courses of bricks and battlements.
    out.append(shadow([at(-2.4, 0.4), at(2.5, 0.4), at(2.5, 1.5), at(-2.4, 1.5)], t, 4))
    out.append(box(-2.5, -0.45, 0, 5.0, 0.9, 1.9, t["wall"], t["rim"], clear))
    joints = []
    dash = ' stroke-linecap="round" stroke-dasharray="3 3.4"' if t.get("stitch") else ""
    for course in range(4):
        z = 0.475 * course
        if course:
            joints.append((at(-2.5, 0.45, z), at(2.5, 0.45, z)))
            joints.append((at(2.5, 0.45, z), at(2.5, -0.45, z)))
        for i in range(1, 6):
            x = -2.5 + i - (0.5 if course % 2 else 0.0)
            if -2.5 < x < 2.5:
                joints.append((at(x, 0.45, z), at(x, 0.45, z + 0.475)))
    out.append(f'<path d="{"".join(f"M{a[0]:.1f} {a[1]:.1f}L{b[0]:.1f} {b[1]:.1f}" for a, b in joints)}" stroke="{t["joint"]}" stroke-width="{1.5 if t.get("stitch") else 1}" opacity="{0.85 if t.get("stitch") else 0.55}"{dash}/>')
    for i in range(5):
        if i != 2:
            out.append(box(-2.5 + i * 1.08, -0.45, 1.9, 0.68, 0.9, 0.5, t["wall"], t["rim"], clear))
            if t.get("snow"):
                out.append(box(-2.53 + i * 1.08, -0.48, 2.4, 0.74, 0.96, 0.13, ("#ffffff", "#e8f0f4", "#cddbe2"), "#ffffff"))

    # This PC, in front of the wall.
    out.append(shadow([at(-1.0, 3.2), at(1.5, 3.2), at(1.5, 4.2), at(-1.0, 4.2)], t, 4, 0.9))
    out.append(box(-0.5, 3.0, 0, 1.0, 0.7, 0.12, t["item"], t["rim"]))
    out.append(box(-0.14, 3.2, 0.12, 0.28, 0.2, 0.35, t["item"], t["rim"]))
    out.append(box(-1.15, 3.2, 0.42, 2.3, 0.26, 1.4, t["item"], t["rim"]))
    face = lambda u, v: at(-1.15 + u * 2.3, 3.46, 0.42 + v * 1.4)  # noqa: E731
    out.append(poly([face(0.07, 0.90), face(0.93, 0.90), face(0.93, 0.10), face(0.07, 0.10)], f'fill="{t["screen"]}"'))
    out.append("</g></svg>\n" if t.get("brush") else "</svg>\n")
    return "".join(out)


def mask(body):
    return f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">{body}</svg>\n'


def route():
    """From the PC, over the gap in the battlements, down to the page."""
    a, b = at(0, 3.3, 1.9), at(0, -3.3, 2.05)
    c1, c2 = at(0, 2.4, 4.6), at(0, -1.7, 5.1)
    d = f"M{a[0]:.1f} {a[1]:.1f}C{c1[0]:.1f} {c1[1]:.1f} {c2[0]:.1f} {c2[1]:.1f} {b[0]:.1f} {b[1]:.1f}"
    dots = "".join(f'<circle cx="{p[0]:.1f}" cy="{p[1]:.1f}" r="4.2" fill="#fff"/>' for p in (a, b))
    return mask(f'<path d="{d}" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round"/>{dots}')


def stopped():
    """The same route on the ground, ending at the wall."""
    a, b = at(0, 2.9, 0), at(0, 0.75, 0)
    return mask(f'<path d="M{a[0]:.1f} {a[1]:.1f}L{b[0]:.1f} {b[1]:.1f}" fill="none" stroke="#fff" stroke-width="3" stroke-linecap="round" stroke-dasharray="0.1 7"/>')


def drop():
    """An ink drop that has run into the sheet, for the ink's answer to a touch."""
    edge = []
    for i in range(72):
        a = i / 72 * 2 * math.pi
        r = 78 + 5 * math.sin(3 * a + 1) + 4 * math.sin(7 * a + 0.4) + 3 * math.sin(13 * a) + 2 * math.sin(29 * a + 2)
        edge.append((r * math.cos(a), r * math.sin(a)))
    def path(k):
        return "M" + " ".join(f"{100 + x * k:.1f} {100 + y * k:.1f}" for x, y in edge) + "Z"
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="200" height="200" viewBox="0 0 200 200"><defs><radialGradient id="g">'
            '<stop offset="0" stop-color="#fff" stop-opacity=".5"/><stop offset=".72" stop-color="#fff" stop-opacity=".34"/>'
            '<stop offset="1" stop-color="#fff" stop-opacity=".62"/></radialGradient></defs>'
            f'<path d="{path(1.18)}" fill="#fff" fill-opacity=".12"/><path d="{path(1)}" fill="url(#g)"/></svg>')


def files():
    for name in TONES:
        yield f"{name}.svg", blocks(name)
    yield "route.svg", route()
    yield "stopped.svg", stopped()
    yield "drop.svg", drop()


def main():
    stale = []
    for name, text in files():
        path = OUT / name
        if "--check" in sys.argv:
            if not path.exists() or path.read_text() != text:
                stale.append(name)
        else:
            OUT.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
    if stale:
        sys.exit(f"out of date, run tools/home_scene.py: {', '.join(stale)}")
    print("ok")


if __name__ == "__main__":
    main()
