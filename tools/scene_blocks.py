"""The blocks tools/route_map.py builds the road of: an isometric box, its
shadow, the ink drop, and the colours of each material, light and dark.
"""
import math
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "crates/app/ui/scene"
# The road sets its own.
W, H, UNIT, ORIGIN = 380, 236, 21.0, (184.0, 148.0)

# Faces: top, left (towards the viewer's left), right; then rim and shadow.
TONES = {
    "porcelain-light": dict(
        ground=("#fdfeff", "#dbe4f3", "#c5d2e8"), wall=("#ffffff", "#e6eefb", "#c3d3ee"), item=("#ffffff", "#e3ebf8", "#c6d4ea"),
        rim="#ffffff", joint="#1650b8", shadow="#1b3f86", shade=0.20, mark="#1650b8", screen="#edf3fd", make="porcelain",
        pool="#7d9fdc", glaze="#ffffff", roof=("#f4f8ff", "#dfe9fa", "#b9cdee")),
    "porcelain-dark": dict(
        ground=("#2b3850", "#1c273b", "#141d2e"), wall=("#4a5f86", "#2f4163", "#1f2e4a"), item=("#465a80", "#2c3d5d", "#1f2d48"),
        rim="#93acd8", joint="#86b2ff", shadow="#000000", shade=0.5, mark="#86b2ff", screen="#16223a", make="porcelain",
        pool="#0e1c3a", glaze="#5a72a0", roof=("#506691", "#3a4e76", "#26375a")),
    "glass-light": dict(
        ground=("#ffffff", "#c9dcfb", "#b0caf6"), wall=("#eaf4ff", "#9cc4ff", "#7aa8fb"), item=("#f4f9ff", "#b9d5ff", "#94bbfb"),
        rim="#ffffff", joint="#ffffff", shadow="#2a63ff", shade=0.18, mark="#0a58d8", screen="#f3f8ff", make="glass",
        roof=("#a9ccff", "#7fb0ff", "#5b90f5")),
    "glass-dark": dict(
        ground=("#39486a", "#1e2a47", "#172138"), wall=("#6f9be8", "#345aa6", "#24437f"), item=("#5f86cd", "#2f4f90", "#223c70"),
        rim="#cfe4ff", joint="#bcd8ff", shadow="#000000", shade=0.5, mark="#9fd0ff", screen="#152140", make="glass",
        roof=("#7fb0ff", "#4a7fdc", "#2f5cb4")),
    "paper-light": dict(
        ground=("#fff6e2", "#ecd6b2", "#dcc094"), wall=("#f7c39a", "#e59a6c", "#cc7a4c"), item=("#fffaf0", "#f0dfc0", "#ddc49a"),
        rim="#fffaf0", joint="#b9653a", shadow="#5a3412", shade=0.26, mark="#a5341d", screen="#fff8ea", make="paper",
        fold="#6b2f12", roof=("#f3a878", "#de7f4e", "#bf6238")),
    "paper-dark": dict(
        ground=("#4a3925", "#33261a", "#271c12"), wall=("#a8683a", "#7d4a27", "#5f361b"), item=("#6b5335", "#4a3823", "#372918"),
        rim="#d8a873", joint="#4d2b14", shadow="#000000", shade=0.5, mark="#ffb878", screen="#2a1f13", make="paper",
        fold="#1c0f06", roof=("#c27a42", "#96582c", "#6e3f1f")),
    "ink-light": dict(
        ground=("#fafaf8", "#e6e6e4", "#cfcfcd"), wall=("#efefed", "#c4c5c6", "#96989b"), item=("#fbfbfa", "#dcdcdb", "#b8b9ba"),
        rim="#2a2b2f", joint="#3a3b40", shadow="#121317", shade=0.16, mark="#2a2b2f", screen="#ffffff", make="ink", sheet="#fafaf8"),
    "ink-dark": dict(
        ground=("#2a2a30", "#1f1f24", "#19191d"), wall=("#55565d", "#3b3c42", "#2a2b30"), item=("#4a4b52", "#34353b", "#27282d"),
        rim="#e6e6ea", joint="#c0c0c6", shadow="#000000", shade=0.45, mark="#e6e6ea", screen="#1c1c21", make="ink", sheet="#1b1b1f"),
    # Charcoal on ash: by night black on dark ash, by day charcoal on white ash.
    "cinder-light": dict(
        ground=("#f3efea", "#ddd6ce", "#cdc5bc"), wall=("#6b635d", "#4b443f", "#352f2b"), item=("#625a54", "#494240", "#342e2b"),
        rim="#8a817a", joint="#231c18", shadow="#3a2c22", shade=0.24, mark="#c9beb3", screen="#2a2421", make="cinder",
        cut="#9a9088", roof=("#554d48", "#413a36", "#2c2623")),
    "cinder-dark": dict(
        ground=("#3a3431", "#2a2523", "#211d1b"), wall=("#544c48", "#2d2826", "#1c1817"), item=("#5f5651", "#38312e", "#231f1d"),
        rim="#6b625d", joint="#0b0908", shadow="#000000", shade=0.5, mark="#a0958c", screen="#15110f", make="cinder",
        cut="#8a7f78", roof=("#4d4541", "#332c2a", "#1f1a19")),
    "wool-light": dict(
        ground=("#fbfaf4", "#dfe7de", "#c8d5cb"), wall=("#e2574b", "#c23a2e", "#9a261c"), item=("#fffdf6", "#e6e4d6", "#cdccbb"),
        rim="#ffffff", joint="#fff4e4", shadow="#14302a", shade=0.22, mark="#2f7a55", screen="#fffdf6", stitch=True, snow=True),
    "wool-dark": dict(
        ground=("#2f5046", "#213b33", "#182d27"), wall=("#c9443a", "#9b2c23", "#741d16"), item=("#4b6f63", "#345248", "#263f37"),
        rim="#e9f1ec", joint="#ffe6d6", shadow="#000000", shade=0.45, mark="#b7ccc3", screen="#17302a", stitch=True, snow=True),
    # Tết: eggshell or black lacquer underfoot, a cinnabar wall topped with gold leaf.
    "lacquer-light": dict(
        ground=("#f8efdc", "#e2cda2", "#cdb282"), wall=("#ecc264", "#b92c1c", "#8f1d11"), item=("#fff8e6", "#efdcb4", "#d6bc88"),
        rim="#fff0c4", joint="#f3c968", shadow="#4a1a08", shade=0.24, mark="#a5190f", screen="#fff9ea", tet=True,
        roof=("#96522c", "#74391c", "#532612"), house=("#fbdc8c", "#f2c661", "#d3a03c"), coats=("#a5190f", "#dda63c", "#5e2410")),
    "lacquer-dark": dict(
        ground=("#3b1a10", "#260f09", "#1a0a06"), wall=("#dba745", "#96200f", "#6a1408"), item=("#8a4526", "#642d17", "#4a1f0f"),
        rim="#eebf62", joint="#eebf62", shadow="#000000", shade=0.5, mark="#f2bd62", screen="#1f0c07", tet=True,
        roof=("#7a3d1f", "#5c2b14", "#431e0d"), house=("#e0ac48", "#bd8834", "#926425"), coats=("#dda63c", "#b0251a", "#7a3a12")),
}


def at(x, y, z=0.0):
    c = math.cos(math.radians(30))
    return ORIGIN[0] + (x - y) * c * UNIT, ORIGIN[1] + (x + y) * 0.5 * UNIT - z * UNIT


def poly(points, attrs):
    return f'<path d="M{"L".join(f"{x:.1f} {y:.1f}" for x, y in points)}Z" {attrs}/>'


TOWN = (0.0, 2.6)   # its middle
RING = 9.6          # to the inner face of the wall
THICK, TALL = 1.5, 5.0


def ring(angle, radius, z=0.0):
    a = math.radians(angle)
    return at(TOWN[0] + radius * math.cos(a), TOWN[1] + radius * math.sin(a), z)


def path(points):
    return "M" + "L".join(f"{x:.1f} {y:.1f}" for x, y in points)


def line(a, b, colour, width, more=""):
    return f'<path d="M{a[0]:.1f} {a[1]:.1f}L{b[0]:.1f} {b[1]:.1f}" stroke="{colour}" stroke-width="{width}" stroke-linecap="round" fill="none" {more}/>'


def mixed(a, b, k):
    """Colour `a` with a share `k` of `b`."""
    p, q = (tuple(int(c[i:i + 2], 16) for i in (1, 3, 5)) for c in (a, b))
    return "#" + "".join(f"{round(u + (v - u) * k):02x}" for u, v in zip(p, q))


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
