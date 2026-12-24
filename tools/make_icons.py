#!/usr/bin/env python3
"""Render Yeager's icons from the vector logo.

The source is `assets/logo/yeager.svg`: an ascending wing in an accent-to-light
ombre on a dark rounded tile. It is rendered once at 1024 px to the master
`assets/icons/src/yeager.png` (with `rsvg-convert`, from librsvg), and every
size is reduced from that master directly, so each one is as sharp as the art
allows. Without `rsvg-convert` the committed master is used as is.

Produces:
  assets/icons/src/yeager.png  1024px master (rendered from the SVG)
  assets/icons/yeager.ico      multi-size app / desktop / taskbar icon
  assets/icons/yeager.png      256px window icon / preview

The wing in each material, for the window, the taskbar button and the tray, is
painted by wing.py.

Run from the repo root:  python3 tools/make_icons.py
(needs Pillow, and rsvg-convert to re-render the master)
"""
import os
import shutil
import subprocess
import tempfile

from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SVG = os.path.join(ROOT, "assets", "logo", "yeager.svg")
MASTER = os.path.join(ROOT, "assets", "icons", "src", "yeager.png")


def rasterize(svg_text, size):
    with tempfile.TemporaryDirectory() as tmp:
        src, out = os.path.join(tmp, "in.svg"), os.path.join(tmp, "out.png")
        with open(src, "w", encoding="utf-8") as f:
            f.write(svg_text)
        subprocess.run(["rsvg-convert", "-w", str(size), "-h", str(size), src, "-o", out], check=True)
        return Image.open(out).convert("RGBA")


def render(master, size):
    return master.resize((size, size), Image.LANCZOS)


def main():
    out = os.path.join(ROOT, "assets", "icons")
    with open(SVG, encoding="utf-8") as f:
        svg = f.read()
    if shutil.which("rsvg-convert"):
        os.makedirs(os.path.dirname(MASTER), exist_ok=True)
        rasterize(svg, 1024).save(MASTER, optimize=True)
    else:
        print("rsvg-convert not found: using the committed master")
    master = Image.open(MASTER).convert("RGBA")

    # Full size ladder so Windows picks a native size at every DPI. Pass every
    # render via append_images; with `sizes` alone Pillow would just
    # downscale the 256px image for each entry.
    sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256]
    images = [render(master, s) for s in sizes]
    images[-1].save(
        os.path.join(out, "yeager.ico"),
        format="ICO",
        sizes=[(s, s) for s in sizes],
        append_images=images[:-1],
    )
    images[-1].save(os.path.join(out, "yeager.png"))

    print("Wrote master, yeager.ico, yeager.png to", out)


if __name__ == "__main__":
    main()
