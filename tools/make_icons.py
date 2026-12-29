#!/usr/bin/env python3
"""Generate simple calculator launcher icons (PNGs are not kept in git)."""
import os
from PIL import Image, ImageDraw

SIZES = {
    "mipmap-mdpi": 48,
    "mipmap-hdpi": 72,
    "mipmap-xhdpi": 96,
    "mipmap-xxhdpi": 144,
    "mipmap-xxxhdpi": 192,
}
BASE = os.path.join(os.path.dirname(__file__), "..", "app", "src", "main", "res")


def icon(size):
    im = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    r = size // 6
    d.rounded_rectangle([0, 0, size - 1, size - 1], radius=r, fill=(250, 250, 250, 255))
    # display
    d.rounded_rectangle(
        [size * 0.16, size * 0.12, size * 0.84, size * 0.34],
        radius=size // 16, fill=(238, 240, 243, 255))
    # keypad 3x3 gray + orange equals
    for row in range(3):
        for col in range(3):
            cx = size * (0.27 + col * 0.23)
            cy = size * (0.50 + row * 0.17)
            rad = size * 0.075
            color = (245, 124, 0, 255) if (row, col) == (2, 2) else (220, 224, 229, 255)
            d.ellipse([cx - rad, cy - rad, cx + rad, cy + rad], fill=color)
    return im


for folder, size in SIZES.items():
    out = os.path.join(BASE, folder)
    os.makedirs(out, exist_ok=True)
    im = icon(size)
    im.save(os.path.join(out, "ic_launcher.png"))
    im.save(os.path.join(out, "ic_launcher_round.png"))
print("icons generated")
