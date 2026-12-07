#!/usr/bin/env python3
"""Generate an original, theme-fitting app icon (icon.ico).

Design is ORIGINAL — a neon aperture ring with a terminal '>_' glyph — not any
trademarked logo. Run: python gen_icon.py
"""
import math

from PIL import Image, ImageDraw, ImageFont

SIZE = 256
BG = (13, 17, 23, 255)        # #0d1117 dark
CYAN = (76, 194, 255, 255)    # ring
GREEN = (51, 209, 122, 255)   # prompt
RED = (255, 107, 107, 255)    # accent


def rounded_bg(draw):
    draw.rounded_rectangle([6, 6, SIZE - 6, SIZE - 6], radius=48, fill=BG)


def aperture(draw, cx, cy, r):
    # outer glow rings
    for rr, col, w in ((r, CYAN, 10), (r - 16, (76, 194, 255, 120), 4)):
        draw.ellipse([cx - rr, cy - rr, cx + rr, cy + rr], outline=col, width=w)
    # aperture blades: six chords rotated around the circle
    blades = 6
    for i in range(blades):
        a = math.radians(i * 360 / blades)
        a2 = a + math.radians(42)
        x1, y1 = cx + r * math.cos(a), cy + r * math.sin(a)
        x2, y2 = cx + r * math.cos(a2), cy + r * math.sin(a2)
        draw.line([x1, y1, x2, y2], fill=(76, 194, 255, 180), width=5)
    # red accent tick (echoes the 'owned' theme)
    draw.arc([cx - r, cy - r, cx + r, cy + r], start=-20, end=20, fill=RED, width=10)


def main():
    img = Image.new("RGBA", (SIZE, SIZE), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    rounded_bg(d)
    aperture(d, SIZE // 2, SIZE // 2, 92)
    try:
        font = ImageFont.truetype("C:/Windows/Fonts/consolab.ttf", 86)
    except OSError:
        font = ImageFont.load_default()
    text = ">_"
    box = d.textbbox((0, 0), text, font=font)
    tw, th = box[2] - box[0], box[3] - box[1]
    d.text(((SIZE - tw) / 2 - box[0], (SIZE - th) / 2 - box[1]), text, font=font, fill=GREEN)

    img.save("icon.ico", sizes=[(256, 256), (64, 64), (48, 48), (32, 32), (16, 16)])
    img.save("icon.png")
    print("wrote icon.ico and icon.png")


if __name__ == "__main__":
    main()
