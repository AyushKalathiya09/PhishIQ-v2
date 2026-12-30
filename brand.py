"""Draw the PNG versions of the mark (same geometry as static/favicon.svg)."""
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

BLUE, INK, WHITE, NAVY = '#2457e6', '#0f1420', '#ffffff', '#101a3a'

def bezier(p0, p1, p2, p3, n=40):
    return [tuple((1-t)**3*p0[i] + 3*(1-t)**2*t*p1[i] + 3*(1-t)*t*t*p2[i] + t**3*p3[i] for i in (0, 1))
            for t in (k / n for k in range(n + 1))]

def mark(size):
    """An envelope caught by a fish hook."""
    s = size * 4 / 64
    img = Image.new('RGBA', (size * 4, size * 4), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, size*4 - 1, size*4 - 1], radius=15*s, fill=NAVY)
    d.rounded_rectangle([11*s, 30*s, 53*s, 54*s], radius=4*s, fill=WHITE)

    def stroke(points, width, colour):
        w = width * s
        for (x0, y0), (x1, y1) in zip(points, points[1:]):
            d.line([x0*s, y0*s, x1*s, y1*s], fill=colour, width=round(w))
        for x, y in points:
            d.ellipse([x*s - w/2, y*s - w/2, x*s + w/2, y*s + w/2], fill=colour)

    stroke([(14, 34), (32, 45), (50, 34)], 3, NAVY)
    stroke([(36, 8), (36, 22)] + bezier((36, 22), (36, 32), (23, 32), (23, 22)) + [(23, 19), (28, 23)],
           4.5, '#6d96ff')
    return img.resize((size, size), Image.LANCZOS)

def font(size, bold=True):
    return ImageFont.truetype('C:/Windows/Fonts/' + ('segoeuib.ttf' if bold else 'segoeui.ttf'), size)

mark(128).save('extension/icon.png')
card = Image.new('RGB', (1200, 630), WHITE)
d = ImageDraw.Draw(card)
card.paste(mark(112), (96, 110), mark(112))
x = 234
d.text((x, 116), 'Phish', font=font(78), fill=INK)
d.text((x + d.textlength('Phish', font=font(78)), 116), 'IQ', font=font(78), fill=BLUE)
d.text((96, 300), 'Check a link or email', font=font(72), fill=INK)
d.text((96, 392), 'before you trust it.', font=font(72), fill=INK)
d.line([96, 516, 1104, 516], fill='#e3e6ec', width=2)
d.text((96, 540), 'Phishing link, email and QR code scanner', font=font(32, False), fill='#566072')
card.save('static/social.png', optimize=True)
big = Image.new('RGB', (600, 260), WHITE)
big.paste(mark(200), (30, 30), mark(200))
for i, n in enumerate((64, 32, 16)):
    big.paste(mark(n), (270 + i * 100, 100), mark(n))
big.save(Path(tempfile.gettempdir()) / "phishiq-logo-preview.png")
