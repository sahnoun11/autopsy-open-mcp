"""Draws the project logo: a tracking dog whose eye is a magnifying glass with a green 'connected' lens.

Original artwork, deliberately different from the Autopsy logo. Needs Pillow; run it only to change the logo:
    python packaging/make_logo.py
"""

from pathlib import Path

from PIL import Image, ImageDraw

SIZE, SCALE = 512, 4
OUT = Path(__file__).parents[1] / "src" / "autopsy_open_mcp" / "assets"

NAVY, SHADE = "#10283A", "#1B3D55"
FUR, FUR_DARK, EAR = "#E9B872", "#C98F45", "#5A3A22"
MUZZLE, NOSE = "#FBE7C6", "#1A1A1F"
RING, LENS, GLOW = "#F4F7F9", "#22C55E", "#BBF7D0"


def points(*xy: tuple[int, int]) -> list[tuple[int, int]]:
    return [(x * SCALE, y * SCALE) for x, y in xy]


def mirrored(*xy: tuple[int, int]) -> list[tuple[int, int]]:
    return points(*[(SIZE - x, y) for x, y in xy])


def circle(draw: ImageDraw.ImageDraw, x: int, y: int, r: int, fill: str) -> None:
    draw.ellipse([(x - r) * SCALE, (y - r) * SCALE, (x + r) * SCALE, (y + r) * SCALE], fill=fill)


def draw_logo() -> Image.Image:
    image = Image.new("RGBA", (SIZE * SCALE, SIZE * SCALE), (0, 0, 0, 0))
    d = ImageDraw.Draw(image)
    d.rounded_rectangle([8 * SCALE, 8 * SCALE, 504 * SCALE, 504 * SCALE], radius=104 * SCALE, fill=NAVY)
    d.polygon(points((60, 420), (256, 330), (452, 420), (400, 490), (112, 490)), fill=SHADE)

    # Hanging ears, like a bloodhound
    ear = ((168, 120), (96, 150), (62, 250), (74, 350), (112, 372), (146, 300), (164, 210))
    d.polygon(points(*ear), fill=EAR)
    d.polygon(mirrored(*ear), fill=EAR)

    # Head
    half = ((256, 78), (190, 88), (146, 132), (140, 220), (164, 300), (188, 392), (222, 436), (256, 444))
    d.polygon(points(*half), fill=FUR)
    d.polygon(mirrored(*half), fill=FUR_DARK)
    d.polygon(points((256, 78), (236, 150), (256, 262), (276, 150)), fill=MUZZLE)

    # Muzzle and nose
    d.polygon(
        points((256, 250), (206, 300), (198, 372), (226, 424), (256, 432), (286, 424), (314, 372), (306, 300)),
        fill=MUZZLE,
    )
    d.polygon(points((212, 306), (300, 306), (288, 346), (256, 366), (224, 346)), fill=NOSE)
    d.line(points((256, 362), (256, 396)), fill=NOSE, width=9 * SCALE)
    d.line(points((222, 404), (256, 394), (290, 404)), fill=NOSE, width=9 * SCALE, joint="curve")

    # Left eye
    circle(d, 200, 214, 20, NOSE)
    circle(d, 206, 207, 6, RING)

    # Right eye: the magnifying glass
    d.line(points((362, 262), (428, 330)), fill=RING, width=34 * SCALE)
    circle(d, 428, 330, 17, RING)
    circle(d, 322, 218, 68, RING)
    circle(d, 322, 218, 50, LENS)
    d.arc([286 * SCALE, 182 * SCALE, 358 * SCALE, 254 * SCALE], 190, 260, fill=GLOW, width=11 * SCALE)
    return image.resize((SIZE, SIZE), Image.LANCZOS)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    logo = draw_logo()
    logo.save(OUT / "logo.png", optimize=True)
    logo.resize((72, 72), Image.LANCZOS).save(OUT / "logo-72.png", optimize=True)
    logo.save(OUT / "logo.ico", sizes=[(s, s) for s in (16, 24, 32, 48, 64, 128, 256)])
    logo.resize((1024, 1024), Image.LANCZOS).save(OUT / "logo.icns")
