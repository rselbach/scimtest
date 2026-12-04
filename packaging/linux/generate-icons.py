#!/usr/bin/env python3
"""Generate rounded-squircle Linux hicolor PNG icons from packaging/macos/AppIcon.png."""

from pathlib import Path
from PIL import Image, ImageChops

SIZES = (16, 32, 48, 64, 128, 256, 512)
SUPERSAMPLE = 4


def make_squircle_mask(size: int, corner_ratio: float = 0.225, power: float = 4.5) -> Image.Image:
    """Return an antialiased squircle alpha mask of ``size`` x ``size``."""
    hi = size * SUPERSAMPLE
    radius = hi * corner_ratio
    inner_half = hi / 2.0 - radius
    mask = Image.new("L", (hi, hi), 0)
    pixels = mask.load()
    half = (hi - 1) / 2.0

    for y in range(hi):
        dy = abs(y - half)
        cy = max(0.0, dy - inner_half)
        for x in range(hi):
            dx = abs(x - half)
            cx = max(0.0, dx - inner_half)
            if cx == 0.0 and cy == 0.0:
                pixels[x, y] = 255
            else:
                dist = ((cx / radius) ** power + (cy / radius) ** power) ** (1.0 / power)
                if dist <= 1.0:
                    pixels[x, y] = 255

    return mask.resize((size, size), Image.Resampling.LANCZOS)


def main() -> None:
    linux_dir = Path(__file__).resolve().parent
    repo_root = linux_dir.parent.parent
    src_path = repo_root / "packaging" / "macos" / "AppIcon.png"
    out_dir = linux_dir / "icons"
    out_dir.mkdir(parents=True, exist_ok=True)

    source = Image.open(src_path).convert("RGBA")
    if source.size[0] != source.size[1]:
        raise ValueError(f"Expected square icon, got {source.size}")

    mask = make_squircle_mask(source.size[0])
    alpha = ImageChops.darker(source.getchannel("A"), mask)
    rounded = source.copy()
    rounded.putalpha(alpha)

    for size in SIZES:
        resized = rounded.resize((size, size), Image.Resampling.LANCZOS)
        resized.save(out_dir / f"{size}x{size}.png", format="PNG", optimize=True)


if __name__ == "__main__":
    main()
