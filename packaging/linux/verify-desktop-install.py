#!/usr/bin/env python3
"""Verify installed Linux desktop package metadata, .desktop entry, and hicolor icons."""

import argparse
import configparser
import os
from pathlib import Path
import shlex
import shutil
import struct
import subprocess
import sys

EXPECTED_APP_ID = "com.rselbach.scimtest"
EXPECTED_SIZES = (16, 32, 48, 64, 128, 256, 512)
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def read_png_dimensions(path: Path) -> tuple[int, int]:
    """Read width and height from a PNG file's IHDR chunk."""
    data = path.read_bytes()
    if len(data) < 24 or data[:8] != PNG_SIGNATURE or data[12:16] != b"IHDR":
        raise RuntimeError(f"Invalid PNG file: {path}")
    return struct.unpack(">II", data[16:24])


def parse_ini(path: Path) -> configparser.ConfigParser:
    """Parse an XDG INI-style file preserving key case and raw values."""
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str
    with path.open("r", encoding="utf-8") as handle:
        parser.read_file(handle)
    return parser


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--package-kind",
        required=True,
        choices=("deb", "rpm", "pkg.tar.zst"),
    )
    parser.add_argument("--expect-release-notes", action="store_true")
    parser.add_argument("--root", type=Path, default=Path("/"))
    args = parser.parse_args()

    root = args.root.resolve()
    is_system_root = root == Path("/")

    kind_path = root / "usr/share/scimtest-desktop/package-kind"
    if not kind_path.is_file():
        raise RuntimeError(f"Missing package-kind marker: {kind_path}")
    actual_kind = kind_path.read_text(encoding="utf-8").strip()
    if actual_kind != args.package_kind:
        raise RuntimeError(
            f"Expected package-kind {args.package_kind!r}, got {actual_kind!r}"
        )

    if args.expect_release_notes:
        notes_path = root / "usr/share/scimtest-desktop/ReleaseNotes.md"
        if not notes_path.is_file() or not notes_path.read_text(encoding="utf-8").strip():
            raise RuntimeError(f"Missing or empty ReleaseNotes.md: {notes_path}")

    desktop_path = root / f"usr/share/applications/{EXPECTED_APP_ID}.desktop"
    if not desktop_path.is_file():
        raise RuntimeError(f"Missing .desktop file: {desktop_path}")
    subprocess.run(["desktop-file-validate", str(desktop_path)], check=True)

    desktop = parse_ini(desktop_path)
    if "Desktop Entry" not in desktop:
        raise RuntimeError(f"Missing [Desktop Entry] section in {desktop_path}")
    entry = desktop["Desktop Entry"]

    exec_value = entry.get("Exec", "").strip()
    if not exec_value:
        raise RuntimeError(f"Missing Exec in {desktop_path}")
    exec_cmd = shlex.split(exec_value)[0]
    if exec_cmd.startswith("/"):
        exec_path = root / exec_cmd.lstrip("/")
    else:
        exec_path = root / "usr/bin" / exec_cmd
        if not exec_path.exists() and is_system_root:
            found = shutil.which(exec_cmd)
            if found:
                exec_path = Path(found)
    if not exec_path.is_file() or not os.access(exec_path, os.X_OK):
        raise RuntimeError(f"Exec target is missing or not executable: {exec_path}")

    wm_class = entry.get("StartupWMClass", "").strip()
    if wm_class != EXPECTED_APP_ID:
        raise RuntimeError(
            f"Expected StartupWMClass={EXPECTED_APP_ID!r}, got {wm_class!r}"
        )

    icon_name = entry.get("Icon", "").strip()
    if icon_name != EXPECTED_APP_ID:
        raise RuntimeError(
            f"Expected Icon={EXPECTED_APP_ID!r}, got {icon_name!r}"
        )

    theme_path = root / "usr/share/icons/hicolor/index.theme"
    if not theme_path.is_file():
        if is_system_root:
            raise RuntimeError(f"Missing hicolor index.theme: {theme_path}")
        theme_path = Path("/usr/share/icons/hicolor/index.theme")
        if not theme_path.is_file():
            raise RuntimeError(f"Missing host hicolor index.theme: {theme_path}")

    theme = parse_ini(theme_path)
    directories_raw = theme.get("Icon Theme", "Directories", fallback="")
    declared_dirs = {d.strip() for d in directories_raw.split(",") if d.strip()}
    if not declared_dirs:
        raise RuntimeError(f"No Directories declared in {theme_path}")

    hicolor_root = root / "usr/share/icons/hicolor"
    if not hicolor_root.is_dir():
        raise RuntimeError(f"Missing hicolor icon directory: {hicolor_root}")

    installed_pngs = sorted(hicolor_root.rglob(f"{icon_name}.png"))
    if not installed_pngs:
        raise RuntimeError(f"No {icon_name}.png icons found under {hicolor_root}")

    for png_path in installed_pngs:
        rel_dir = png_path.parent.relative_to(hicolor_root).as_posix()
        if rel_dir not in declared_dirs:
            raise RuntimeError(
                f"Installed icon directory {rel_dir!r} is not declared in {theme_path}"
            )
        if rel_dir not in theme or "Size" not in theme[rel_dir]:
            raise RuntimeError(
                f"Theme section [{rel_dir}] missing Size in {theme_path}"
            )
        declared_size = int(theme[rel_dir]["Size"])
        width, height = read_png_dimensions(png_path)
        if (width, height) != (declared_size, declared_size):
            raise RuntimeError(
                f"Icon {png_path} is {width}x{height}, expected {declared_size}x{declared_size}"
            )

    for size in EXPECTED_SIZES:
        expected_png = hicolor_root / f"{size}x{size}/apps/{icon_name}.png"
        if not expected_png.is_file():
            raise RuntimeError(f"Missing expected icon size: {expected_png}")

    print(
        f"Verified {args.package_kind} desktop install ({len(EXPECTED_SIZES)} hicolor icons, {EXPECTED_APP_ID}.desktop)"
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"Verification failed: {exc}", file=sys.stderr)
        sys.exit(1)
