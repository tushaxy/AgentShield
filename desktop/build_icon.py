from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw


def create_shield_icon(out_path: Path, bg_color: str = "#111111", accent: str = "#10b981") -> None:
    sizes = [256, 128, 64, 48, 32, 16]
    img = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Outer dark circle matching Cal.com wordmark aesthetic
    draw.ellipse((12, 12, 244, 244), fill=bg_color)
    # Inner shield polygon
    shield = [
        (128, 50),
        (194, 76),
        (188, 146),
        (128, 204),
        (68, 146),
        (62, 76),
    ]
    draw.polygon(shield, outline="#ffffff", width=10)
    # Center status accent dot / checkmark
    draw.line([(98, 128), (120, 150), (160, 104)], fill=accent, width=14, joint="curve")

    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path, format="ICO", sizes=[(s, s) for s in sizes])


def generate_icons() -> None:
    assets = Path(__file__).resolve().parent / "assets"
    create_shield_icon(assets / "agentshield.ico", bg_color="#111111", accent="#10b981")
    create_shield_icon(assets / "agentshield_paused.ico", bg_color="#111111", accent="#ef4444")


if __name__ == "__main__":
    generate_icons()
    print("Generated AgentShield desktop icons.")
