"""
syndrakon.branding
==================

White-label module. One config file (``config/branding.yaml``) rebrands the
entire product — name, tagline, organisation, colours, logo and favicon — and
drives the console (via ``/api/branding`` and ``/branding.css``) and the HTML
reports. Defaults are the SYNDRAKON identity, so with no config nothing changes.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

DEFAULT_COLORS = {
    "obsidian": "#080A0F", "abyss": "#0E121B", "carbon": "#141A26",
    "slate": "#1C2433", "steel": "#2A3446", "fog": "#8A97AD",
    "mist": "#B9C3D6", "pearl": "#EAF0FA",
    "cyan": "#22D3EE", "violet": "#8B5CF6", "magenta": "#EC4899",
    "critical": "#FF3B5C", "high": "#FF8A3D", "medium": "#F5C542",
    "low": "#35D8A6", "info": "#22D3EE",
}


@dataclass
class Brand:
    product_name: str = "SYNDRAKON"
    short_name: str = ""          # defaults to product_name (see __post_init__)
    tagline: str = "Unified Autonomous Offensive Intelligence"
    org: str = "OPTIMIUM NEXUS LLC"
    colors: dict = field(default_factory=lambda: dict(DEFAULT_COLORS))
    logo: str = "/brand/syndrakon-logo.svg"
    favicon: str = "/brand/favicon.svg"
    mark: str = "/brand/syndrakon-mark.svg"

    def __post_init__(self):
        if not self.short_name:
            self.short_name = self.product_name

    # --- outputs -----------------------------------------------------------
    @property
    def plasma(self) -> str:
        c = self.colors
        return f"linear-gradient(135deg,{c['cyan']} 0%,{c['violet']} 52%,{c['magenta']} 100%)"

    def to_css(self) -> str:
        lines = [":root{"]
        for k, v in self.colors.items():
            lines.append(f"  --sdk-{k}:{v};")
        lines.append(f"  --sdk-plasma:{self.plasma};")
        lines.append("}")
        return "\n".join(lines)

    def to_json(self) -> dict:
        return {
            "product_name": self.product_name, "short_name": self.short_name,
            "tagline": self.tagline, "org": self.org, "colors": self.colors,
            "plasma": self.plasma, "logo": self.logo, "favicon": self.favicon,
            "mark": self.mark,
        }


def load_brand(path: str | os.PathLike | None = None) -> Brand:
    p = Path(path or os.environ.get("SYNDRAKON_BRANDING", "config/branding.yaml"))
    if not p.exists():
        return Brand()
    data = yaml.safe_load(p.read_text()) or {}
    colors = dict(DEFAULT_COLORS)
    colors.update(data.get("colors", {}))
    return Brand(
        product_name=data.get("product_name", "SYNDRAKON"),
        short_name=data.get("short_name", data.get("product_name", "SYNDRAKON")),
        tagline=data.get("tagline", "Unified Autonomous Offensive Intelligence"),
        org=data.get("org", "OPTIMIUM NEXUS LLC"),
        colors=colors,
        logo=data.get("logo", "/brand/syndrakon-logo.svg"),
        favicon=data.get("favicon", "/brand/favicon.svg"),
        mark=data.get("mark", "/brand/syndrakon-mark.svg"),
    )
