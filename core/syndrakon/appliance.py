"""
syndrakon.appliance
===================

Turn the host into a branded SYNDRAKON appliance. This module *generates* the
system-branding artifacts from the white-label :class:`~syndrakon.branding.Brand`
— login banner (MOTD / issue), a Plymouth boot-splash theme, and GRUB settings —
as pure strings/files, so they are unit-testable.

**Installing** these touches the boot path (Plymouth, initramfs, GRUB). That is
done by deploy/appliance/apply-branding.sh, which backs up every file, is
idempotent, defaults to dry-run, and can revert. This module never writes to the
system itself.
"""
from __future__ import annotations

from .branding import Brand, load_brand

RESET = "\033[0m"


def _rgb(hexstr: str) -> tuple[int, int, int]:
    h = hexstr.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _fg(hexstr: str, text: str) -> str:
    r, g, b = _rgb(hexstr)
    return f"\033[38;2;{r};{g};{b}m{text}{RESET}"


# --- login banners ---------------------------------------------------------
def motd(brand: Brand | None = None) -> str:
    b = brand or load_brand()
    c = b.colors
    name = b.product_name.upper()
    bar = "═" * (max(len(name), len(b.tagline)) + 6)
    lines = [
        _fg(c["cyan"], f"╔{bar}╗"),
        _fg(c["violet"], f"║   {name}") + " " * (len(bar) - len(name) - 3) + _fg(c["violet"], "║"),
        _fg(c["magenta"], f"║   {b.tagline}") + " " * (len(bar) - len(b.tagline) - 3)
        + _fg(c["magenta"], "║"),
        _fg(c["cyan"], f"╚{bar}╝"),
        "",
        f"  {b.org} · usage autorisé uniquement.",
        "  Toute activité est tracée (journal d'audit inviolable).",
        "",
    ]
    return "\n".join(lines) + "\n"


def issue(brand: Brand | None = None) -> str:
    b = brand or load_brand()
    return (_fg(b.colors["violet"], b.product_name) + f" — {b.tagline}\n"
            + "Appliance de sécurité · accès réservé\n\n")


def bashrc_snippet(brand: Brand | None = None) -> str:
    """Optional shell prompt + banner, sourced from /etc/profile.d/."""
    b = brand or load_brand()
    short = b.short_name.lower()
    return (f'# {b.product_name} shell branding\n'
            f'export SYNDRAKON_APPLIANCE="{b.product_name}"\n'
            f'PS1="\\[\\033[38;2;139;92;246m\\]{short}\\[\\033[0m\\]:\\w\\$ "\n'
            f'[ -r /etc/motd ] && cat /etc/motd\n')


# --- Plymouth boot splash --------------------------------------------------
def plymouth_theme(brand: Brand | None = None) -> dict[str, str]:
    b = brand or load_brand()
    r, g, bl = _rgb(b.colors["obsidian"])
    cr, cg, cb = _rgb(b.colors["violet"])
    slug = b.short_name.lower().replace(" ", "-")
    config = (f"[Plymouth Theme]\nName={b.product_name}\n"
              f"Description={b.tagline}\nModuleName=script\n\n"
              f"[script]\nImageDir=/usr/share/plymouth/themes/{slug}\n"
              f"ScriptFile=/usr/share/plymouth/themes/{slug}/{slug}.script\n")
    script = f"""// {b.product_name} boot splash (generated)
Window.SetBackgroundTopColor({r/255:.3f}, {g/255:.3f}, {bl/255:.3f});
Window.SetBackgroundBottomColor({r/510:.3f}, {g/510:.3f}, {bl/510:.3f});

logo.image = Image("logo.png");
logo.sprite = Sprite(logo.image);
logo.sprite.SetX(Window.GetWidth()  / 2 - logo.image.GetWidth()  / 2);
logo.sprite.SetY(Window.GetHeight() / 2 - logo.image.GetHeight() / 2 - 30);

title = Image.Text("{b.product_name}", {cr/255:.3f}, {cg/255:.3f}, {cb/255:.3f}, 1, "Sans 18");
title.sprite = Sprite(title);
title.sprite.SetX(Window.GetWidth() / 2 - title.GetWidth() / 2);
title.sprite.SetY(Window.GetHeight() / 2 + logo.image.GetHeight() / 2);

fun progress_cb(duration, progress) {{
  // minimal progress; operators can extend
}}
Plymouth.SetBootProgressFunction(progress_cb);
"""
    return {f"{slug}.plymouth": config, f"{slug}.script": script, "_slug": slug}


# --- GRUB ------------------------------------------------------------------
# Console colours are a fixed named palette; map plasma to the closest names.
_GRUB_NORMAL = "light-cyan/black"
_GRUB_HIGHLIGHT = "light-magenta/black"


def grub_defaults(brand: Brand | None = None) -> dict[str, str]:
    b = brand or load_brand()
    return {
        "GRUB_DISTRIBUTOR": f'"{b.product_name}"',
        "GRUB_TIMEOUT_STYLE": "menu",
        "GRUB_TIMEOUT": "5",
        "GRUB_GFXMODE": "auto",
        "GRUB_COLOR_NORMAL": f'"{_GRUB_NORMAL}"',
        "GRUB_COLOR_HIGHLIGHT": f'"{_GRUB_HIGHLIGHT}"',
    }


def grub_theme(brand: Brand | None = None) -> dict[str, str]:
    b = brand or load_brand()
    c = b.colors
    theme = f"""# {b.product_name} GRUB theme (generated)
title-text: "{b.product_name} — {b.tagline}"
title-color: "{c['violet']}"
desktop-color: "{c['obsidian']}"
terminal-font: "Unifont Regular 16"

+ boot_menu {{
  left = 25%
  width = 50%
  top = 35%
  height = 40%
  item_color = "{c['mist']}"
  selected_item_color = "{c['cyan']}"
  item_height = 28
  item_spacing = 6
}}

+ label {{
  top = 88%
  left = 0
  width = 100%
  align = "center"
  color = "{c['fog']}"
  text = "{b.org} · usage autorisé"
}}
"""
    return {"theme.txt": theme}
