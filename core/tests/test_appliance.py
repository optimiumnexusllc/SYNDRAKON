"""Appliance branding generation (shell/splash/GRUB) from the white-label brand."""
from syndrakon import appliance as ap
from syndrakon.branding import Brand


def test_motd_and_issue_carry_brand():
    b = Brand(product_name="ACME RedShield", tagline="Autonomous Validation",
              org="ACME Security")
    motd = ap.motd(b)
    assert "ACME REDSHIELD" in motd and "Autonomous Validation" in motd
    assert "usage autorisé" in motd
    assert "ACME RedShield" in ap.issue(b)


def test_plymouth_theme_files_and_colors():
    b = Brand(product_name="ACME RedShield")
    t = ap.plymouth_theme(b)
    slug = t.pop("_slug")
    assert slug == "acme-redshield"
    assert f"{slug}.plymouth" in t and f"{slug}.script" in t
    assert "ACME RedShield" in t[f"{slug}.plymouth"]
    assert "Window.SetBackgroundTopColor" in t[f"{slug}.script"]


def test_grub_defaults_and_theme():
    b = Brand(product_name="ACME RedShield")
    d = ap.grub_defaults(b)
    assert d["GRUB_DISTRIBUTOR"] == '"ACME RedShield"'
    assert "GRUB_COLOR_NORMAL" in d and "GRUB_COLOR_HIGHLIGHT" in d
    theme = ap.grub_theme(b)["theme.txt"]
    assert "ACME RedShield" in theme and b.colors["violet"] in theme


def test_bashrc_snippet():
    snip = ap.bashrc_snippet(Brand(product_name="ACME RedShield", short_name="RedShield"))
    assert "SYNDRAKON_APPLIANCE" in snip and "redshield" in snip.lower()
