"""Moteurs de référence locaux (contrats documentés) pour exécuter SYNDRAKON de
bout en bout sans déployer les frameworks tiers. Les vrais moteurs se branchent
via les sous-modules `vendor/` et les URL de configuration (voir docs/INTEGRATION.md)."""
from .reference import (  # noqa: F401
    ENGINE_PORTS,
    provision_local_engines,
    serve_background,
    serve_forever,
)
