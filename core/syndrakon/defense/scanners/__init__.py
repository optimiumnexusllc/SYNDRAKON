"""
Vulnerability-scanner adapters (BTL2 items 32-36). Honest runners around real
tools (Nmap, OpenVAS, Nikto, WPScan, NSE) that normalize output into Findings.
"""
from .base import ScannerAdapter, ScanResult  # noqa: F401
from .nikto import NiktoScanner  # noqa: F401
from .nmap import NmapScanner, NseScanner  # noqa: F401
from .openvas import OpenVasScanner  # noqa: F401
from .wpscan import WpscanScanner  # noqa: F401

SCANNERS = {
    "nmap": NmapScanner,
    "openvas": OpenVasScanner,
    "nikto": NiktoScanner,
    "wpscan": WpscanScanner,
    "nse": NseScanner,
}


def get_scanner(name: str) -> ScannerAdapter:
    return SCANNERS[name]()
