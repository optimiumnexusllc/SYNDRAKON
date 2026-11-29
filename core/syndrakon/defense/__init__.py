"""SYNDRAKON defensive (blue-team) subsystem.

Tier 1 — SIEM, incident response, threat intel, phishing.
Tier 2 — vulnerability management, detection-as-code (Sigma), hunting, malware triage.
Tier 3 — purple-team loop: attack → ATT&CK → detection → validation → coverage.
"""
from .attack_mapping import technique_for_finding, techniques_from_graph  # noqa: F401
from .cti import (  # noqa: F401
                  StixBundle,
                  extract_from_report,
                  prioritize,
                  pyramid_of_pain,
                  to_stix,
)
from .detections import (  # noqa: F401
                  detection_to_sigma,
                  dump_sigma_yaml,
                  load_sigma_yaml,
                  sigma_to_detection,
)
from .email_auth import EmailAuthReport, analyze_headers, recipients  # noqa: F401
from .emulation import (  # noqa: F401
                  AbilityStep,
                  CalderaEmulator,
                  EmulationPlan,
                  builtin_plan,
                  detect_c2,
                  run_caldera,
)
from .forensics import (  # noqa: F401
                  ArtifactFlag,
                  HashSet,
                  TimelineEntry,
                  build_timeline,
                  triage_files,
)
from .hunt import HUNT_LIBRARY, Hunt, HuntResult, run_hunt  # noqa: F401
from .hunting import (  # noqa: F401
                  analyze_auth_log,
                  analyze_beacons,
                  hunt_at_scale,
                  hunt_empire,
                  hunt_execution,
                  hunt_linux,
                  hunt_sigma,
                  hunt_windows,
)
from .incident import IncidentResponse  # noqa: F401
from .malware import (  # noqa: F401
                  TriageReport,
                  analyze,
                  analyze_office,
                  analyze_pdf,
                  analyze_pe,
                  analyze_powershell,
                  analyze_processes,
                  analyze_shellcode,
                  triage,
                  yargen,
)
from .models import IOC, Alert, Detection, Event, IncidentCase, IOCType, Phase  # noqa: F401
from .phishing import PhishingReport, analyze_email  # noqa: F401
from .purple import CoverageReport, PurpleLoop  # noqa: F401
from .siem import BUILTIN_DETECTIONS, DetectionEngine, EventStore  # noqa: F401
from .siem_apps import HuntingApp, SearchApp  # noqa: F401
from .threatintel import ThreatIntel  # noqa: F401
from .vulnmgmt import VulnerabilityManager, VulnItem, VulnState  # noqa: F401
