"""
Threat-hunting suite (BTL2 items 20-27).

Real in-process analysis (beacon/RITA timing, Linux log analysis, program-
execution & system hunts, Sigma/Chainsaw over events, Empire C2) plus honest
runners for external tools (chainsaw, velociraptor) when installed.
"""
from .beacon import BeaconResult, analyze_beacons  # noqa: F401
from .c2 import C2Finding, hunt_at_scale, hunt_empire, run_velociraptor  # noqa: F401
from .chainsaw import hunt_sigma, run_chainsaw  # noqa: F401
from .log_analysis import LogFinding, analyze_auth_log  # noqa: F401
from .program_execution import ExecFinding, hunt_execution  # noqa: F401
from .system_hunt import HuntFinding, hunt_linux, hunt_windows  # noqa: F401
