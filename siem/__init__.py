"""
Audit layer: turns a session log into security detections and an incident report.

Detections are Sigma-format YAML files in ``siem/rules/``, evaluated in-process by a small
matcher (``sigma_eval.py``), so no SIEM backend is needed. Each finding maps to the OWASP
Top 10 for Agentic Applications.
"""

from .correlate import Detection, analyze
from .parser import load_events, normalize
from .report import build_report

__all__ = ["analyze", "Detection", "load_events", "normalize", "build_report"]
