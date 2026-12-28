"""Map Sigma rule tags to the OWASP Top-10 for Agentic Applications (2026).

https://genai.owasp.org/ai-security-initiative/top-10-for-agentic-applications/
"""
from __future__ import annotations

from typing import Dict

OWASP_AGENTIC: Dict[str, str] = {
    "asi01": "ASI01: Agent Goal Hijack",
    "asi02": "ASI02: Tool Misuse and Exploitation",
    "asi03": "ASI03: Identity and Privilege Abuse",
    "asi04": "ASI04: Agentic Supply Chain Vulnerabilities",
    "asi05": "ASI05: Unexpected Code Execution",
    "asi06": "ASI06: Memory and Context Poisoning",
    "asi07": "ASI07: Insecure Inter-Agent Communication",
    "asi08": "ASI08: Cascading Failures",
    "asi09": "ASI09: Human-Agent Trust Exploitation",
    "asi10": "ASI10: Rogue Agents",
}


def owasp_for(rule: dict) -> str:
    for tag in rule.get("tags", []) or []:
        if str(tag).startswith("owasp."):
            key = str(tag).split(".", 1)[1].lower()
            return OWASP_AGENTIC.get(key, key.upper())
    return "-"
