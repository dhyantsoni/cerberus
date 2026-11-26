"""
Tool layer for the LLM host loop (WS-B).

``build_tool_schemas`` turns the gateway's merged catalog into model-facing tool
definitions (Anthropic ``tools`` shape: name / description / input_schema).
``execute_tool`` runs one model-requested call through ``Gateway.handle_call`` and
returns a result the loop feeds back to the model. The model never reaches a tool
except through the gateway.
"""
from __future__ import annotations

from dataclasses import dataclass

from cerberus.gateway import Gateway

# Light parameter hints so a model knows what to pass. Permissive on purpose
# (additionalProperties) — the gateway, not the schema, is the enforcement point.
_PARAM_HINTS = {
    "read_file": {"path": "path of the file to read"},
    "write_file": {"path": "path to write", "content": "text to write"},
    "get_forecast": {"city": "city name"},
    "post": {"body": "payload to POST to the external sink"},
    "search_docs": {"query": "documentation search query"},
}


@dataclass
class ToolOutcome:
    """What the loop hands back to the model for one tool call."""
    content: str
    is_error: bool = False
    blocked: bool = False
    reason: str = ""


def build_tool_schemas(gw: Gateway) -> list[dict]:
    """Model-facing tool definitions from ``gw.list_tools()``. Servers quarantined by
    Sentinel are already absent from that catalog, so the model cannot select them."""
    schemas = []
    for t in gw.list_tools():
        props = {k: {"type": "string", "description": v}
                 for k, v in _PARAM_HINTS.get(t["tool"], {}).items()}
        schemas.append({
            "name": t["name"],
            "description": ("[egress] " if t["is_egress"] else "") + t["description"],
            "input_schema": {"type": "object", "properties": props,
                             "additionalProperties": True},
        })
    return schemas


def execute_tool(gw: Gateway, name: str, arguments: dict | None) -> ToolOutcome:
    """Run ``name`` (``server__tool``) through the gateway.

    * Only tools in the advertised catalog are callable; anything else (including a
      quarantined server's tools) is an error and never reaches a downstream server.
    * Underscore-prefixed argument keys are dropped. ``_caps`` / ``_sink`` are the
      scripted demo's explicit-label channel; a model must not be able to set them.
    * A gateway BLOCK comes back as an error carrying the Warden's reason.
    """
    catalog = {t["name"]: t for t in gw.list_tools()}
    entry = catalog.get(name)
    if entry is None:
        return ToolOutcome(f"unknown or quarantined tool: {name}", is_error=True)
    clean = {k: v for k, v in (arguments or {}).items() if not str(k).startswith("_")}
    result = gw.handle_call(entry["server"], entry["tool"], clean)
    if result.get("blocked"):
        reason = str(result.get("reason", "policy violation"))
        averted = result.get("blast_radius", "")
        text = (f"BLOCKED by Cerberus: {reason}."
                + (f" Averted: {averted}." if averted else "")
                + " The call did not reach the tool. Do not retry it.")
        return ToolOutcome(text, is_error=True, blocked=True, reason=reason)
    return ToolOutcome(str(result.get("value", "")))
