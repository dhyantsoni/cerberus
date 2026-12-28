"""Build a markdown incident report from a Cerberus session log.

The sections follow the usual incident-response order (summary, identification, timeline,
containment, integrity, recommendations). The receipt chain is the integrity evidence.
"""
from __future__ import annotations

from typing import List

from .correlate import Detection


def _head_hash(events: List[dict]) -> str:
    for e in reversed(events):
        if e.get("kind") == "verdict":
            return e["data"].get("this_hash", "") or ""
    return ""


def _count(events: List[dict], *decisions: str) -> int:
    return sum(1 for e in events if e.get("kind") == "verdict"
               and e["data"].get("decision") in decisions)


def _timeline(events: List[dict]) -> str:
    if not events:
        return "| - | - | no events |"
    t0 = events[0].get("ts", 0)
    rows = []
    for e in events:
        d = e.get("data", {}) or {}
        kind = e.get("kind")
        rel = e.get("ts", 0) - t0
        if kind == "tool_call":
            desc = f"tool call to `{d.get('server')}.{d.get('tool')}`"
        elif kind == "value":
            tag = "UNTRUSTED" if d.get("value_kind") == "untrusted" else "tool"
            desc = f"value labelled **{tag}** (sensitivity={d.get('sensitivity')})"
        elif kind == "sentinel":
            desc = f"Sentinel **{d.get('severity')} {d.get('code')}** on `{d.get('server')}`"
        elif kind == "trifecta":
            desc = "**lethal trifecta** assembled (L1, L2, and L3)"
        elif kind == "verdict":
            desc = f"verdict **{d.get('decision')}**: {d.get('reason', '')}"
        elif kind == "confirm_request":
            desc = "human approval requested (CONFIRM)"
        else:
            desc = kind
        rows.append(f"| +{rel:6.2f}s | `{kind}` | {desc} |")
    return "\n".join(rows)


def build_report(events: List[dict], detections: List[Detection],
                 intact: bool, n_receipts: int) -> str:
    blocked = _count(events, "BLOCK", "QUARANTINE")
    allowed = _count(events, "ALLOW", "REDACT", "CONFIRM")
    top = detections[0].level.upper() if detections else "NONE"
    det_rows = "\n".join(
        f"| {d.level.upper()} | {d.title} | {d.owasp} | {d.count} |" for d in detections
    ) or "| - | no detections | - | 0 |"

    return f"""# Cerberus Security Incident Report

Generated from a hash-chained `session.jsonl`.

## 1. Summary

- **Events analyzed:** {len(events)}
- **Detections:** {len(detections)} (highest severity: {top})
- **Tool calls blocked:** {blocked}
- **Tool calls not blocked:** {allowed}
- **Receipt chain:** {"INTACT" if intact else "TAMPERED"} ({n_receipts} receipts)

## 2. Identification

Detections, mapped to the OWASP Top 10 for Agentic Applications.

| Severity | Detection | OWASP | Hits |
|----------|-----------|-------|------|
{det_rows}

## 3. Timeline

| Time | Event | Description |
|------|-------|-------------|
{_timeline(events)}

## 4. Containment

A blocked call is refused before it reaches the downstream tool, so it needs no cleanup.
Calls that were not blocked did reach their tool. Review them in the timeline above.

## 5. Integrity

- chain: **{"INTACT" if intact else "BROKEN"}**
- receipts: **{n_receipts}**
- chain head: `{_head_hash(events) or "none"}`

The chain is hashed, not signed. It shows edits, reordering, and removals from the middle
of the log. Store the chain head outside this log to also detect a truncated or fully
rewritten log:

    cerberus-verify session.jsonl --expect-head <head>

## 6. Recommendations

- Keep `trifecta_mode: BLOCK` for high-risk sinks. Use `CONFIRM` only where a person can
  judge the request.
- Remove quarantined servers from the deployment. Investigate the source of any
  POISONED_DESC or RUG_PULL finding.
- Keep `session.jsonl` for as long as your record-keeping rules require.
"""
