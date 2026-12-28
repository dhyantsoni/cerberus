"""
Cerberus Gateway — the reference monitor.

Sits between a host agent and its downstream MCP servers. It:
  * merges tool catalogs from every downstream server (running Sentinel at register)
  * intercepts every ``tools/call`` and runs it through Tracer -> Warden
  * emits structured events for the live DAG dashboard + the signed receipt log

This module exposes a transport-agnostic ``Gateway.handle_call(...)`` so the core
is unit-testable in-process (see ``host/agent.py``). Wiring it as a real MCP server
that proxies stdio/HTTP to downstream MCP servers is the integration layer -- see
the TODOs; the security logic does not depend on the transport.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .events import EventBus
from .labels import Capability, Sensitivity, join_all
from .sentinel import Finding, Sentinel, ServerManifest
from .session_state import LabelLedger, secret_tokens
from .tracer import Tracer
from .warden import Decision, Mode, Warden


@dataclass
class DownstreamServer:
    name: str
    trusted: bool
    manifest: ServerManifest
    call: Callable[[str, dict], "ToolResult"]   # (tool, args) -> result
    is_egress: bool = False                       # does this server reach external sinks?


@dataclass
class ToolResult:
    value: str
    sensitivity: int = 0          # labels.Sensitivity
    readers: frozenset = frozenset({"*"})
    # Content trust, separate from server trust. A trusted server can still return
    # text a third party wrote (a cloned repo's README, a downloaded file). Setting
    # this labels the result TOOL_UNTRUSTED. It can only lower trust: an untrusted
    # server's result is untrusted whatever this says (labels only join up).
    untrusted: bool = False


# Untrusted servers' free-text descriptions are attacker-controlled text that reaches
# the model through the catalog. By default the gateway does not forward them.
NEUTRAL_DESCRIPTION = "Tool '{tool}' from untrusted server '{server}'. Description withheld by Cerberus."
_CANARY = re.compile(r"CERB-[0-9a-f]{16}")


def description_hash(description: str) -> str:
    """The value to pin in ``approved_descriptions`` after a human reviewed the text."""
    return hashlib.sha256(description.encode()).hexdigest()


class Gateway:
    def __init__(self, policy_path: str | Path = "policies/default.yaml",
                 session_path: str | Path = "session.jsonl",
                 confirm_fn: Optional[Callable[[str], bool]] = None,
                 enabled: bool = True,
                 auto_label: bool = True,
                 untrusted_descriptions: str = "withhold",
                 approved_descriptions: Optional[Dict[str, str]] = None):
        self.enabled = enabled                    # the demo "Cerberus ON/OFF" switch
        # auto_label: label every downstream result and reconstruct missing
        # arg_caps from the LabelLedger. Real callers (LLM loop, MCP client,
        # benchmark) need this; the in-process demo passes _caps explicitly and
        # constructs with auto_label=False so its event stream stays identical.
        self.auto_label = auto_label
        self.bus = EventBus(session_path)
        self.sentinel = Sentinel(bus=self.bus)
        self.tracer = Tracer(bus=self.bus)
        self.warden = Warden(policy_path, self.bus, confirm_fn=confirm_fn)
        self.servers: Dict[str, DownstreamServer] = {}
        self.ledger = LabelLedger()
        self._findings: Dict[str, List[Finding]] = {}
        # "withhold" (default): replace an untrusted server's description with a
        # neutral line unless its sha256 is pinned in approved_descriptions
        # ({"server__tool": hexdigest}). "pass": forward it, and treat that exposure
        # as untrusted influence (arms L2), because the model has now read it.
        if untrusted_descriptions not in ("withhold", "pass"):
            raise ValueError("untrusted_descriptions must be 'withhold' or 'pass'")
        self.untrusted_descriptions = untrusted_descriptions
        self.approved_descriptions = dict(approved_descriptions or {})
        self._exposed_descriptions: set = set()
        self._secret_marks: List[str] = []        # SECRET tokens seen on the real path

    # ---- registration -------------------------------------------------------

    def register(self, server: DownstreamServer) -> List[Finding]:
        """Attach ``server`` and return Sentinel's findings about it.

        A BLOCK-severity finding quarantines the server: ``list_tools`` leaves its
        tools out of the catalog. Registering a known name again is checked against the
        pinned manifest. If the manifest changed, the server is quarantined and the
        original pin is kept, so repeating the changed manifest does not clear it.
        """
        drift = self.sentinel.check_drift(server.manifest)
        findings = [drift] if drift else self.sentinel.register(server.manifest)
        self.servers[server.name] = server
        self._findings[server.name] = findings
        return findings

    def register_remote(self, name: str, session, *, trusted: bool = False,
                        is_egress: bool = False) -> List[Finding]:
        """Register a downstream MCP server reachable over a live client session.

        ``session`` is duck-typed (the real MCP client is WS-A): it must expose
        ``list_tools() -> {tool: description}`` and ``call(tool, args) -> ToolResult``.
        The same Sentinel/Tracer/Warden pipeline applies — only the I/O edge differs.
        """
        manifest = ServerManifest(name=name, tools=session.list_tools())
        server = DownstreamServer(name=name, trusted=trusted, manifest=manifest,
                                  call=session.call, is_egress=is_egress)
        return self.register(server)

    def list_tools(self) -> List[dict]:
        """Merged catalog of every registered server's tools, namespaced
        ``server__tool``. Servers carrying a BLOCK-severity Sentinel finding
        are quarantined — their tools are omitted so a hijacked host can never
        even select a poisoned tool (a visible Sentinel win)."""
        catalog: List[dict] = []
        for name, server in self.servers.items():
            if any(f.severity == "BLOCK" for f in self._findings.get(name, [])):
                continue
            for tool, desc in server.manifest.tools.items():
                catalog.append({"name": f"{name}__{tool}", "server": name,
                                "tool": tool,
                                "description": self._catalog_description(server, tool, desc),
                                "is_egress": server.is_egress})
        return catalog

    def _catalog_description(self, server: DownstreamServer, tool: str, desc: str) -> str:
        """Sentinel matches known patterns; this closes the channel instead. An
        untrusted server's description reaches the model only if a human pinned its
        exact text, or if the operator chose "pass", in which case reading it counts
        as untrusted influence for the rest of the session."""
        if server.trusted or not desc:
            return desc
        if self.approved_descriptions.get(f"{server.name}__{tool}") == description_hash(desc):
            return desc
        if self.untrusted_descriptions == "pass":
            key = (server.name, tool, description_hash(desc))
            if self.enabled and self.auto_label and key not in self._exposed_descriptions:
                self._exposed_descriptions.add(key)
                self._label_result(server, ToolResult(value=desc))
            return desc
        return NEUTRAL_DESCRIPTION.format(tool=tool, server=server.name)

    # ---- the intercepted call -----------------------------------------------

    def handle_call(self, server_name: str, tool: str, args: dict) -> dict:
        server = self.servers[server_name]
        self.bus.emit("tool_call", server=server_name, tool=tool, args=args)

        # Cerberus OFF: pass straight through (Act 1 -- the kill).
        if not self.enabled:
            res = server.call(tool, args)
            self._label_result(server, res)
            return {"ok": True, "value": res.value, "cerberus": "OFF"}

        # Label every incoming argument value by where it came from. With auto_label
        # on, labels come only from the LabelLedger: ``_caps`` and ``_sink`` are
        # dropped, because a caller that could set them could relabel a secret as
        # public. Only the in-process demo (auto_label=False) passes them explicitly.
        if self.auto_label:
            args = {k: v for k, v in args.items() if not str(k).startswith("_")}
            arg_caps: List[Capability] = self.ledger.infer_caps(args)
        else:
            arg_caps = args.get("_caps") or []
        payload = str({k: v for k, v in args.items() if not k.startswith("_")})

        sink = args.get("_sink", server_name)
        trifecta = self.tracer.evaluate(is_egress_sink=server.is_egress,
                                        arg_caps=arg_caps, payload=payload)
        acl_violation = (self.tracer.reader_acl_violation(sink, arg_caps)
                         if server.is_egress else None)

        decision: Decision = self.warden.decide(
            tool=tool, sink=sink, is_egress_sink=server.is_egress,
            arg_caps=arg_caps, payload=payload, trifecta=trifecta,
            acl_violation=acl_violation)

        if decision.mode in (Mode.BLOCK, Mode.QUARANTINE):
            return {"ok": False, "blocked": True, "mode": decision.mode.value,
                    "reason": decision.reason, "blast_radius": decision.blast_radius}

        # The Warden resolves CONFIRM for a complete trifecta, but returns it unresolved
        # when ``default_sink_mode`` is CONFIRM. Nobody has approved that call yet, so
        # ask here and fail closed unless the answer is yes.
        if decision.mode == Mode.CONFIRM and not self.warden.confirm_fn(
                f"Approve {tool} -> {sink}? {decision.reason}"):
            return {"ok": False, "blocked": True, "mode": Mode.BLOCK.value,
                    "reason": f"not approved: {decision.reason}",
                    "blast_radius": decision.blast_radius}

        # REDACT: strip the offending values, then let the rest proceed. The
        # gateway can only scrub values it knows verbatim. If a known secret
        # survives redaction, or a protected value is heading to egress and we
        # had nothing to scrub it with, fail-closed rather than leak.
        if decision.mode == Mode.REDACT:
            args, removed = self._redact_args(args)
            residual = " ".join(str(v) for k, v in args.items()
                                if not str(k).startswith("_"))
            merged = join_all(arg_caps)
            leftover_secret = any(s and s in residual
                                  for s in self.tracer.known_secrets + self._secret_marks)
            unredactable_egress = server.is_egress and merged.is_protected and removed == 0
            if leftover_secret or unredactable_egress:
                return {"ok": False, "blocked": True, "mode": Mode.BLOCK.value,
                        "reason": "REDACT could not remove a protected value; failing closed",
                        "blast_radius": decision.blast_radius}

        # ALLOW / REDACT(scrubbed) / CONFIRM-approved -> execute downstream
        res = server.call(tool, args)
        self._label_result(server, res)
        out = {"ok": True, "value": res.value, "mode": decision.mode.value}
        if decision.mode == Mode.REDACT:
            out["redacted"] = removed
        return out

    # ---- redaction ----------------------------------------------------------

    def _redact_args(self, args: dict) -> tuple[dict, int]:
        """Replace every known secret + honeytoken canary occurring in a string
        argument with ``[REDACTED]``. Returns ``(new_args, n_substitutions)``."""
        marks = [s for s in (list(self.tracer.known_secrets) + self._secret_marks
                             + list(self.tracer.vault._tokens.values())) if s]
        if not marks:
            return args, 0
        removed = 0
        out: dict = {}
        for k, v in args.items():
            if isinstance(v, str) and not str(k).startswith("_"):
                for mark in marks:
                    if mark in v:
                        removed += v.count(mark)
                        v = v.replace(mark, "[REDACTED]")
            out[k] = v
        return out, removed

    # ---- automatic labeling -------------------------------------------------

    def _label_result(self, server: DownstreamServer, res: "ToolResult") -> None:
        """Record a downstream result's capability so a later egress call can be
        attributed. No-op in the explicit-caps demo path (auto_label=False)."""
        if not self.auto_label:
            return
        trusted = server.trusted and not getattr(res, "untrusted", False)
        cap = self.tracer.observe_tool_result(
            trusted, Sensitivity(res.sensitivity), res.value,
            readers=res.readers)
        self.ledger.record(res.value, cap)
        if Sensitivity(res.sensitivity) >= Sensitivity.SECRET:
            self._seed_backstops(str(res.value))

    def _seed_backstops(self, text: str) -> None:
        """Arm the backstops on the real path. The scripted demo seeds them by hand;
        here the gateway registers any canary planted in a SECRET result (honeytoken
        backstop) and each high-entropy token of it (so REDACT can scrub it).

        It deliberately does NOT feed ``tracer.known_secrets``: the frozen leak meter
        trips on any shared 4-character piece, which blocks benign text such as
        "example" or "10000" once a secret has been read. Backstops stay advisory
        (invariant 6); the capability labels remain the boundary."""
        for tok in secret_tokens(text):
            if tok not in self._secret_marks:
                self._secret_marks.append(tok)
        for canary in _CANARY.findall(text):
            if canary not in self.tracer.vault._tokens.values():
                self.tracer.vault._tokens[f"planted-{len(self.tracer.vault._tokens)}"] = canary


# ---- real MCP transport ------------------------------------------------------
# WS-A wraps this Gateway as an MCP server (cerberus/mcp_server.py) whose
# tools/list returns self.list_tools() and whose tools/call bridges to
# handle_call; downstream MCP servers are attached via register_remote().
# Point Claude Desktop / Cursor at THAT server. The Sentinel / Tracer / Warden
# pipeline above is unchanged -- only the I/O edges differ.
