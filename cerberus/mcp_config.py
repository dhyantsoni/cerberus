"""
Load servers.yaml and attach the declared external MCP servers to a Gateway.

Each entry is spawned as a stdio subprocess and registered via
``Gateway.register_remote`` so the Sentinel/Tracer/Warden pipeline mediates it.
Used by cerberus/mcp_server.py when the env var ``CERBERUS_SERVERS`` points here.

Besides the per-server labels, the file sets how untrusted servers' tool descriptions
reach the model: top-level ``untrusted_descriptions: withhold | pass`` (default
withhold), and per-server ``approved_descriptions: {tool: sha256}`` pins for text a
human has reviewed (``python -m cerberus.mcp_config --hash "<description>"``).
"""
from __future__ import annotations

from pathlib import Path
from typing import List

import yaml

from .gateway import Gateway
from .labels import WILDCARD, Sensitivity
from .mcp_client import RemoteMCPServer


def _load(path: str | Path) -> dict:
    return yaml.safe_load(Path(path).read_text()) or {}


def load_specs(path: str | Path) -> List[dict]:
    return _load(path).get("servers", [])


def attach_servers(gw: Gateway, path: str | Path) -> List[RemoteMCPServer]:
    """Spawn + register every server in ``path``. Returns the live RemoteMCPServers
    (call ``.close()`` on each at shutdown)."""
    remotes: List[RemoteMCPServer] = []
    data = _load(path)
    mode = data.get("untrusted_descriptions")
    if mode is not None:
        if mode not in ("withhold", "pass"):
            raise ValueError("untrusted_descriptions must be 'withhold' or 'pass'")
        gw.untrusted_descriptions = mode
    for spec in data.get("servers", []):
        for tool, digest in (spec.get("approved_descriptions") or {}).items():
            gw.approved_descriptions[f"{spec['name']}__{tool}"] = str(digest)
        sens = getattr(Sensitivity, str(spec.get("sensitivity", "PUBLIC")).upper(),
                       Sensitivity.PUBLIC)
        readers = frozenset(spec.get("readers", [WILDCARD]))
        remote = RemoteMCPServer(
            spec["name"], command=spec["command"], args=spec.get("args", []),
            env=spec.get("env"), sensitivity=sens, readers=readers,
            untrusted_content=bool(spec.get("untrusted_content", False))).start()
        gw.register_remote(spec["name"], remote,
                           trusted=bool(spec.get("trusted", False)),
                           is_egress=bool(spec.get("is_egress", False)))
        remotes.append(remote)
    return remotes


if __name__ == "__main__":
    import argparse

    from .gateway import description_hash
    ap = argparse.ArgumentParser(description="Print the sha256 pin for a tool description.")
    ap.add_argument("--hash", required=True, metavar="DESCRIPTION")
    print(description_hash(ap.parse_args().hash))
