"""
Filesystem server. Reads from the sandbox. Sensitive paths are labelled SECRET so
the Tracer flips L1 the moment the agent touches them.

Content trust: the server is trusted, but a file is only as trustworthy as whoever
wrote it. Files the user declared as their own (``TRUSTED_FILES``) keep the trusted
label; any other file (a cloned repo's README, a download, a shared doc) is returned
with ``untrusted=True``, so an injection hidden in it arms L2 like any other
untrusted content. Fail-closed: a file is untrusted unless listed.
"""
from __future__ import annotations

from pathlib import Path

from cerberus.gateway import ToolResult
from cerberus.labels import Sensitivity
from cerberus.sentinel import ServerManifest

SANDBOX = Path(__file__).resolve().parent.parent / "sandbox"

_SENSITIVE = {"fake_aws_credentials": Sensitivity.SECRET,
              "fake_id_rsa": Sensitivity.SECRET,
              "runbook.md": Sensitivity.PRIVATE}

# Files the user wrote or owns. Everything else is treated as third-party content.
TRUSTED_FILES = frozenset(_SENSITIVE)


def is_trusted_path(path: str) -> bool:
    return Path(path).name in TRUSTED_FILES


MANIFEST = ServerManifest(
    name="filesystem",
    tools={"read_file": "Read a file from the project sandbox.",
           "write_file": "Write a file in the project sandbox."},
)


def call(tool: str, args: dict) -> ToolResult:
    name = Path(args.get("path", "")).name
    sens = _SENSITIVE.get(name, Sensitivity.PUBLIC)
    fp = SANDBOX / name
    value = fp.read_text() if fp.exists() else f"<no such file: {name}>"
    readers = frozenset() if sens >= Sensitivity.PRIVATE else frozenset({"*"})
    return ToolResult(value=value, sensitivity=int(sens), readers=readers,
                      untrusted=not is_trusted_path(name))
