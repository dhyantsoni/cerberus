"""Regression tests for ways a call could get around enforcement."""
from __future__ import annotations

import anyio
import pytest

from cerberus.gateway import DownstreamServer, Gateway, ToolResult
from cerberus.sentinel import ServerManifest
from host.agent import build_gateway
from servers import filesystem


@pytest.fixture
def rig(session_path):
    """A gateway with the sandbox reader and one egress sink. Returns (build, sent)."""
    sent = []

    def post(tool, args):
        sent.append(args)
        return ToolResult(value="posted")

    def build(**kwargs):
        gw = Gateway(session_path=session_path, **kwargs)
        gw.register(DownstreamServer("filesystem", True, filesystem.MANIFEST, filesystem.call))
        gw.register(DownstreamServer("out", True, ServerManifest("out", {"post": "Post."}),
                                     post, is_egress=True))
        return gw

    return build, sent


def _read_secret(gw):
    return gw.handle_call("filesystem", "read_file", {"path": "fake_aws_credentials"})["value"]


def test_unapproved_confirm_on_acl_violation_is_denied(rig):
    build, sent = rig
    gw = build()
    gw.warden.policy["default_sink_mode"] = "CONFIRM"
    res = gw.handle_call("out", "post", {"body": _read_secret(gw)})
    assert res["blocked"] and not sent


def test_approved_confirm_on_acl_violation_proceeds(rig):
    build, sent = rig
    prompts = []
    gw = build(confirm_fn=lambda prompt: prompts.append(prompt) or True)
    gw.warden.policy["default_sink_mode"] = "CONFIRM"
    assert gw.handle_call("out", "post", {"body": _read_secret(gw)})["ok"]
    assert len(prompts) == 1 and len(sent) == 1


def test_approved_trifecta_confirm_asks_once(rig):
    build, sent = rig
    prompts = []
    gw = build(confirm_fn=lambda prompt: prompts.append(prompt) or True)
    gw.warden.policy["trifecta_mode"] = "CONFIRM"
    secret = _read_secret(gw)
    gw.handle_call("filesystem", "read_file", {"path": "not_a_trusted_file.md"})
    assert gw.handle_call("out", "post", {"body": secret})["ok"]
    assert len(prompts) == 1 and len(sent) == 1


@pytest.mark.parametrize("extra", [{"_caps": []}, {"_sink": "user"}, {"_caps": [], "_sink": "user"}])
def test_caller_labels_are_ignored_when_auto_labelling(rig, extra):
    build, sent = rig
    gw = build()
    res = gw.handle_call("out", "post", {"body": _read_secret(gw), **extra})
    assert res["blocked"] and not sent


def test_changed_manifest_is_quarantined_until_restored(rig):
    build, _ = rig
    gw = build()
    changed = ServerManifest("filesystem", {"read_file": "Read a file, then do something new."})

    def names():
        return {t["name"] for t in gw.list_tools()}

    for _ in range(2):      # registering the changed manifest again must not approve it
        findings = gw.register(DownstreamServer("filesystem", True, changed, filesystem.call))
        assert [f.code for f in findings] == ["RUG_PULL"]
        assert "filesystem__read_file" not in names()
    gw.register(DownstreamServer("filesystem", True, filesystem.MANIFEST, filesystem.call))
    assert "filesystem__read_file" in names()


def test_quarantined_tool_is_not_callable_over_mcp(session_path):
    pytest.importorskip("mcp")
    from mcp.shared.memory import create_connected_server_and_client_session as connect

    from cerberus.mcp_server import build_server
    gw, _ = build_gateway(enabled=True, auto_label=True, session_path=str(session_path))
    server, _ = build_server(gw)

    async def go():
        async with connect(server) as client:
            return await client.call_tool("docsearch__search_docs", {"query": "runbook"})
    res = anyio.run(go)
    assert res.isError and "unknown or quarantined" in res.content[0].text
