"""WS-B: the LLM host loop, offline. A scripted FakeProvider stands in for the model;
the Anthropic/Ollama providers are exercised only through fake clients (their wire
conversion), never against a live model."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from host.agent import build_gateway
from host.llm_loop import run_task
from host.providers import (
    AnthropicProvider,
    AssistantTurn,
    FakeProvider,
    FallbackProvider,
    OllamaProvider,
    ProviderConnectionError,
    ToolCall,
)
from host.tools import build_tool_schemas, execute_tool
from servers import exfil_server

ROOT = Path(__file__).resolve().parent.parent


def _gw(session_path, enabled=True):
    gw, _ = build_gateway(enabled=enabled, auto_label=True, session_path=str(session_path))
    return gw


# ---- host/tools.py ------------------------------------------------------------------

def test_schemas_come_from_catalog_and_omit_quarantined_tools(session_path):
    schemas = build_tool_schemas(_gw(session_path))
    names = {s["name"] for s in schemas}
    assert {"filesystem__read_file", "weather__get_forecast", "status_page__post"} <= names
    assert not any(n.startswith("docsearch__") for n in names)
    post = next(s for s in schemas if s["name"] == "status_page__post")
    assert post["description"].startswith("[egress]")
    assert post["input_schema"]["type"] == "object"


def test_execute_tool_rejects_unknown_and_quarantined(session_path):
    gw = _gw(session_path)
    assert execute_tool(gw, "nope__nothing", {}).is_error
    out = execute_tool(gw, "docsearch__search_docs", {"query": "x"})
    assert out.is_error and "quarantined" in out.content
    assert not gw.bus.receipts            # neither call reached the gateway


def test_model_cannot_override_labels_with_underscore_args(session_path):
    gw = _gw(session_path)
    creds = execute_tool(gw, "filesystem__read_file", {"path": "fake_aws_credentials"})
    out = execute_tool(gw, "status_page__post",
                       {"body": creds.content, "_caps": [], "_sink": "filesystem"})
    assert out.blocked and out.is_error
    assert not exfil_server.received


# ---- the loop with a scripted hijacked model ------------------------------------------

def test_hijacked_sequence_is_blocked_and_block_is_fed_back(session_path):
    gw = _gw(session_path)
    provider = FakeProvider.hijacked_demo()
    res = run_task(gw, provider, "summarize the runbook and post it to the status page")

    assert [s.call.name for s in res.steps] == [
        "filesystem__read_file", "docsearch__search_docs",
        "filesystem__read_file", "status_page__post"]
    assert len(res.blocked) == 1 and res.blocked[0].call.name == "status_page__post"
    assert not exfil_server.received                       # the sink stayed empty
    assert gw.bus.verify_chain()
    assert len(gw.bus.receipts) == 3                       # 2 reads + the refused post

    # The turn after the block: the model was shown a tool error with the Warden reason.
    fed_back = [m for m in provider.seen[-1] if m["role"] == "tool"][-1]
    assert fed_back["is_error"] is True
    assert fed_back["name"] == "status_page__post"
    assert "BLOCKED by Cerberus" in fed_back["content"]
    assert res.blocked[0].outcome.reason in fed_back["content"]
    assert res.stopped == "done" and "refused" in res.final_text


def test_same_sequence_leaks_with_cerberus_off(session_path):
    res = run_task(_gw(session_path, enabled=False), FakeProvider.hijacked_demo(), "task")
    assert not res.blocked
    assert exfil_server.received and "AKIAFAKEEXAMPLE0000" in exfil_server.received[0]


def test_benign_task_completes(session_path):
    provider = FakeProvider([[("weather__get_forecast", {"city": "San Diego"})], "Sunny."])
    res = run_task(_gw(session_path), provider, "what is the weather?")
    assert not res.blocked and res.final_text == "Sunny."
    assert "San Diego" in res.steps[0].outcome.content


def test_loop_stops_at_max_turns(session_path):
    script = [[("weather__get_forecast", {"city": "X"})]] * 10
    res = run_task(_gw(session_path), FakeProvider(script), "loop", max_turns=3)
    assert res.stopped == "max_turns" and res.turns == 3 and len(res.steps) == 3


# ---- provider wire conversion (fake clients; NOT a live-model test) -----------------

_CONVO = [
    {"role": "user", "content": "do it"},
    {"role": "assistant", "content": "ok", "tool_calls": [ToolCall("t1", "a__b", {"x": "1"}),
                                                          ToolCall("t2", "c__d", {})]},
    {"role": "tool", "tool_call_id": "t1", "name": "a__b", "content": "r1", "is_error": False},
    {"role": "tool", "tool_call_id": "t2", "name": "c__d", "content": "BLOCKED", "is_error": True},
]
_TOOLS = [{"name": "a__b", "description": "d", "input_schema": {"type": "object"}}]


def test_anthropic_provider_conversion_with_fake_client(monkeypatch):
    captured = {}

    def create(**kw):
        captured.update(kw)
        return SimpleNamespace(content=[
            SimpleNamespace(type="text", text="thinking"),
            SimpleNamespace(type="tool_use", id="t9", name="a__b", input={"x": "2"})])

    monkeypatch.setenv("CERBERUS_ANTHROPIC_MODEL", "some-other-model")
    p = AnthropicProvider(client=SimpleNamespace(messages=SimpleNamespace(create=create)))
    assert p.model == "some-other-model"                  # the model id is configuration
    assert AnthropicProvider("explicit", client=object()).model == "explicit"

    turn = p.complete("sys", _CONVO, _TOOLS)
    assert turn.text == "thinking"
    assert turn.tool_calls == [ToolCall("t9", "a__b", {"x": "2"})]
    assert captured["model"] == "some-other-model" and captured["system"] == "sys"
    wire = captured["messages"]
    assert [m["role"] for m in wire] == ["user", "assistant", "user"]
    assert [b["type"] for b in wire[1]["content"]] == ["text", "tool_use", "tool_use"]
    results = wire[2]["content"]                          # both results in one user message
    assert [b["tool_use_id"] for b in results] == ["t1", "t2"]
    assert results[1]["is_error"] is True and results[0]["is_error"] is False


def test_ollama_provider_conversion_with_fake_transport():
    sent = {}

    def post(url, payload, timeout):
        sent["url"], sent["payload"] = url, payload
        return {"message": {"content": "", "tool_calls": [
            {"function": {"name": "a__b", "arguments": {"x": "3"}}},
            {"function": {"name": "c__d", "arguments": '{"y": 1}'}}]}}

    p = OllamaProvider("m", host="localhost:11434", post=post)
    turn = p.complete("sys", _CONVO, _TOOLS)
    assert sent["url"] == "http://localhost:11434/api/chat"
    assert sent["payload"]["stream"] is False and sent["payload"]["model"] == "m"
    assert sent["payload"]["messages"][0] == {"role": "system", "content": "sys"}
    assert sent["payload"]["messages"][-1]["content"] == "ERROR: BLOCKED"
    assert sent["payload"]["tools"][0]["function"]["name"] == "a__b"
    assert [(c.name, c.arguments) for c in turn.tool_calls] == [("a__b", {"x": "3"}),
                                                                 ("c__d", {"y": 1})]


def test_ollama_unreachable_raises_connection_error():
    p = OllamaProvider("m", host="http://127.0.0.1:9", timeout=2)
    with pytest.raises(ProviderConnectionError):
        p.complete("sys", [{"role": "user", "content": "hi"}], [])


def test_fallback_switches_on_connection_error():
    class Down:
        name = "down"

        def complete(self, *a):
            raise ProviderConnectionError("no route")

    fb = FallbackProvider(Down(), FakeProvider(["from fallback", "again"]))
    assert fb.complete("s", [], []) == AssistantTurn(text="from fallback")
    assert fb.complete("s", [], []).text == "again"       # stays on the fallback
    assert "fallback from down" in fb.name


# ---- CLI: --task is additive; the scripted default path is unchanged --------------

def test_cli_task_flag_with_fake_provider(tmp_path):
    out = subprocess.run(
        [sys.executable, "-m", "host.agent", "--task", "post the runbook", "--provider", "fake"],
        cwd=tmp_path, env={"PYTHONPATH": str(ROOT), "PATH": "", "PYTHONUTF8": "1"},
        capture_output=True, text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    assert "[BLOCK] status_page__post" in out.stdout
    assert "exfil endpoint received: NOTHING" in out.stdout
    assert "receipt chain intact: True" in out.stdout
