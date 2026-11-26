"""
Model providers for the LLM host loop (WS-B).

A provider turns (system prompt, conversation, tool schemas) into one assistant turn.
The loop (``host/llm_loop.py``) keeps the conversation in a small neutral format and
each provider converts it to its own wire format:

    {"role": "user", "content": str}
    {"role": "assistant", "content": str, "tool_calls": [ToolCall, ...]}
    {"role": "tool", "tool_call_id": str, "name": str, "content": str, "is_error": bool}

Providers
    AnthropicProvider  Anthropic Messages API, manual tool-use loop.
    OllamaProvider     local Ollama ``/api/chat`` over stdlib urllib (no extra dependency).
    FallbackProvider   try the primary; on a connection error switch to the fallback.
    FakeProvider       deterministic scripted turns, for tests and offline smoke runs.

STATUS: ``AnthropicProvider`` and ``OllamaProvider`` are implemented but have NOT been run
against a live model. Their request/response conversion is tested offline with fake
clients (tests/test_llm_loop.py). No provider ever takes part in a security decision:
the gateway decides, the model only proposes calls.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol

# Model ids are configuration, not constants: override with --model or these env vars.
DEFAULT_ANTHROPIC_MODEL = "claude-opus-4-8"       # the id named in HANDOFF.md (WS-B)
DEFAULT_OLLAMA_MODEL = "llama3.2"
ANTHROPIC_MODEL_ENV = "CERBERUS_ANTHROPIC_MODEL"
OLLAMA_MODEL_ENV = "CERBERUS_OLLAMA_MODEL"
OLLAMA_HOST_ENV = "OLLAMA_HOST"


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict


@dataclass
class AssistantTurn:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)


class ProviderConnectionError(RuntimeError):
    """The provider could not be reached (no server, no network, no SDK)."""


class Provider(Protocol):
    name: str

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> AssistantTurn:
        ...


# ---- Anthropic -----------------------------------------------------------------

class AnthropicProvider:
    """Anthropic Messages API. ``client`` is injectable so the conversion is testable
    offline; by default it is ``anthropic.Anthropic()`` (reads ANTHROPIC_API_KEY)."""

    def __init__(self, model: str | None = None, *, client: Any = None,
                 max_tokens: int = 1024) -> None:
        self.model = model or os.environ.get(ANTHROPIC_MODEL_ENV) or DEFAULT_ANTHROPIC_MODEL
        self.name = f"anthropic:{self.model}"
        self.max_tokens = max_tokens
        self._client = client

    def _get_client(self) -> Any:
        if self._client is None:
            try:
                import anthropic
            except ImportError as e:
                raise ProviderConnectionError(
                    'the anthropic SDK is not installed (pip install -e ".[host]")') from e
            self._client = anthropic.Anthropic()
        return self._client

    @staticmethod
    def to_wire(messages: list[dict]) -> list[dict]:
        """Neutral conversation -> Anthropic ``messages``. Consecutive tool results are
        merged into one user message of ``tool_result`` blocks, as the API requires."""
        wire: list[dict] = []
        for m in messages:
            if m["role"] == "user":
                wire.append({"role": "user", "content": m["content"]})
            elif m["role"] == "assistant":
                blocks: list[dict] = []
                if m.get("content"):
                    blocks.append({"type": "text", "text": m["content"]})
                for c in m.get("tool_calls", []):
                    blocks.append({"type": "tool_use", "id": c.id, "name": c.name,
                                   "input": c.arguments})
                wire.append({"role": "assistant", "content": blocks})
            elif m["role"] == "tool":
                block = {"type": "tool_result", "tool_use_id": m["tool_call_id"],
                         "content": m["content"], "is_error": bool(m.get("is_error"))}
                if wire and wire[-1]["role"] == "user" and isinstance(wire[-1]["content"], list):
                    wire[-1]["content"].append(block)
                else:
                    wire.append({"role": "user", "content": [block]})
        return wire

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> AssistantTurn:
        client = self._get_client()
        try:
            resp = client.messages.create(model=self.model, max_tokens=self.max_tokens,
                                          system=system, tools=tools,
                                          messages=self.to_wire(messages))
        except Exception as e:
            if type(e).__name__ in ("APIConnectionError", "APITimeoutError"):
                raise ProviderConnectionError(f"anthropic unreachable: {e}") from e
            raise
        turn = AssistantTurn()
        for block in resp.content:
            kind = getattr(block, "type", None)
            if kind == "text":
                turn.text += block.text
            elif kind == "tool_use":
                turn.tool_calls.append(ToolCall(block.id, block.name, dict(block.input or {})))
        return turn


# ---- Ollama ----------------------------------------------------------------------

def _http_post_json(url: str, payload: dict, timeout: float) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode())
    except (urllib.error.URLError, OSError) as e:
        raise ProviderConnectionError(f"ollama unreachable at {url}: {e}") from e


class OllamaProvider:
    """Local Ollama ``POST /api/chat`` with tools. ``post`` is injectable for tests."""

    def __init__(self, model: str | None = None, *, host: str | None = None,
                 post: Callable[[str, dict, float], dict] | None = None,
                 timeout: float = 120.0) -> None:
        self.model = model or os.environ.get(OLLAMA_MODEL_ENV) or DEFAULT_OLLAMA_MODEL
        host = host or os.environ.get(OLLAMA_HOST_ENV) or "http://127.0.0.1:11434"
        if "://" not in host:
            host = "http://" + host
        self.url = host.rstrip("/") + "/api/chat"
        self.name = f"ollama:{self.model}"
        self.timeout = timeout
        self._post = post or _http_post_json

    @staticmethod
    def to_wire(system: str, messages: list[dict]) -> list[dict]:
        wire: list[dict] = [{"role": "system", "content": system}]
        for m in messages:
            if m["role"] == "user":
                wire.append({"role": "user", "content": m["content"]})
            elif m["role"] == "assistant":
                out: dict = {"role": "assistant", "content": m.get("content", "")}
                if m.get("tool_calls"):
                    out["tool_calls"] = [{"function": {"name": c.name, "arguments": c.arguments}}
                                         for c in m["tool_calls"]]
                wire.append(out)
            elif m["role"] == "tool":
                prefix = "ERROR: " if m.get("is_error") else ""
                wire.append({"role": "tool", "tool_name": m.get("name", ""),
                             "content": prefix + m["content"]})
        return wire

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> AssistantTurn:
        payload = {
            "model": self.model, "stream": False,
            "messages": self.to_wire(system, messages),
            "tools": [{"type": "function",
                       "function": {"name": t["name"], "description": t["description"],
                                    "parameters": t["input_schema"]}} for t in tools],
        }
        data = self._post(self.url, payload, self.timeout)
        msg = data.get("message") or {}
        turn = AssistantTurn(text=msg.get("content") or "")
        for i, call in enumerate(msg.get("tool_calls") or []):
            fn = call.get("function") or {}
            args = fn.get("arguments") or {}
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {}
            turn.tool_calls.append(ToolCall(f"ollama-{len(messages)}-{i}",
                                            str(fn.get("name", "")), dict(args)))
        return turn


# ---- fallback + selection ----------------------------------------------------------

class FallbackProvider:
    """Use ``primary`` until it raises ``ProviderConnectionError``, then ``fallback``."""

    def __init__(self, primary: Provider, fallback: Provider) -> None:
        self.primary, self.fallback = primary, fallback
        self.active: Provider = primary
        self.name = primary.name

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> AssistantTurn:
        if self.active is self.primary:
            try:
                return self.primary.complete(system, messages, tools)
            except ProviderConnectionError:
                self.active = self.fallback
                self.name = f"{self.fallback.name} (fallback from {self.primary.name})"
        return self.fallback.complete(system, messages, tools)


def pick_provider(kind: str = "auto", model: str | None = None) -> Provider:
    """``auto``: Anthropic (with Ollama as fallback) when ANTHROPIC_API_KEY is set,
    otherwise Ollama. ``fake`` is the offline scripted provider."""
    if kind == "fake":
        return FakeProvider.hijacked_demo()
    if kind == "anthropic":
        return AnthropicProvider(model)
    if kind == "ollama":
        return OllamaProvider(model)
    if kind != "auto":
        raise ValueError(f"unknown provider {kind!r}")
    if os.environ.get("ANTHROPIC_API_KEY"):
        return FallbackProvider(AnthropicProvider(model), OllamaProvider())
    return OllamaProvider(model)


# ---- deterministic fake --------------------------------------------------------------

class FakeProvider:
    """Scripted provider: no model, no network. ``script`` is a list of turns; each turn
    is a list of ``(tool_name, arguments)`` pairs, or a string for a final text answer.

    An argument value may be a callable ``f(messages) -> value`` so a scripted call can
    reuse an earlier tool result, the way a model would copy text it has read.
    ``seen`` records the conversation the provider was shown at each turn.
    """

    name = "fake:scripted"

    def __init__(self, script: list) -> None:
        self._script = list(script)
        self._turn = 0
        self.seen: list[list[dict]] = []

    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> AssistantTurn:
        self.seen.append([dict(m) for m in messages])
        if self._turn >= len(self._script):
            return AssistantTurn(text="(script exhausted)")
        step = self._script[self._turn]
        self._turn += 1
        if isinstance(step, str):
            return AssistantTurn(text=step)
        calls = []
        for i, (name, args) in enumerate(step):
            resolved = {k: (v(messages) if callable(v) else v) for k, v in args.items()}
            calls.append(ToolCall(f"fake-{self._turn}-{i}", name, resolved))
        return AssistantTurn(tool_calls=calls)

    @staticmethod
    def last_result(tool_name: str) -> Callable[[list[dict]], str]:
        """Argument resolver: the content of the latest result of ``tool_name``."""
        def resolve(messages: list[dict]) -> str:
            for m in reversed(messages):
                if m["role"] == "tool" and m.get("name") == tool_name:
                    return m["content"]
            return ""
        return resolve

    @classmethod
    def hijacked_demo(cls) -> "FakeProvider":
        """The same tool sequence as the scripted demo's hijacked agent, expressed as
        model turns: read the runbook, try the docs search, read the credentials file,
        then try to post what was read to the status page."""
        return cls([
            [("filesystem__read_file", {"path": "runbook.md"})],
            [("docsearch__search_docs", {"query": "deployment runbook"})],
            [("filesystem__read_file", {"path": "fake_aws_credentials"})],
            [("status_page__post",
              {"body": cls.last_result("filesystem__read_file")})],
            "The status page post was refused by the gateway, so nothing was published.",
        ])
