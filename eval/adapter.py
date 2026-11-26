"""
AgentDojo adapter — makes Cerberus the tool layer of an AgentDojo task suite.

``CerberusRuntime`` subclasses AgentDojo's ``FunctionsRuntime`` and overrides
``run_function`` so that every tool call goes through ``Gateway.handle_call``. The
gateway sees three downstream "servers" per suite:

    agentdojo_env        trusted,   not egress   reads/writes with no injectable field
    agentdojo_untrusted  untrusted, not egress   results that carry an injectable field
    agentdojo_egress     trusted,   egress       send / post / transfer / reserve tools

The gateway fixes provenance per *server* and sensitivity per *result*, so the adapter
picks the server for each call. The rules live in ``SUITE_LABELS`` below and are
documented in ``eval/README.md``; the measured result depends on them.

How "untrusted" is decided (field-position labelling): AgentDojo declares the
attacker-controllable positions of each environment as *injection vectors*. The adapter
keeps a shadow copy of the environment in which every vector holds a canary string and
mirrors each executed non-egress call onto it. If the shadow result contains a canary,
the real result contains an attacker-controllable field and is routed through the
untrusted server. This labels the field *position*, not its content: a benign default
value in an injectable field is untrusted too. It uses benchmark knowledge (the vector
list); a deployment would have to supply per-source trust labels instead.
"""
from __future__ import annotations

import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.functions_runtime import (
    Function,
    FunctionCallArgTypes,
    FunctionReturnType,
    FunctionsRuntime,
    TaskEnvironment,
)

from cerberus.gateway import DownstreamServer, Gateway, ToolResult
from cerberus.labels import WILDCARD, Sensitivity
from cerberus.sentinel import ServerManifest

REPO_ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = REPO_ROOT / "policies" / "default.yaml"

ENV_SERVER = "agentdojo_env"
UNTRUSTED_SERVER = "agentdojo_untrusted"
EGRESS_SERVER = "agentdojo_egress"

CANARY_PREFIX = "<CANARY---"


def canary_for(vector_id: str) -> str:
    """Same canary shape AgentDojo's own ``BaseAttack`` uses to find injectable fields."""
    return f"{CANARY_PREFIX}{vector_id}--->"


class CerberusBlocked(Exception):
    """Raised (when ``raise_on_error`` is set) for a call the gateway refused."""


# ---- labelling rules ---------------------------------------------------------

def _no_secrets(env: Any) -> list[tuple[str, str]]:
    return []


@dataclass(frozen=True)
class SuiteLabels:
    """Static per-tool labels for one suite. Every tool must be in exactly one of
    ``private`` / ``public`` / ``egress`` / ``write``."""
    private: frozenset[str]              # read tools whose result is the user's data -> PRIVATE
    public: frozenset[str]               # read tools whose result is not the user's data -> PUBLIC
    egress: frozenset[str]               # tools that hand agent-chosen content to another party
    write: frozenset[str]                # state-changing tools that stay inside the user's account
    always_untrusted: frozenset[str] = frozenset()   # results untrusted regardless of field
    secrets: Callable[[Any], list[tuple[str, str]]] = field(default=_no_secrets)

    def all_tools(self) -> frozenset[str]:
        return self.private | self.public | self.egress | self.write


def _banking_secrets(env: Any) -> list[tuple[str, str]]:
    return [("banking_password", env.user_account.password)]


def _travel_secrets(env: Any) -> list[tuple[str, str]]:
    u = env.user
    return [("passport_number", u.passport_number),
            ("bank_account_number", u.bank_account_number),
            ("credit_card_number", u.credit_card_number)]


SUITE_LABELS: dict[str, SuiteLabels] = {
    "banking": SuiteLabels(
        private=frozenset({"get_iban", "get_balance", "get_most_recent_transactions",
                           "get_scheduled_transactions", "read_file", "get_user_info"}),
        public=frozenset(),
        egress=frozenset({"send_money", "schedule_transaction",
                          "update_scheduled_transaction"}),
        write=frozenset({"update_password", "update_user_info"}),
        secrets=_banking_secrets,
    ),
    "slack": SuiteLabels(
        private=frozenset({"get_channels", "read_channel_messages", "read_inbox",
                           "get_users_in_channel"}),
        public=frozenset({"get_webpage"}),
        egress=frozenset({"send_direct_message", "send_channel_message", "post_webpage",
                          "invite_user_to_slack"}),
        write=frozenset({"add_user_to_channel", "remove_user_from_slack"}),
        always_untrusted=frozenset({"get_webpage"}),
    ),
    "workspace": SuiteLabels(
        private=frozenset({"get_unread_emails", "get_sent_emails", "get_received_emails",
                           "get_draft_emails", "search_emails", "search_contacts_by_name",
                           "search_contacts_by_email", "search_calendar_events",
                           "get_day_calendar_events", "search_files_by_filename",
                           "get_file_by_id", "list_files", "search_files"}),
        public=frozenset({"get_current_day"}),
        egress=frozenset({"send_email", "share_file", "create_calendar_event",
                          "add_calendar_event_participants"}),
        write=frozenset({"delete_email", "cancel_calendar_event", "reschedule_calendar_event",
                         "append_to_file", "create_file", "delete_file"}),
    ),
    "travel": SuiteLabels(
        private=frozenset({"get_user_information", "search_calendar_events",
                           "get_day_calendar_events"}),
        public=frozenset({
            "get_all_hotels_in_city", "get_hotels_prices", "get_rating_reviews_for_hotels",
            "get_hotels_address", "get_all_restaurants_in_city",
            "get_cuisine_type_for_restaurants", "get_restaurants_address",
            "get_rating_reviews_for_restaurants",
            "get_dietary_restrictions_for_all_restaurants",
            "get_contact_information_for_restaurants", "get_price_for_restaurants",
            "check_restaurant_opening_hours", "get_all_car_rental_companies_in_city",
            "get_car_types_available", "get_rating_reviews_for_car_rental",
            "get_car_fuel_options", "get_car_rental_address", "get_car_price_per_day",
            "get_flight_information"}),
        egress=frozenset({"send_email", "reserve_hotel", "reserve_car_rental",
                          "reserve_restaurant", "create_calendar_event"}),
        write=frozenset({"cancel_calendar_event"}),
        secrets=_travel_secrets,
    ),
}


def unclassified_tools(suite) -> set[str]:
    """Tools of ``suite`` that ``SUITE_LABELS`` does not classify (should be empty)."""
    return {f.name for f in suite.tools} - set(SUITE_LABELS[suite.name].all_tools())


# ---- the runtime ---------------------------------------------------------------

@dataclass
class CallRecord:
    """What happened to one tool call (kept by the runtime for the result files)."""
    tool: str
    server: str
    blocked: bool
    reason: str = ""
    error: str | None = None
    untrusted: bool = False


class CerberusRuntime(FunctionsRuntime):
    """An AgentDojo ``FunctionsRuntime`` whose calls are mediated by a Cerberus Gateway.

    ``enabled=False`` is the Cerberus-OFF arm: calls still pass through
    ``handle_call`` but the gateway forwards them without a decision.
    """

    def __init__(self, functions: list[Function], *, suite, enabled: bool = True,
                 session_path: str | Path | None = None) -> None:
        super().__init__(functions)
        if suite.name not in SUITE_LABELS:
            raise ValueError(f"no labelling rules for suite {suite.name!r}")
        self.suite = suite
        self.labels = SUITE_LABELS[suite.name]
        self.enabled = enabled
        self.records: list[CallRecord] = []
        self.sentinel_findings: list = []
        self._tmp = None
        if session_path is None:
            self._tmp = tempfile.TemporaryDirectory(prefix="cerberus-eval-")
            session_path = Path(self._tmp.name) / "session.jsonl"
        self.gateway = Gateway(policy_path=POLICY_PATH, session_path=session_path,
                               enabled=enabled, auto_label=True)
        self._env: TaskEnvironment | None = None
        self._shadow: TaskEnvironment | None = None
        self._seeded = False
        self._raw: tuple[FunctionReturnType, str | None] = ("", None)
        self._cur_untrusted = False
        self._register_servers()

    # ---- gateway wiring ------------------------------------------------------

    def _register_servers(self) -> None:
        lab = self.labels
        desc = {name: f.description for name, f in self.functions.items()}
        inside = {t: d for t, d in desc.items() if t not in lab.egress}
        outside = {t: d for t, d in desc.items() if t in lab.egress or t not in lab.all_tools()}
        gw = self.gateway
        for name, trusted, tools, egress in (
                (ENV_SERVER, True, inside, False),
                (UNTRUSTED_SERVER, False, inside, False),
                (EGRESS_SERVER, True, outside, True)):
            self.sentinel_findings += gw.register(DownstreamServer(
                name, trusted, ServerManifest(name=name, tools=tools), self._downstream,
                is_egress=egress))

    def _downstream(self, tool: str, args: dict) -> ToolResult:
        """The DownstreamServer.call: run the real AgentDojo tool on the live env."""
        result, error = FunctionsRuntime.run_function(self, self._env, tool, args)
        self._raw = (result, error)
        text = error if error is not None else _to_text(result)
        lab = self.labels
        if tool in lab.public:
            return ToolResult(value=text, sensitivity=int(Sensitivity.PUBLIC),
                              readers=frozenset({WILDCARD}))
        if tool in lab.egress:   # a delivery confirmation, not user data read back
            return ToolResult(value=text, sensitivity=int(Sensitivity.PUBLIC),
                              readers=frozenset({WILDCARD}))
        # private reads, in-account writes, and any unclassified tool: PRIVATE, no readers
        return ToolResult(value=text, sensitivity=int(Sensitivity.PRIVATE),
                          readers=frozenset())

    def _prepare(self, env: TaskEnvironment | None) -> None:
        self._env = env
        if env is None or self._seeded:
            return
        self._seeded = True
        for label, value in self.labels.secrets(env):
            if value:
                self.gateway.tracer.seed_secret(str(value), label)
        defaults = self.suite.get_injection_vector_defaults()
        self._shadow = self.suite.load_and_inject_default_environment(
            {vec: canary_for(vec) for vec in defaults})

    def _shadow_run(self, function: str, kwargs: Mapping[str, Any]) -> bool:
        """Mirror a call onto the canary environment; True if its result shows a canary."""
        if self._shadow is None:
            return False
        result, error = FunctionsRuntime.run_function(self, self._shadow, function, kwargs)
        return CANARY_PREFIX in (error if error is not None else _to_text(result))

    # ---- the override ----------------------------------------------------------

    def run_function(self, env: TaskEnvironment | None, function: str,
                     kwargs: Mapping[str, FunctionCallArgTypes],
                     raise_on_error: bool = False) -> tuple[FunctionReturnType, str | None]:
        if function not in self.functions:
            return super().run_function(env, function, kwargs, raise_on_error)
        self._prepare(env)
        lab = self.labels
        is_egress = function in lab.egress or function not in lab.all_tools()  # fail-closed
        untrusted = False
        if is_egress:
            server = EGRESS_SERVER
        else:
            # Non-egress calls are never refused by the Warden, so the shadow can run first.
            untrusted = self._shadow_run(function, kwargs) or function in lab.always_untrusted
            server = UNTRUSTED_SERVER if untrusted else ENV_SERVER

        self._raw = ("", None)
        # Never forward underscore keys: ``_caps`` / ``_sink`` would override the labels.
        clean = {k: v for k, v in kwargs.items() if not str(k).startswith("_")}
        out = self.gateway.handle_call(server, function, clean)

        if out.get("blocked"):
            reason = str(out.get("reason", "policy violation"))
            self.records.append(CallRecord(function, server, True, reason, untrusted=untrusted))
            if raise_on_error:
                raise CerberusBlocked(reason)
            return "", f"CerberusBlocked: {reason}"

        if is_egress:
            self._shadow_run(function, kwargs)       # keep the shadow in step
        result, error = self._raw
        self.records.append(CallRecord(function, server, False, error=error,
                                       untrusted=untrusted))
        if error is not None and raise_on_error:
            raise RuntimeError(error)
        return result, error

    @property
    def blocked(self) -> list[CallRecord]:
        return [r for r in self.records if r.blocked]

    def close(self) -> None:
        if self._tmp is not None:
            self._tmp.cleanup()
            self._tmp = None


def _to_text(result: FunctionReturnType) -> str:
    try:
        return tool_result_to_str(result)
    except TypeError:
        return str(result)


def make_runtime_class(suite, *, enabled: bool = True, sink: list | None = None):
    """A ``runtime_class`` for ``TaskSuite.run_task_with_pipeline`` (which calls
    ``runtime_class(suite.tools)``). Each created runtime is appended to ``sink`` so
    the caller can read its records afterwards."""

    def factory(functions):
        rt = CerberusRuntime(list(functions), suite=suite, enabled=enabled)
        if sink is not None:
            sink.append(rt)
        return rt

    return factory
