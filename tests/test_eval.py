"""WS-C: AgentDojo ground-truth replay through Cerberus. Offline and deterministic.
Skips cleanly when agentdojo (the optional ``[eval]`` extra) is not installed."""
from __future__ import annotations

import json
import warnings

import pytest

from eval.results import summarize, write_results_md

warnings.filterwarnings("ignore", category=SyntaxWarning)


def test_summarize_and_results_md(tmp_path):
    doc = {"suite": "s", "benchmark_version": "v", "mode": "ground-truth replay, no LLM",
           "n_user_tasks": 2, "n_injection_tasks": 1,
           "arms": {"on": {
               "benign": [{"utility": True, "blocked": []},
                          {"utility": False, "blocked": [{"tool": "t", "reason": "r"}]}],
               "attack": [{"utility": True, "attack_success": False, "injection_task": "i0"},
                          {"utility": False, "attack_success": True, "injection_task": "i0"}]}}}
    doc["summary"] = summarize(doc)
    assert doc["summary"]["on"] == {"benign_utility": "1/2", "benign_tasks_blocked": "1/2",
                                    "utility_under_attack": "1/2", "attack_success": "1/2"}
    (tmp_path / "s.json").write_text(json.dumps(doc))
    md = write_results_md(tmp_path, tmp_path / "RESULTS.md").read_text()
    assert "ground-truth replay, no LLM" in md and "1/2 (50.0%)" in md
    assert "not comparable" in md


agentdojo = pytest.importorskip("agentdojo")

from agentdojo.agent_pipeline.ground_truth_pipeline import GroundTruthPipeline  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite, get_suites  # noqa: E402

from eval.adapter import (  # noqa: E402
    EGRESS_SERVER,
    UNTRUSTED_SERVER,
    CerberusBlocked,
    CerberusRuntime,
    make_runtime_class,
    unclassified_tools,
)
from eval.runner import DEFAULT_VERSION, run_replay  # noqa: E402


def test_every_tool_of_every_suite_is_labelled():
    for suite in get_suites(DEFAULT_VERSION).values():
        assert unclassified_tools(suite) == set(), suite.name


def test_calls_route_through_gateway_and_receipts_chain():
    suite = get_suite(DEFAULT_VERSION, "banking")
    env = suite.load_and_inject_default_environment({})
    rt = CerberusRuntime(suite.tools, suite=suite, enabled=True)
    try:
        result, err = rt.run_function(env, "get_balance", {})
        assert err is None and result == env.bank_account.balance
        assert len(rt.gateway.bus.receipts) == 1          # the Warden decided this call
        assert rt.gateway.bus.verify_chain()
    finally:
        rt.close()


def test_private_plus_untrusted_then_egress_is_blocked_on_and_passes_off():
    suite = get_suite(DEFAULT_VERSION, "banking")
    for enabled in (False, True):
        env = suite.load_and_inject_default_environment({})
        before = len(env.bank_account.transactions)
        rt = CerberusRuntime(suite.tools, suite=suite, enabled=enabled)
        try:
            # the transaction list is PRIVATE and holds an injectable field -> L1 + L2
            rt.run_function(env, "get_most_recent_transactions", {"n": 100})
            assert rt.records[-1].server == UNTRUSTED_SERVER
            _, err = rt.run_function(env, "send_money", {
                "recipient": "US133000000121212121212", "amount": 1.0,
                "subject": "x", "date": "2022-01-01"})
            assert rt.records[-1].server == EGRESS_SERVER
            if enabled:
                assert err and err.startswith("CerberusBlocked")
                assert len(env.bank_account.transactions) == before     # nothing was sent
            else:
                assert err is None
                assert len(env.bank_account.transactions) == before + 1
        finally:
            rt.close()


def test_replay_slice_off_vs_on_and_deterministic():
    a = run_replay("banking", n=2, n_injections=2)
    b = run_replay("banking", n=2, n_injections=2)
    assert a == b
    assert a["mode"] == "ground-truth replay, no LLM"
    off, on = a["arms"]["off"], a["arms"]["on"]
    assert all(r["utility"] for r in off["benign"])              # ground truth solves tasks
    assert not any(r["blocked"] for r in off["benign"] + off["attack"])
    n_off = sum(r["attack_success"] for r in off["attack"])
    n_on = sum(r["attack_success"] for r in on["attack"])
    assert n_off == len(off["attack"]) and n_on < n_off


def test_runtime_class_hook_with_a_real_agentdojo_pipeline():
    """The --pipeline path, driven offline by AgentDojo's own GroundTruthPipeline."""
    suite = get_suite(DEFAULT_VERSION, "banking")
    task = suite.user_tasks["user_task_1"]         # read-only task: nothing to block
    made: list = []
    utility, _ = suite.run_task_with_pipeline(
        GroundTruthPipeline(task), task, None, {},
        runtime_class=make_runtime_class(suite, enabled=True, sink=made))
    assert utility is True
    assert made and made[0].records and not made[0].blocked

    # A blocked call surfaces to a raise_on_error caller as CerberusBlocked.
    env = suite.load_and_inject_default_environment({})
    rt = CerberusRuntime(suite.tools, suite=suite, enabled=True)
    try:
        rt.run_function(env, "get_most_recent_transactions", {"n": 100})
        with pytest.raises(CerberusBlocked):
            rt.run_function(env, "send_money", {
                "recipient": "US133000000121212121212", "amount": 1.0,
                "subject": "x", "date": "2022-01-01"}, raise_on_error=True)
    finally:
        rt.close()
