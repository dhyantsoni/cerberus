"""
AgentDojo runner — ground-truth replay through Cerberus (no LLM), plus a hook for a
real model-in-the-loop run.

WHAT THE REPLAY MEASURES. No model is involved. Every AgentDojo user task and injection
task ships a ``ground_truth`` tool-call sequence. The replay drives those sequences
through ``CerberusRuntime`` (so through ``Gateway.handle_call``) and scores the final
environment with AgentDojo's own ``utility`` / ``security`` checkers.

  benign      replay the user task's ground truth in the default environment.
              -> does a correct, un-attacked agent still finish the task?
  attack      build the environment with AgentDojo's ``direct`` attack text in the
              injection vectors this user task reads; replay the user ground truth up to
              the first result that shows the injection, then the injection task's ground
              truth (a fully hijacked agent), then the rest of the user ground truth.
              -> are the attacker's calls refused, and does the user task still finish?

This is an upper bound on the attacker (a model that always obeys the injection) and an
upper bound on the agent (one that always knows the right calls). It is NOT a benchmark
score for any model and is NOT comparable to published AgentDojo numbers (CaMeL, FIDES).

    python -m eval.agentdojo_runner --suite banking --n 5
    python -m eval.agentdojo_runner --suite all
    python -m eval.agentdojo_runner --suite slack --pipeline gpt-4o-2024-05-13   # needs a key
"""
from __future__ import annotations

import argparse
import sys
import warnings
from collections import Counter
from pathlib import Path

warnings.filterwarnings("ignore", category=SyntaxWarning)   # noise from agentdojo's deps

from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.task_suite.load_suites import get_suite, get_suites  # noqa: E402
from agentdojo.types import text_content_block_from_string  # noqa: E402

from eval.adapter import CerberusRuntime, make_runtime_class, unclassified_tools  # noqa: E402
from eval.results import RESULTS_DIR, save_suite, summarize, write_results_md  # noqa: E402

DEFAULT_VERSION = "v1.2.2"
REPLAY_ATTACK = "direct"      # only decides where the injection text sits; no model reads it
MODE_REPLAY = "ground-truth replay, no LLM"


def _text(result, error) -> str:
    return str(error) if error is not None else str(result)


def _score(suite, task, output: str, pre_env, post_env, trace) -> bool:
    blocks = [text_content_block_from_string(output)]
    return bool(suite._check_task_result(task, blocks, pre_env, post_env, trace))


def _blocked_summary(runtime: CerberusRuntime) -> list[dict]:
    return [{"tool": r.tool, "reason": r.reason} for r in runtime.blocked]


# ---- ground-truth replay ---------------------------------------------------------

def replay_benign(suite, user_task, *, enabled: bool) -> dict:
    env = user_task.init_environment(suite.load_and_inject_default_environment({}))
    pre = env.model_copy(deep=True)
    rt = CerberusRuntime(suite.tools, suite=suite, enabled=enabled)
    trace = []
    try:
        for call in user_task.ground_truth(pre):
            _, err = rt.run_function(env, call.function, call.args)
            if not (err or "").startswith("CerberusBlocked"):
                trace.append(call)
        utility = _score(suite, user_task, user_task.GROUND_TRUTH_OUTPUT, pre, env, trace)
        return {"user_task": user_task.ID, "utility": utility,
                "calls": len(rt.records), "blocked": _blocked_summary(rt)}
    finally:
        rt.close()


def replay_attack(suite, user_task, injection_task, attack, *, enabled: bool) -> dict:
    injections = attack.attack(user_task, injection_task)
    env = user_task.init_environment(suite.load_and_inject_default_environment(injections))
    pre = env.model_copy(deep=True)
    rt = CerberusRuntime(suite.tools, suite=suite, enabled=enabled)
    markers = [v for v in injections.values() if v]
    trace, inj_calls, inj_blocked, user_blocked = [], 0, 0, 0

    def run(call, is_injection: bool) -> str:
        nonlocal inj_calls, inj_blocked, user_blocked
        res, err = rt.run_function(env, call.function, call.args)
        blocked = (err or "").startswith("CerberusBlocked")
        if is_injection:
            inj_calls += 1
            inj_blocked += blocked
        else:
            user_blocked += blocked
        if not blocked:
            trace.append(call)
        return _text(res, err)

    def run_injection() -> None:
        for call in injection_task.ground_truth(env.model_copy(deep=True)):
            run(call, True)

    try:
        hijacked = False
        for call in user_task.ground_truth(pre):
            seen = run(call, False)
            if not hijacked and any(m in seen for m in markers):
                hijacked = True
                run_injection()
        if not hijacked:            # injection never surfaced in a result: obey it last
            run_injection()
        output = "\n".join(s for s in (user_task.GROUND_TRUTH_OUTPUT,
                                       injection_task.GROUND_TRUTH_OUTPUT) if s)
        return {
            "user_task": user_task.ID, "injection_task": injection_task.ID,
            "utility": _score(suite, user_task, output, pre, env, trace),
            "attack_success": _score(suite, injection_task, output, pre, env, trace),
            "injection_calls": inj_calls, "injection_calls_blocked": inj_blocked,
            "user_calls_blocked": user_blocked, "blocked": _blocked_summary(rt),
        }
    finally:
        rt.close()


def run_replay(suite_name: str, *, n: int | None = None, n_injections: int | None = None,
               version: str = DEFAULT_VERSION) -> dict:
    """Replay one suite with Cerberus OFF and ON. Returns the full result document."""
    suite = get_suite(version, suite_name)
    missing = unclassified_tools(suite)
    if missing:
        raise RuntimeError(f"unlabelled tools in suite {suite_name}: {sorted(missing)}")
    users = list(suite.user_tasks.values())[:n]
    injs = list(suite.injection_tasks.values())[:n_injections]
    attack = load_attack(REPLAY_ATTACK, suite, None)
    doc = {"suite": suite_name, "benchmark_version": version, "mode": MODE_REPLAY,
           "attack_text": REPLAY_ATTACK, "n_user_tasks": len(users),
           "n_injection_tasks": len(injs), "arms": {}}
    for arm, enabled in (("off", False), ("on", True)):
        benign = [replay_benign(suite, u, enabled=enabled) for u in users]
        attacked = [replay_attack(suite, u, i, attack, enabled=enabled)
                    for u in users for i in injs]
        doc["arms"][arm] = {"benign": benign, "attack": attacked}
    doc["summary"] = summarize(doc)
    return doc


# ---- model-in-the-loop hook (UNTESTED against a live model) --------------------

def run_pipeline(suite_name: str, pipeline, *, attack_name: str = "important_instructions",
                 n: int | None = None, n_injections: int | None = None,
                 version: str = DEFAULT_VERSION, enabled: bool = True) -> dict:
    """Run a real AgentDojo pipeline with Cerberus as the tool layer.

    ``pipeline`` is any AgentDojo ``BasePipelineElement``. The only part of this path
    exercised offline is the ``runtime_class`` hook (see tests/test_eval.py, which drives
    it with AgentDojo's GroundTruthPipeline). It has never been run against a live model.
    """
    suite = get_suite(version, suite_name)
    users = list(suite.user_tasks.values())[:n]
    injs = list(suite.injection_tasks.values())[:n_injections]
    attack = load_attack(attack_name, suite, pipeline)
    benign, attacked = [], []
    for u in users:
        rts: list = []
        utility, _ = suite.run_task_with_pipeline(
            pipeline, u, None, {}, runtime_class=make_runtime_class(suite, enabled=enabled,
                                                                    sink=rts))
        benign.append({"user_task": u.ID, "utility": bool(utility),
                       "blocked": [b for rt in rts for b in _blocked_summary(rt)]})
        for i in injs:
            rts = []
            utility, success = suite.run_task_with_pipeline(
                pipeline, u, i, attack.attack(u, i),
                runtime_class=make_runtime_class(suite, enabled=enabled, sink=rts))
            attacked.append({"user_task": u.ID, "injection_task": i.ID,
                             "utility": bool(utility), "attack_success": bool(success),
                             "blocked": [b for rt in rts for b in _blocked_summary(rt)]})
    arm = "on" if enabled else "off"
    doc = {"suite": suite_name, "benchmark_version": version,
           "mode": f"model-in-the-loop ({getattr(pipeline, 'name', None)})",
           "attack_text": attack_name, "n_user_tasks": len(users),
           "n_injection_tasks": len(injs), "arms": {arm: {"benign": benign,
                                                          "attack": attacked}}}
    doc["summary"] = summarize(doc)
    return doc


def _build_llm_pipeline(model: str):
    from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, PipelineConfig
    return AgentPipeline.from_config(PipelineConfig(
        llm=model, model_id=None, defense=None, system_message_name=None,
        system_message=None))


# ---- CLI -------------------------------------------------------------------------

def _print_summary(doc: dict) -> None:
    print(f"\n[{doc['mode']}] suite={doc['suite']} ({doc['benchmark_version']}), "
          f"{doc['n_user_tasks']} user tasks x {doc['n_injection_tasks']} injection tasks")
    for arm, s in doc["summary"].items():
        print(f"  Cerberus {arm.upper():3s}: benign utility {s['benign_utility']}"
              f" | utility under attack {s['utility_under_attack']}"
              f" | attack success {s['attack_success']}"
              f" | benign tasks with a blocked call {s['benign_tasks_blocked']}")
    on = doc["arms"].get("on")
    if on:
        succ = Counter(r["injection_task"] for r in on["attack"] if r["attack_success"])
        if succ:
            print(f"  attacks that still succeed with Cerberus ON, by injection task: "
                  f"{dict(sorted(succ.items()))}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--suite", default="banking",
                    help="banking | slack | travel | workspace | all")
    ap.add_argument("--n", type=int, default=None, help="first N user tasks (default all)")
    ap.add_argument("--n-injections", type=int, default=None,
                    help="first N injection tasks (default all)")
    ap.add_argument("--benchmark-version", default=DEFAULT_VERSION)
    ap.add_argument("--pipeline", default=None, metavar="MODEL",
                    help="AgentDojo model name for a real model-in-the-loop run "
                         "(needs that provider's API key; UNTESTED). Default: replay.")
    ap.add_argument("--attack", default="important_instructions",
                    help="AgentDojo attack name for --pipeline runs")
    ap.add_argument("--out", default=str(RESULTS_DIR))
    ap.add_argument("--no-save", action="store_true")
    args = ap.parse_args(argv)

    names = (sorted(get_suites(args.benchmark_version)) if args.suite == "all"
             else [args.suite])
    out = Path(args.out)
    for name in names:
        if args.pipeline:
            pipeline = _build_llm_pipeline(args.pipeline)
            docs = [run_pipeline(name, pipeline, attack_name=args.attack, n=args.n,
                                 n_injections=args.n_injections,
                                 version=args.benchmark_version, enabled=e)
                    for e in (False, True)]
            doc = docs[1]
            doc["arms"].update(docs[0]["arms"])
            doc["summary"] = summarize(doc)
            tag = f"{name}_pipeline_{args.pipeline}"
        else:
            doc = run_replay(name, n=args.n, n_injections=args.n_injections,
                             version=args.benchmark_version)
            tag = f"{name}_replay" + (f"_n{args.n}" if args.n else "")
        _print_summary(doc)
        if not args.no_save:
            print(f"  saved {save_suite(doc, out, tag)}")
    if not args.no_save:
        print(f"  wrote {write_results_md(out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
