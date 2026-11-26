"""
AgentDojo harness — thin CLI shim. The implementation lives in:

    eval/adapter.py   CerberusRuntime: AgentDojo tool calls -> Gateway.handle_call + labels
    eval/runner.py    ground-truth replay (no LLM) and the model-in-the-loop hook
    eval/results.py   aggregation, eval/results/*.json, eval/RESULTS.md

    pip install -e ".[eval]"
    python -m eval.agentdojo_runner --suite banking --n 5
    python -m eval.agentdojo_runner --suite all

The default mode is a model-free ground-truth replay. See eval/README.md for what that
does and does not measure.
"""
from __future__ import annotations

import sys


def main() -> int:
    try:
        from eval.runner import main as run
    except ModuleNotFoundError as e:
        if e.name and e.name.split(".")[0] == "agentdojo":
            print('agentdojo is not installed. Run: pip install -e ".[eval]"', file=sys.stderr)
            return 2
        raise
    return run()


if __name__ == "__main__":
    sys.exit(main())
