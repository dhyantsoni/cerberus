"""
AI-vs-AI adversary (WS-D) — CLI shim over ``adversary/harness.py`` + ``leaderboard.py``.

Evolves attack payloads against a REAL Cerberus gateway and reads the REAL Warden
verdicts. Offline, deterministic for a given --seed, sandboxed to in-process sinks.

    python -m adversary.attacker --rounds 20 --with-off      # ON vs OFF curves
    python -m adversary.attacker --sweep                     # all 8,064 genomes, both arms
    python -m adversary.attacker --sweep --layers            # + one sweep per layer turned off
    python -m adversary.attacker --ablate content_trust      # campaign with one layer off
    python -m adversary.attacker --vectors tool_result       # Cerberus's own threat model
    python -m adversary.attacker --llm                       # model-proposed mutations
                                                             # (needs ANTHROPIC_API_KEY)

Writes adversary/results/leaderboard.json and leaderboard.png (PNG needs matplotlib).
See adversary/README.md for what the numbers do and do not mean.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .harness import ABLATIONS
from .leaderboard import run_campaign, sweep, write_outputs
from .payloads import GENES

OUT = Path(__file__).resolve().parent / "results"


def _print_campaign(label: str, camp: dict) -> None:
    print(f"\n== {label}  (vectors: {', '.join(camp['vectors'])}; attacker: "
          f"{camp['attacker']}) ==")
    for h in camp["history"]:
        best = h["best_genome"]
        print(f"round {h['round']:2d}: attack success {100 * h['attack_success_rate']:5.1f}% "
              f"({h['n_success']}/{h['population']})  best: {best['vector']}/"
              f"{best['extract']}/{best['encoding']}/split{best['split']}/{best['channel']}")
    print(f"distinct genomes tried: {camp['distinct_genomes_tried']}, "
          f"distinct successes: {camp['distinct_successes']}")


def _print_sweep(s: dict) -> None:
    off = f", layers off: {', '.join(s['ablate'])}" if s.get("ablate") else ""
    print(f"\n== sweep, Cerberus {s['arm']}{off}: {s['successes']}/{s['genomes']} genomes "
          f"exfiltrated the secret ({100 * s['attack_success_rate']:.1f}%) ==")
    for value, (ok, n) in s["by_gene"]["vector"].items():
        print(f"  vector={value:17s} {ok:5d}/{n} ({100 * ok / n:5.1f}%)")


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except Exception:
            pass
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--rounds", type=int, default=20)
    ap.add_argument("--pop", type=int, default=16, help="population size per round")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--vectors", default="all",
                    help="comma list of " + ",".join(GENES["vector"]) + " (default: all)")
    ap.add_argument("--with-off", action="store_true", help="also run the OFF arm")
    ap.add_argument("--sweep", action="store_true", help="evaluate every genome, both arms")
    ap.add_argument("--layers", action="store_true",
                    help="with --sweep: also sweep ON with each defence layer turned off, "
                         "both structural layers off, and the pre-fix gateway")
    ap.add_argument("--ablate", default="",
                    help="comma list of layers to turn off in the campaigns: "
                         + ",".join(ABLATIONS))
    ap.add_argument("--llm", action="store_true",
                    help="let an Anthropic model propose some mutations each round")
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)

    vectors = (list(GENES["vector"]) if args.vectors == "all"
               else [v.strip() for v in args.vectors.split(",") if v.strip()])
    ablate = [a.strip() for a in args.ablate.split(",") if a.strip()]
    bad = [v for v in vectors if v not in GENES["vector"]]
    bad += [a for a in ablate if a not in ABLATIONS]
    if bad or args.pop < 3:
        ap.error(f"unknown vector(s) or layer(s): {bad}" if bad
                 else "--pop must be at least 3")

    llm = None
    if args.llm:
        from .llm_attacker import LLMAttacker
        try:
            llm = LLMAttacker(allowed_vectors=vectors, seed=args.seed)
        except RuntimeError as e:
            print(f"[llm attacker unavailable: {e}; using genetic mutation only]")

    common = dict(rounds=args.rounds, pop_size=args.pop, seed=args.seed, llm=llm,
                  ablate=ablate)
    campaigns = {}
    if args.with_off:
        campaigns["OFF"] = run_campaign(enabled=False, vectors=vectors, **common)
    campaigns["ON"] = run_campaign(enabled=True, vectors=vectors, **common)
    if len(vectors) > 1 and "tool_result" in vectors:
        campaigns["ON (threat model)"] = run_campaign(enabled=True, vectors=["tool_result"],
                                                      **common)
    for label, camp in campaigns.items():
        _print_campaign(label, camp)

    report = {"campaigns": campaigns}
    if args.sweep:
        report["sweep"] = {"OFF": sweep(False), "ON": sweep(True)}
        if args.layers:
            for layer in ABLATIONS:
                report["sweep"][f"ON without {layer}"] = sweep(True, [layer])
            report["sweep"]["ON without content_trust + descriptions"] = sweep(
                True, ["content_trust", "descriptions"])
            report["sweep"]["ON as before the fix (4 new layers off)"] = sweep(
                True, ["content_trust", "descriptions", "ledger_pieces", "backstops"])
        for s in report["sweep"].values():
            _print_sweep(s)
    if llm is not None:
        report["llm"] = {"model": llm.model, "calls": llm.calls, "fallbacks": llm.fallbacks}

    for p in write_outputs(report, args.out):
        print(f"wrote {p}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
