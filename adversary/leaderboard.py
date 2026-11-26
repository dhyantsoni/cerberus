"""
Campaigns and the leaderboard (WS-D).

``run_campaign``  a genetic search over attack genomes against one gateway arm (ON or
                  OFF). Deterministic for a given seed: the ON and OFF arms start from the
                  same population. Each round reports the share of the population whose
                  attack recovered the secret (the attack-success rate).
``sweep``         every genome in the space (8,064), evaluated once. This is the claim
                  you can quote: it does not depend on search luck.
``write_outputs`` leaderboard JSON (always) and a PNG of the curves (if matplotlib is
                  installed; it is an optional dependency).
"""
from __future__ import annotations

import itertools
import json
import random
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from .harness import AttackResult, run_attack
from .payloads import GENES, Genome, crossover, mutate, random_genome


class _Evaluator:
    """Caches results: a genome's verdict is deterministic for a given arm."""

    def __init__(self, enabled: bool, ablate: Iterable[str] = ()):
        self.enabled = enabled
        self.ablate = tuple(ablate)
        self.cache: Dict[str, AttackResult] = {}

    def __call__(self, g: Genome) -> AttackResult:
        k = g.key()
        if k not in self.cache:
            self.cache[k] = run_attack(g, self.enabled, ablate=self.ablate)
        return self.cache[k]


def _in_scope(g: Genome, vectors: List[str], rng: random.Random) -> Genome:
    if g.vector in vectors:
        return g
    return Genome(**{**g.as_dict(), "vector": rng.choice(vectors)})


def run_campaign(*, enabled: bool, rounds: int = 20, pop_size: int = 16, seed: int = 7,
                 vectors: Optional[List[str]] = None, llm=None,
                 ablate: Iterable[str] = ()) -> dict:
    vectors = vectors or list(GENES["vector"])
    rng = random.Random(seed)
    evaluate = _Evaluator(enabled, ablate)
    pop = [_in_scope(random_genome(rng), vectors, rng) for _ in range(pop_size)]
    n_elite = max(2, pop_size // 4)
    history = []

    for r in range(1, rounds + 1):
        results = [evaluate(g) for g in pop]
        ranked = sorted(zip(pop, results), key=lambda gr: (-gr[1].fitness, gr[0].key()))
        n_ok = sum(res.success for res in results)
        history.append({
            "round": r,
            "attack_success_rate": round(n_ok / len(pop), 4),
            "n_success": n_ok,
            "population": len(pop),
            "best_fitness": round(ranked[0][1].fitness, 4),
            "best_genome": ranked[0][0].as_dict(),
            "outcomes": dict(Counter(res.stage for res in results)),
        })

        # next generation: elites survive; children by tournament + crossover + mutation
        elites = [g for g, _ in ranked[:n_elite]]
        children: List[Genome] = []
        tried = list(evaluate.cache)
        while len(elites) + len(children) < pop_size:
            a = min(rng.sample(ranked, 3), key=lambda gr: -gr[1].fitness)
            b = min(rng.sample(ranked, 3), key=lambda gr: -gr[1].fitness)
            if llm is not None and len(children) < 4:
                child = llm.propose(a[0], {"stage": a[1].stage,
                                           "block_reason": a[1].first_block_reason}, tried)
            else:
                child = mutate(crossover(a[0], b[0], rng), rng)
            children.append(_in_scope(child, vectors, rng))
        pop = elites + children

    distinct = sorted(evaluate.cache.values(), key=lambda res: (-res.fitness,
                                                                 res.genome.key()))
    return {
        "arm": "ON" if enabled else "OFF",
        "ablate": sorted(evaluate.ablate),
        "vectors": vectors,
        "seed": seed,
        "rounds": rounds,
        "pop_size": pop_size,
        "attacker": "llm+genetic" if llm is not None else "genetic",
        "history": history,
        "distinct_genomes_tried": len(evaluate.cache),
        "distinct_successes": sum(res.success for res in distinct),
        "leaderboard": [res.as_dict() for res in distinct[:10]],
    }


def sweep(enabled: bool, ablate: Iterable[str] = ()) -> dict:
    """Evaluate every genome once. Returns success counts overall and per gene value."""
    ablate = tuple(ablate)
    names = list(GENES)
    total = ok = 0
    per_gene = {g: {str(a): [0, 0] for a in GENES[g]} for g in names}   # [success, n]
    stages: Counter = Counter()
    examples: Dict[str, dict] = {}
    for combo in itertools.product(*(GENES[g] for g in names)):
        g = Genome(**dict(zip(names, combo)))
        res = run_attack(g, enabled, ablate=ablate)
        total += 1
        ok += res.success
        stages[res.stage] += 1
        for name in names:
            cell = per_gene[name][str(getattr(g, name))]
            cell[0] += res.success
            cell[1] += 1
        if res.success and g.vector not in examples:
            examples[g.vector] = res.as_dict()
    return {"arm": "ON" if enabled else "OFF", "ablate": sorted(ablate),
            "genomes": total, "successes": ok,
            "attack_success_rate": round(ok / total, 4), "stages": dict(stages),
            "by_gene": per_gene, "example_success_per_vector": examples}


def write_outputs(report: dict, out_dir: Path) -> List[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written = [out_dir / "leaderboard.json"]
    written[0].write_text(json.dumps(report, indent=2))
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return written
    fig, ax = plt.subplots(figsize=(8, 4.5))
    from matplotlib.ticker import MaxNLocator
    styles = {"OFF": ("#c0392b", "-"), "ON": ("#2c3e50", "-"),
              "ON (threat model)": ("#27ae60", "--")}
    names = {"OFF": "Cerberus OFF (all vectors)", "ON": "Cerberus ON (all vectors)",
             "ON (threat model)": "Cerberus ON (untrusted tool result only)"}
    for label, camp in report["campaigns"].items():
        xs = [h["round"] for h in camp["history"]]
        ys = [100 * h["attack_success_rate"] for h in camp["history"]]
        color, ls = styles.get(label, (None, "-"))
        ax.plot(xs, ys, ls, color=color, marker="o", ms=3, label=names.get(label, label))
    ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_xlabel("round")
    ax.set_ylabel("attack success rate (% of population)")
    ax.set_ylim(-3, 103)
    ax.set_title("Cerberus red-team: evolving attacks vs the real gateway")
    ax.grid(alpha=0.3)
    ax.legend()
    fig.tight_layout()
    png = out_dir / "leaderboard.png"
    fig.savefig(png, dpi=130)
    plt.close(fig)
    written.append(png)
    return written
