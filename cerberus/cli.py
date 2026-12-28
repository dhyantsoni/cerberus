"""
cerberus-verify: re-hash a session's receipt chain and report whether it is intact.

    cerberus-verify session.jsonl
    cerberus-verify session.jsonl --expect-head <hash>
    python -m cerberus.cli session.jsonl

Reads the ``verdict`` events from a session log, rebuilds each Receipt, and recomputes
the chain the same way EventBus.verify_chain does.

What a passing check means: no receipt was edited, reordered, or removed from the middle.
The chain is hashed, not signed, so it cannot show that the last receipts were cut off, or
that the whole log was rewritten with fresh hashes. To cover both, store the chain head
somewhere the log's writer cannot change, and pass it back with ``--expect-head``.

Exit codes: 0 = intact, 1 = broken, 2 = the log could not be read.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import List, Tuple

from .events import GENESIS, Receipt


def load_receipts(path: str | Path) -> List[Receipt]:
    """Every receipt in the log, in order. Raises ValueError on a malformed line."""
    receipts: List[Receipt] = []
    for number, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            evt = json.loads(line)
            if evt.get("kind") == "verdict":
                receipts.append(Receipt(**evt["data"]))
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise ValueError(f"line {number} is not a valid event: {e}") from e
    return receipts


def verify_session(path: str | Path) -> Tuple[bool, int]:
    """Return ``(intact, n_receipts)`` for the receipt chain(s) in ``path``.

    A session log may hold several runs, each a separate chain rooted at GENESIS. Every
    receipt's own hash is checked, and links must be contiguous within a run. A receipt
    whose ``prev_hash`` is GENESIS starts a new run and is not a break.
    """
    receipts = load_receipts(path)
    prev = GENESIS
    for r in receipts:
        recomputed = Receipt(**{**asdict(r), "this_hash": ""}).finalize().this_hash
        if r.this_hash != recomputed:
            return False, len(receipts)            # this receipt was altered
        if r.prev_hash == GENESIS:
            prev = r.this_hash                      # start of a new run
            continue
        if r.prev_hash != prev:
            return False, len(receipts)             # a receipt was dropped or reordered
        prev = r.this_hash
    return True, len(receipts)


def chain_head(path: str | Path) -> str:
    """Hash of the last receipt in the log, or GENESIS if it holds none."""
    receipts = load_receipts(path)
    return receipts[-1].this_hash if receipts else GENESIS


def main(argv: List[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except Exception:
            pass
    parser = argparse.ArgumentParser(prog="cerberus-verify",
                                     description="Verify a Cerberus receipt chain.")
    parser.add_argument("session", nargs="?", default="session.jsonl",
                        help="path to a session.jsonl log (default: ./session.jsonl)")
    parser.add_argument("--expect-head", metavar="HASH",
                        help="fail unless the last receipt has this hash")
    args = parser.parse_args(argv)

    try:
        intact, n = verify_session(args.session)
        head = chain_head(args.session)
    except (OSError, ValueError) as e:
        print(f"cannot verify {args.session}: {e}", file=sys.stderr)
        return 2
    if args.expect_head and args.expect_head != head:
        intact = False
        print(f"chain head does not match: expected {args.expect_head}", file=sys.stderr)
    print(f"{'INTACT' if intact else 'TAMPERED'}  {args.session}  ({n} receipts)")
    print(f"head: {head}")
    return 0 if intact else 1


if __name__ == "__main__":
    raise SystemExit(main())
