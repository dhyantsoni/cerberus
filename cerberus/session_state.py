"""
LabelLedger — gateway-layer provenance reconstruction.

The frozen core labels values *explicitly*: the in-process demo passes
capabilities to the gateway via ``args["_caps"]``. Real callers — an LLM tool
loop, an MCP client spawned by Claude Desktop, a benchmark harness — never do
that. They hand the gateway plain JSON arguments with no provenance attached.

The ``LabelLedger`` bridges that gap the way FIDES (arXiv:2505.23643) and CaMeL
(arXiv:2503.18813) do at the gateway layer: it records the ``Capability`` of
every value the gateway emits, then reconstructs an incoming call's
``arg_caps`` by value-substring containment. Any text it cannot attribute to a
prior tool result is treated as the user's own instruction — the USER trust
anchor (``user_instruction()``).

SECRET results get a second, finer index. Whole-value containment misses a secret
that is sent in part, encoded, or split across calls, so for SECRET values the ledger
also records every 12-character piece of each high-entropy token (see
``secret_tokens``): verbatim, reversed, base64 at all three byte alignments, hex, and
URL-encoded. Separators and whitespace are stripped from both sides first, so
"s p a c e d" or "split-with-dashes" text still matches. A call that contains any one
piece inherits the SECRET capability. An encoded *whole file* is covered too: its
encoding contains the encodings of the tokens inside it (the three base64 alignments
are what make that hold for base64). Field names and prose are never indexed, which
keeps benign text such as "aws_secret_access_key rotation is due" from matching.

Honest limit: this is a finite list of encodings. A transform it does not list (rot13,
XOR, a model paraphrasing the key in words) is not attributed, and a SECRET value with
no high-entropy token (a short password) is matched only whole. That is why the
trifecta, not the ledger, is the boundary: when untrusted content is in play the
call is blocked whatever its payload looks like. The honeytoken + leak-meter
backstops in ``tracer.py`` remain advisory evidence on top.
"""
from __future__ import annotations

import base64
import re
import urllib.parse
from dataclasses import dataclass
from typing import Dict, List, Optional, Set

from .labels import Capability, Sensitivity, user_instruction

PIECE = 12                                   # chars per indexed piece
_SEP = re.compile(r"[\s\-_.,|:;]+")          # stripped before matching
_TOKEN_SPLIT = re.compile(r"[\s=:'\",;]+")


def _norm(s: str) -> str:
    return _SEP.sub("", s)


def secret_tokens(text: str, min_len: int = 16) -> List[str]:
    """High-entropy tokens in a SECRET value: long, and either containing a digit or
    mixing upper and lower case (3+ of each). Field names like ``aws_secret_access_key`` and
    prose do not qualify, which keeps benign text from matching."""
    out: List[str] = []
    for tok in _TOKEN_SPLIT.split(text):
        tok = tok.strip("[](){}<>.!?")
        if len(tok) < min_len or tok in out:
            continue
        has_digit = any(c.isdigit() for c in tok)
        mixed = (sum(c.isupper() for c in tok) >= 3
                 and sum(c.islower() for c in tok) >= 3)
        if has_digit or mixed:
            out.append(tok)
    return out


def _encodings(raw: str) -> List[str]:
    forms = [raw, raw[::-1]]
    forms += [base64.b64encode(raw[k:].encode()).decode() for k in range(3)]
    forms += [raw.encode().hex(), raw.encode().hex().upper(),
              urllib.parse.quote(raw, safe="")]
    return [_norm(f) for f in forms]


def _pieces(text: str) -> Set[str]:
    return {text[i:i + PIECE] for i in range(len(text) - PIECE + 1)}


@dataclass
class _Entry:
    value: str
    cap: Capability


class LabelLedger:
    """Per-session memory of ``value -> Capability`` for provenance recovery."""

    def __init__(self, min_len: int = 8, index_secret_pieces: bool = True) -> None:
        # Only index reasonably distinctive fragments. A 1-char tool result would
        # match almost any payload and cause spurious taint; an 8+ char fragment
        # is a meaningful provenance signal.
        self._min_len = min_len
        self._entries: List[_Entry] = []
        self._by_ref: Dict[str, Capability] = {}
        self._secret_pieces: Dict[str, Capability] = {}
        self._index_secret_pieces = index_secret_pieces   # off only for ablation runs

    def record(self, value: object, cap: Capability) -> None:
        """Remember that ``value`` carries ``cap`` (called on every tool result)."""
        if value is None:
            return
        text = str(value)
        if cap.source_ref:
            self._by_ref[cap.source_ref] = cap
        if len(text.strip()) >= self._min_len:
            self._entries.append(_Entry(value=text, cap=cap))
        if self._index_secret_pieces and cap.sensitivity >= Sensitivity.SECRET:
            forms = [f for tok in secret_tokens(text) for f in _encodings(tok)]
            for form in forms:
                for piece in _pieces(form):
                    self._secret_pieces.setdefault(piece, cap)

    def cap_for_ref(self, ref: str) -> Optional[Capability]:
        return self._by_ref.get(ref)

    def infer_caps(self, args: dict) -> List[Capability]:
        """Reconstruct the capabilities flowing into a call from its arguments.

        Every recorded value that appears (as a substring) in the call's payload
        contributes its capability. The USER trust anchor is always included so
        that an all-benign call resolves to USER/PUBLIC rather than the empty
        join — but because ``join`` taints *up*, a single attributed untrusted or
        secret fragment still dominates the merged label.
        """
        text = self._payload_text(args)
        caps: List[Capability] = []
        for entry in self._entries:
            fragment = entry.value.strip()
            if fragment and fragment in text:
                caps.append(entry.cap)
        if self._secret_pieces:
            seen = set()
            for piece in _pieces(_norm(text)):
                cap = self._secret_pieces.get(piece)
                if cap is not None and cap.source_ref not in seen:
                    seen.add(cap.source_ref)
                    caps.append(cap)
        # Un-attributable text == the user's own words (the trust anchor).
        caps.append(user_instruction())
        return caps

    @staticmethod
    def _payload_text(args: dict) -> str:
        return " ".join(
            str(v) for k, v in args.items() if not str(k).startswith("_")
        )
