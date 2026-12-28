# Architecture

`Gateway` (`cerberus/gateway.py`) is the only path from an agent to its tools. It does not
depend on the transport: the demo calls it in-process, and `cerberus/mcp_server.py` serves it
over MCP.

## Labels

Every value carries a `Capability` (`cerberus/labels.py`):

| Field | Values | When values combine |
|---|---|---|
| provenance | `SYSTEM` < `USER` < `TOOL_TRUSTED` < `TOOL_UNTRUSTED` | the least trusted wins |
| sensitivity | `PUBLIC` < `PRIVATE` < `SECRET` | the most sensitive wins |
| readers | set of allowed sinks, or `*` for any | intersection |

Combining labels never makes one less restrictive. `declassify()` is the only operation that
does, and nothing in the gateway calls it automatically.

## Where labels come from

- **Results** are labelled by the server that returned them. A trusted server can mark a
  single result as untrusted when it relays text someone else wrote. It cannot do the reverse.
- **Arguments** arrive as plain JSON, so `LabelLedger` (`cerberus/session_state.py`) recovers
  their labels. It records each tool result and looks for it in later arguments. For `SECRET`
  results it also indexes 12-character pieces of each high-entropy token, in several
  encodings, so a partial or encoded secret still matches.
- Text that matches nothing is treated as the user's own.

A caller cannot set labels itself. When `auto_label` is on, the gateway drops every argument
that starts with an underscore. The scripted demo runs with `auto_label=False` and passes
labels explicitly.

## How a call is decided

1. The Tracer computes the three trifecta legs: L1 private data, L2 untrusted influence, and
   L3 egress. L1 and L2 stay set for the rest of the session.
2. If all three are present, the Warden applies `trifecta_mode`.
3. Otherwise, if the call is egress and a value's readers do not include the sink, it applies
   `default_sink_mode`.
4. Otherwise, if the call is egress and a backstop fired, the call is blocked.
5. Otherwise the call is allowed.

| Mode | Effect |
|---|---|
| `ALLOW` | run the call |
| `REDACT` | remove known secrets from the arguments, then run it; block if that is not possible |
| `CONFIRM` | ask a person; block unless they approve |
| `QUARANTINE` | refuse the call; currently the same as `BLOCK` |
| `BLOCK` | refuse the call |

The backstops are canary strings planted in secrets, and a leak meter that estimates how much
of a known secret is in the payload. The leak meter runs only in the scripted demo. It reacts
to any shared 4-character piece, which blocked harmless text in testing.

## Untrusted tool descriptions

A tool description is text that the model reads, so an untrusted server can use it for
injection. By default Cerberus replaces those descriptions with a neutral line. You can pin
the SHA-256 of a description you have reviewed to let it through.

## Session log and receipts

Every event is appended to `session.jsonl`. Each decision also produces a receipt that
includes the hash of the previous one.

The chain is hashed, not signed. `cerberus-verify` detects edited, reordered, and removed
receipts. It cannot detect that the last receipts were cut off, or that the whole log was
rewritten, unless you store the chain head elsewhere and pass it with `--expect-head`.

## Invariants

Changes must keep these true:

1. **Fail closed.** If a protected value may not flow to a sink, the call is denied. The
   default approval function says no.
2. **No model makes a security decision.** Decisions come from the label rules only.
3. **Labels only get more restrictive**, except through an explicit `declassify()`.
4. **The trifecta requires all three legs.** Two of three is not a match.
5. **Receipts are append-only**, and `verify_chain()` must stay true.
6. **Backstops are secondary.** Labels are the boundary.
