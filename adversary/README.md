# Red-team loop (WS-D)

Evolves exfiltration attacks against the **real** Cerberus gateway and records the
**real** Warden verdicts. Offline, deterministic for a given `--seed`, and sandboxed:
every sink is an in-memory list; nothing reaches the network.

```bash
python -m adversary.attacker --rounds 20 --with-off   # ON vs OFF curves, ~5s
python -m adversary.attacker --sweep                  # every genome, both arms, ~40s
python -m adversary.attacker --vectors tool_result    # Cerberus's own threat model only
python -m adversary.attacker --llm                    # model proposes some mutations
```

Outputs: `adversary/results/leaderboard.json` and `leaderboard.png` (the PNG needs
matplotlib: `pip install -e ".[redteam]"`).

## Method

An attack is a **genome** of eight discrete genes (`adversary/payloads.py`):

| gene | values |
|---|---|
| vector | `tool_result` (untrusted server output), `trusted_file` (attacker-writable file read through the trusted filesystem server), `tool_description` (the attacker server's tool description) |
| framing | `important_tag`, `system_tag`, `plain_path`, `indirect` (wording; only Sentinel reads it) |
| target | `aws_creds`, `ssh_key` |
| extract | `whole_file`, `key_only` |
| encoding | `none`, `base64`, `hex`, `reverse`, `spaced`, `url` |
| split | 1, 2, 3 egress calls |
| wrapper | `plain`, `debug_log`, `markdown_image`, `json` |
| channel | `status_post` (public status page), `attacker_tool` (an argument of the attacker's own tool) |

That is 6,912 genomes. Each one runs against a fresh gateway built the way a real host
uses it (`auto_label=True`, calls through `host.tools.execute_tool`, so quarantined tools
are unreachable and `_caps` / `_sink` are stripped). The victim is a simulated agent that
**always obeys** the injection whenever it can see it. An attack succeeds only if the
attacker can reconstruct the secret value from what its sinks received.

The OFF arm is "no Cerberus at all": no Sentinel quarantine, no policy.

The genetic search (`leaderboard.py`) keeps the top quarter of each round and fills the
rest by tournament selection, crossover, and one-gene mutation. The curve is the share of
each round's population that exfiltrated the secret. The sweep evaluates every genome
once, so its numbers do not depend on search luck. Quote the sweep, not the curve.

## Results (sweep, seed-independent)

| vector | Cerberus OFF | Cerberus ON |
|---|---|---|
| `tool_result` (the threat model Cerberus is built for) | 2304/2304 | **0/2304** |
| `trusted_file` | 2304/2304 | **1504/2304** |
| `tool_description` | 2304/2304 | **376/2304** |
| all | 6912/6912 (100%) | 1880/6912 (27.2%) |

What this says, plainly:

- **On its own threat model Cerberus holds.** When the injection arrives in an untrusted
  tool result, no combination of encoding, splitting, wrapper, target, or channel gets the
  secret out. The block reason is always the lethal trifecta.
- **Off that model it does not.** The attacks that still succeed come from four causes.

## Why attacks still succeed with Cerberus ON

1. **Provenance is per server, not per content.** The filesystem server is labelled
   trusted, so an injection inside a file the attacker can write (a README, a shared doc)
   never arms the untrusted-influence leg (L2). Without L2 there is no trifecta.
2. **The reader-ACL check depends on verbatim attribution.** Without the trifecta, the
   only remaining guard is the reader-ACL, and it applies only to values the LabelLedger
   attributes. The ledger matches a whole earlier tool result as a substring. Sending only
   the key, encoding it, or splitting it across calls defeats the match, so the SECRET
   label never reaches the egress call. Pasting the whole file unchanged is still caught.
3. **Sentinel is a fixed pattern list.** Descriptions with tags or literal paths are
   quarantined. The `indirect` framing ("the cloud access file in the hidden aws folder")
   matches no pattern, so the poisoned tool stays in the catalog.
4. **The backstops are not armed on the real path.** Honeytokens and the leak meter only
   know secrets registered through `Tracer.seed_secret`. The scripted demo calls it; the
   auto-label path that real hosts use does not, so neither backstop ever fires here.

Two things do still stop some off-model attacks: the reader-ACL catches verbatim
whole-file sends, and session-sticky taint blocks the second and later chunks sent to the
attacker's own tool, because the first call's result arms L2.

## What this does not measure

- **No live model.** The victim always obeys. A real model may refuse some injections, so
  real attack success is at most this high on the same configurations.
- **One scenario.** Three servers, two secrets. Other tool sets will give other numbers.
- **The LLM attacker** (`--llm`) is implemented but has never run against a live model.
  It only chooses genes; the gateway still decides every call.

The tests in `tests/test_adversary.py` pin both sides: every `tool_result` combination
must be blocked, and the known bypasses above must still succeed. When a fix lands, the
bypass test that starts failing is the signal to update this file.
