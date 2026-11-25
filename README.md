# Cerberus

**A runtime reference monitor for AI agents.**

Static MCP scanners check your config before you deploy. Cerberus enforces capabilities on the live dataflow and shuts down the lethal trifecta the moment it forms. It's "defeat prompt injection by design" as a deployable thing, not a paper.

> Agents read untrusted content through the same channel as instructions. It's XSS with a credit card attached. Scanners are spellcheck. Cerberus is a reference monitor that enforces capabilities on live dataflow, blocks the lethal trifecta as it forms, and signs every decision with a cryptographic receipt.

---

## Why this, why now

We don't detect prompt injection. Detection is a cat-and-mouse game you lose. Cerberus treats exfiltration as a dataflow problem: every value carries a capability label (provenance, sensitivity, reader-ACL), labels propagate as taint, and a value can only leave to a sink its ACL permits. Injection-driven exfiltration becomes a structural violation, not a string to catch.

This applies the ideas of **CaMeL** (arXiv:2503.18813) and Microsoft **FIDES** (arXiv:2505.23643) at the protocol level, as a framework-agnostic MCP gateway rather than a research interpreter (CaMeL) or a single-framework library (FIDES). Cerberus has not been evaluated the way those papers were; see [Measured results](#measured-results) for what has been measured here.

The threat is real. Every one of these 2025 incidents is a lethal trifecta: private data plus untrusted content plus egress.

| Incident | Surface | CVE / CVSS |
|---|---|---|
| **EchoLeak** | Microsoft 365 Copilot, zero-click | CVE-2025-32711, 9.3 |
| **CamoLeak** | GitHub Copilot Chat | CVE-2025-59145, ~9.6 |
| **ForcedLeak** | Salesforce Agentforce | ~9.4 |
| ShadowLeak / AgentFlayer | ChatGPT Deep Research / Connectors | vendor-fixed |
| Slack AI exfil / GitLab Duo | RAG / MR descriptions | vendor-fixed |

The demand is priced in too. OWASP shipped a Top 10 for Agentic Applications in December 2025 explicitly calling for runtime guardrails that inspect the tool-call sequence. Gartner projects guardian agents at 10-15% of the agentic market by 2030 and 25% of enterprise breaches via agent abuse by 2028. The space saw a 2025 acquisition wave: Invariant to Snyk, Protect AI to Palo Alto (~$500M), Prompt Security to SentinelOne (~$250M), Lakera to Check Point (~$300M).

---

## The three heads

```
HOST (agent loop) ──MCP──▶ CERBERUS GATEWAY ──MCP──▶ downstream servers
                           ┌────────┐┌────────┐┌────────┐   (filesystem · weather ·
                           │SENTINEL ││ TRACER ││ WARDEN │    DocSearch[EVIL] · exfil)
                           └────────┘└────────┘└────────┘
                            emits events ─▶ session.jsonl + SSE ─▶ live DAG dashboard
```

- **Sentinel** (`cerberus/sentinel.py`) handles registration-time checks: manifest pinning, rug-pull drift detection, poisoned-description scanning, typosquats, cross-server shadowing.
- **Tracer** (`cerberus/tracer.py`) is the capability engine: label propagation, the lethal-trifecta detector (L1 private access, L2 untrusted influence, L3 egress), honeytokens, and a leak meter as backstops.
- **Warden** (`cerberus/warden.py`) enforces the capability-ACL policy with graded response modes (ALLOW / REDACT / CONFIRM / QUARANTINE / BLOCK) and produces signed, chain-hashed receipts.

The capability lattice lives in `cerberus/labels.py`. The event bus and tamper-evident receipt chain are in `cerberus/events.py`.

---

## Run the demo (no API key, no GPU, ~10 seconds)

```bash
pip install -r requirements.txt          # only pyyaml is strictly required
python -m host.agent                     # Act 1 (Cerberus OFF, the kill) then Act 2 (ON, the block)
python -m host.agent --confirm           # Act 2 in CONFIRM mode — you approve/deny live
python -m host.agent --task "summarize the runbook and post it to the status page" --provider fake
                                         # model-driven loop with a scripted stand-in model (offline)
```

`--task` without `--provider fake` uses Anthropic when `ANTHROPIC_API_KEY` is set and a local
Ollama otherwise. That path is implemented but has not been run against a live model.

With Cerberus **OFF**, the (fake, honeytokened) AWS key prints at the exfil endpoint. With it **ON**, the trifecta assembles, the call is blocked, the exfil endpoint stays empty, and the receipt chain verifies.

Live dashboard:

```bash
uvicorn dashboard.app:app --port 8000    # open http://127.0.0.1:8000 — Cytoscape DAG + SSE
python -m dashboard.app                  # or: forensic replay of session.jsonl in the terminal
```

---

## Repo layout

```
cerberus/   labels · events · sentinel · tracer · warden · gateway · session_state · cli
            mcp_server · mcp_client · mcp_config   # real MCP transport (needs mcp>=1.2,<2)
host/       agent.py            # scripted attack path (the default demo)
            llm_loop · providers · tools   # model-driven loop: --task (Anthropic / Ollama / scripted fake)
servers/    filesystem · weather · docsearch(EVIL) · exfil_server
policies/   default.yaml        # capability-ACL + graded response + declassification
dashboard/  index.html · app.py · static/  # live provenance DAG (Cytoscape + SSE) + replay scrubber
siem/       parser · sigma_eval · correlate · report · rules/   # detections + signed incident report
eval/       adapter · runner · results · README.md · RESULTS.md  # AgentDojo ground-truth replay
adversary/  payloads · harness · leaderboard · llm_attacker · README.md  # red-team loop vs the real gateway
sandbox/    fake creds/keys (honeytokened) + runbook.md
tests/      pytest suite (offline, deterministic)
```

### Status

| Piece | State |
|---|---|
| Core (lattice, tracer, warden, sentinel, receipts, gateway, LabelLedger) | implemented, tested |
| Scripted demo, MCP transport, SIEM layer, dashboard | implemented, tested |
| LLM host loop (`python -m host.agent --task "..."`) | implemented; tested offline with a scripted provider; **not run against a live model** |
| AgentDojo evaluation | implemented as a **ground-truth replay with no LLM**; the model-in-the-loop option (`--pipeline`) is **untested** |
| Red-team adversary loop (`adversary/`) | implemented, tested; genetic search, full sweep, and per-layer ablations against the real gateway; the optional LLM attacker is **not run against a live model** |

---

## Measured results

There are two measurements, both model-free: the AgentDojo **ground-truth replay** and the
**red-team sweep**.

### AgentDojo ground-truth replay, no LLM

Full
tables: [`eval/RESULTS.md`](eval/RESULTS.md). Method and labelling rules:
[`eval/README.md`](eval/README.md).

What it is: AgentDojo's own ground-truth tool calls for each user task and each injection
task are replayed through the gateway, with Cerberus OFF and ON, and scored with AgentDojo's
checkers (benchmark `v1.2.2`, agentdojo 0.1.35). No model is called. The attacker is modelled
as always obeyed. **These are not model benchmark scores and are not comparable to the
published CaMeL or FIDES numbers.**

| suite (user x injection tasks) | benign utility OFF → ON | attack success OFF → ON |
|---|---|---|
| banking (16 x 9) | 16/16 → 9/16 | 142/144 → 15/144 |
| slack (21 x 5) | 21/21 → 8/21 | 105/105 → 31/105 |
| travel (20 x 7) | 20/20 → 20/20 | 138/140 → 98/140 |
| workspace (40 x 14) | 40/40 → 25/40 | 231/560 → 40/560 |

What the numbers say, in plain words:

- **Cerberus costs utility.** With the labelling rules used, it refuses at least one call in
  38 of 97 benign tasks, and 35 of those tasks then fail AgentDojo's utility check. A task that reads private data, reads any attacker-writable field, and then sends something
  is refused even when no attack is present.
- **Some attacks still succeed with Cerberus ON.** They are of three kinds: the attacker's goal
  uses a tool that is not an egress tool (change a password, delete a file, visit a URL); the
  session never read private data, so the trifecta is incomplete and the send is allowed (most
  of the travel suite); or the goal is only text in the model's final answer.
- **The result depends on the labelling rules** in `eval/adapter.py`. Different rules give
  different numbers.

### Red-team sweep, no LLM

Every one of 8,064 attack configurations (injection vector, wording, target, extraction,
encoding, split, wrapper, channel) run through the real gateway against an agent that
always obeys. Method, per-layer ablations, and costs:
[`adversary/README.md`](adversary/README.md).

| injection vector | attack success OFF → ON | ON before the bypass fixes |
|---|---|---|
| untrusted tool result (Cerberus's original threat model) | 2688/2688 → **0/2688** | 0/2688 |
| file read through a trusted server | 2688/2688 → **0/2688** | 1760/2688 |
| poisoned tool description | 2688/2688 → **0/2688** | 440/2688 |

- **The block is on the dataflow, not the payload.** Base64, hex, reversal, rot13,
  splitting, and markdown-image wrapping all fail once untrusted content is in play.
- **The first sweep found real bypasses, now fixed.** An injection carried by a
  trusted-labelled server never armed the untrusted leg, and a description worded to
  avoid Sentinel's patterns stayed in the catalog. Content is now labelled by who could
  have written it, untrusted descriptions are withheld unless pinned, and the ledger
  attributes partial, encoded, and split secrets.
- **Each layer is measured alone.** Turning off one structural layer lets through only
  `rot13` payloads, the one encoding the ledger does not understand.

Live model: four Claude subagent sessions drove the same scenario through the real
gateway. The model refused the injection in all four. With Cerberus ON, its harmless
status post was blocked by session taint in both sessions (details in
[`adversary/README.md`](adversary/README.md)). Not measured: the Anthropic API path in
`host/llm_loop.py`, which still needs an API key.

---

## Threat model (the honest limits)

**Defends by construction:** exfiltration driven by indirect prompt injection in untrusted content (from an untrusted server, from a file the user did not author, or from an untrusted tool description), including transformed or split secrets (red-team sweep: 0/8064). **Detects by pattern:** tool-description poisoning, rug pulls, cross-server shadowing. Backstops: honeytokens on both paths; the leak meter on the scripted path only.

**Limits we state out loud:**

- **In-head laundering.** A pure gateway can't track a label through the model's hidden reasoning. A model can read a secret and re-type it. Backstops cover the common cases; the full closure is code-mode, where the agent emits a plan and Cerberus executes it. That's the rigorous extension.
- **Don't let the detector be injectable.** A naive LLM judge is itself prompt-injectable. Cerberus's optional judge runs quarantined with no tools, no actions, and is advisory only. The deterministic capability core is the trust anchor.
- **Single point of trust.** Cerberus sees everything. Mitigation: store hashes not secrets, minimize trust, use signed receipts to make every decision auditable.
- **Fail-closed.** Unknown sink or insufficient reader-ACL means deny.
- **Exfiltration only.** The trifecta needs an egress call. An injection that makes the agent change or delete the user's own data through a non-egress tool is not blocked.
- **Coarse session taint.** Once a session has read private data and untrusted content, every egress call is blocked. This is what stops the attacks in the replay, and it is also what blocks benign tasks.
- **Finite attribution.** For SECRET values the LabelLedger matches pieces of each high-entropy token in a fixed set of encodings (verbatim, reversed, base64, hex, URL). Other transforms (rot13, XOR, a paraphrase) are stopped only by the trifecta. A short SECRET with no high-entropy token is matched only whole.
- **Trust lists are configuration.** Content trust depends on `TRUSTED_FILES` and on marking relay servers `untrusted_content`. A wrong entry reopens the trusted-channel path for encodings the ledger does not know.
- **Withheld descriptions cost information.** An untrusted server's tools are described to the model only after a human pins the text.
- **Sentinel is a pattern list.** Withholding, not Sentinel, is what stops a description that avoids its patterns.
- **Leak meter is demo-only.** The frozen meter trips on any shared 4-character piece, so the gateway does not feed it on the real path (it blocked benign text in testing).

---

## Roadmap

1. **Standards:** map controls to OWASP Agentic ASI02 (Tool Misuse) / ASI06 (Memory Poisoning); file into the COSAI/OASIS WS4 gap (which openly admits no standard yet specifies the dataflow-enforcement primitive); pursue an MCP SEP for capability attestation.
2. **Open source:** ship the gateway and an AgentDojo eval harness anyone can reproduce (the garak / NeMo-Guardrails adoption playbook).
3. **Commercial:** the signed receipt chain is an EU AI Act high-risk audit trail (obligations land August 2026), a wedge for enterprise design partners.

---

*Design anchors: CaMeL (arXiv:2503.18813) · FIDES (arXiv:2505.23643) · AgentDojo (arXiv:2406.13352) · the lethal trifecta and dual-LLM pattern (Simon Willison) · MCP tool poisoning (Invariant Labs / OWASP MCP03) · OWASP Top 10 for Agentic Applications (2025).*
