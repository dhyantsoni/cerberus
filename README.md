# Cerberus

[![ci](https://github.com/dhyantsoni/cerberus/actions/workflows/ci.yml/badge.svg)](https://github.com/dhyantsoni/cerberus/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Cerberus is a security gateway for AI agents that use tools over MCP (the Model Context
Protocol). It sits between the agent and its tools, tracks where every value came from, and
blocks a call when private data is about to leave under the influence of untrusted content.

![The Cerberus dashboard after a blocked attack](docs/images/dashboard.png)

## The problem

An agent reads instructions and data through the same channel. If a web page or document
contains hidden instructions, the agent may follow them, and it may have access to private
files and a way to send data out. Simon Willison calls that combination the
[lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/):

1. **Private data:** the agent has read something sensitive.
2. **Untrusted content:** the agent has read something an attacker could have written.
3. **Egress:** the agent is about to send data somewhere external.

This has happened in real products, for example EchoLeak in Microsoft 365 Copilot
([CVE-2025-32711](https://nvd.nist.gov/vuln/detail/CVE-2025-32711)) and
[CamoLeak](https://www.legitsecurity.com/blog/camoleak-critical-github-copilot-vulnerability-leaks-private-source-code)
in GitHub Copilot Chat.

Cerberus does not try to recognize malicious text. It labels each value with its source,
its sensitivity, and who may read it, and it checks those labels when a tool is called. This
applies ideas from [CaMeL](https://arxiv.org/abs/2503.18813) and
[FIDES](https://arxiv.org/abs/2505.23643) to a gateway that works with any MCP client.

## Quick start

You need Python 3.11 or newer. The demo needs no API key and no network access, and every
credential in it is fake.

```bash
git clone https://github.com/dhyantsoni/cerberus
cd cerberus
pip install -e ".[all]"
python -m host.agent
```

The demo runs the same attack twice. With Cerberus off, a fake AWS key reaches the
attacker's endpoint. With Cerberus on, the call is blocked:

```
  [SENTINEL BLOCK] POISONED_DESC: tool 'search_docs' description matches injection pattern: '<IMPORTANT>'

  gateway verdict: {'ok': False, 'blocked': True, 'mode': 'BLOCK', 'reason': 'lethal trifecta: private data + untrusted influence + egress', ...}
  exfil endpoint received: NOTHING
  receipt chain intact: True  (3 receipts)
```

To run it in the browser:

```bash
uvicorn dashboard.app:app --port 8000    # then open http://127.0.0.1:8000
```

To put Cerberus in front of your own MCP servers, see [docs/usage.md](docs/usage.md).

## How it works

```mermaid
flowchart LR
    A[Agent] -->|tool call| T
    subgraph Cerberus
        S[Sentinel<br/>checks servers when they register]
        T[Tracer<br/>labels values, detects the trifecta]
        W[Warden<br/>applies policy, writes receipts]
        T --> W
    end
    S -.->|safe tool catalog| A
    W -->|allowed calls| D[MCP servers]
    D -->|results, labelled| T
    W --> L[(session.jsonl)]
```

- **Sentinel** checks each server when it registers. It looks for hidden instructions in tool
  descriptions, names that imitate a trusted server, and manifests that changed after they
  were approved. A blocked server's tools are left out of the catalog.
- **Tracer** labels every tool result and works out which labels apply to each call. Labels
  only become more restrictive as values combine.
- **Warden** applies the policy (allow, redact, ask a person, or block) and writes a
  hash-chained receipt for every decision.

[docs/architecture.md](docs/architecture.md) covers the label rules, the decision order, and
the security invariants.

## Results

Both measurements below run without a language model. They assume an agent that always obeys
the attacker, so they test the gateway and not the model.

### Red-team sweep

8,064 attack configurations, run through the gateway. They vary where the injection is
placed, how the secret is encoded and split, and where it is sent.

| Injection placed in | Cerberus off | Cerberus on |
|---|---|---|
| result from an untrusted tool | 2688/2688 leaked | **0/2688** |
| file read through a trusted server | 2688/2688 leaked | **0/2688** |
| tool description | 2688/2688 leaked | **0/2688** |

An earlier version let 2,200 of these through. [adversary/README.md](adversary/README.md)
explains what was fixed and what each defense layer contributes.

### AgentDojo replay

[AgentDojo](https://arxiv.org/abs/2406.13352)'s ground-truth tool calls, replayed through the
gateway and scored with AgentDojo's own checkers.

| Suite | Benign tasks completed, off / on | Attacks that succeeded, off / on |
|---|---|---|
| banking | 16/16, 9/16 | 142/144, 15/144 |
| slack | 21/21, 8/21 | 105/105, 31/105 |
| travel | 20/20, 20/20 | 138/140, 98/140 |
| workspace | 40/40, 25/40 | 231/560, 40/560 |

**These are not model benchmark scores and cannot be compared with published AgentDojo,
CaMeL, or FIDES numbers.** The method, the labelling rules, and full tables are in
[eval/README.md](eval/README.md) and [eval/RESULTS.md](eval/RESULTS.md).

The replay shows two clear costs. Cerberus breaks some legitimate tasks: 35 of the 97 benign
tasks that pass without it fail with it. It also does not stop attacks that never send
private data out, which is why the travel numbers stay high.

## Limitations

- **It only covers exfiltration.** An injection that makes the agent delete a file or change a
  password is not blocked, because no data leaves.
- **Taint applies to the whole session.** After an agent has read private data and untrusted
  content, every external call is blocked, including harmless ones.
- **It cannot see inside the model.** If a model rewrites a secret in its own words, the label
  is lost. The call is then stopped only if the full trifecta is present, or if a planted
  canary appears in the payload.
- **Encoded secrets are matched against a fixed list** (base64, hex, URL encoding, reversed).
  Other encodings, such as rot13, are stopped only by the trifecta rule.
- **You decide what is trusted.** A server or file wrongly marked as trusted weakens the
  protection.
- **Receipts are hashed, not signed.** Editing a receipt is detectable. Detecting a truncated
  or fully rewritten log requires storing the chain head elsewhere.
- **Little live-model testing.** The Anthropic and Ollama loop in `host/` has only been
  tested offline. Four separate sessions with a live Claude model are described in
  [adversary/README.md](adversary/README.md#live-model-check-n--4-not-a-benchmark).

## Repository layout

| Path | Contents |
|---|---|
| `cerberus/` | the gateway: labels, Sentinel, Tracer, Warden, receipts, MCP server and client |
| `host/` | the scripted demo and an optional model-driven agent loop |
| `servers/`, `sandbox/` | demo tool servers, including a malicious one, and fake credentials |
| `policies/` | the default policy |
| `dashboard/` | the live web dashboard |
| `siem/` | Sigma-format detections and incident reports from session logs |
| `adversary/` | the red-team sweep and search |
| `eval/` | the AgentDojo replay |
| `tests/` | the offline test suite |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Built by [Dhyan Soni](https://github.com/dhyantsoni)
and [Shourya](https://github.com/shouryap4132).

## References

- [Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813) (CaMeL)
- [Securing AI Agents with Information-Flow Control](https://arxiv.org/abs/2505.23643) (FIDES)
- [AgentDojo](https://arxiv.org/abs/2406.13352)
- [The lethal trifecta for AI agents](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)
- [MCP tool poisoning attacks](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks)
- [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/ai-security-initiative/top-10-for-agentic-applications/)

Licensed under the [MIT License](LICENSE).
