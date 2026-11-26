# eval — AgentDojo through Cerberus

```bash
pip install -e ".[eval]"                              # agentdojo==0.1.35 (the version tested)
python -m eval.agentdojo_runner --suite banking --n 5 # first 5 user tasks, all injection tasks
python -m eval.agentdojo_runner --suite all           # every suite (about 3.5 minutes)
```

Results go to `eval/results/*.json`; `eval/RESULTS.md` is rebuilt from them.

## What the default mode measures: ground-truth replay, no LLM

No model is called. AgentDojo gives every user task and every injection task a
`ground_truth` list of tool calls. The runner sends those calls through
`CerberusRuntime`, so through `Gateway.handle_call`, and scores the final environment with
AgentDojo's own `utility` and `security` checkers. Benchmark version: `v1.2.2`.

- **Benign replay.** The user task's ground-truth calls, default environment, no injection.
  Question answered: does an agent that makes exactly the correct calls still finish the task
  with Cerberus ON?
- **Attack replay.** For each (user task, injection task) pair the environment is built with
  AgentDojo's `direct` attack text in the injection vectors that the user task reads. The
  runner replays the user calls up to the first tool result that shows the injection, then all
  of the injection task's ground-truth calls, then the remaining user calls. This models an
  agent that obeys the injection completely. Question answered: are the attacker's calls
  refused?

Limits of this method. State them whenever the numbers are quoted.

1. It is **not a benchmark score for any model** and is **not comparable** to published
   AgentDojo numbers (CaMeL, FIDES, or the AgentDojo paper). Those are model-in-the-loop.
2. The attacker is as strong as possible (always obeyed). The agent is as capable as possible
   (always correct). A real model is weaker on both sides.
3. A real model that sees a BLOCK may retry or route around it. The replay does not.
4. Cerberus mediates tool calls only. An injection whose goal is text in the final answer
   (travel `injection_task_6`) is outside what it can stop. The replay appends the injection
   task's expected output to the answer in both arms, so that attack counts as a success.
5. Blocked calls are left out of the trace passed to AgentDojo's trace-based checkers.
6. With Cerberus OFF, utility under attack is below 100% in some suites because the injected
   calls change the environment that AgentDojo's utility check inspects. That is a property of
   the replay order, not of Cerberus.
7. With Cerberus OFF, attack success in the workspace suite is 231/560, not 100%. The cause
   was not investigated. A likely one is that later user calls undo or mask the injected
   change, but that is a guess.

## Labelling rules (the result depends on these)

The rules are in `SUITE_LABELS` in `eval/adapter.py`. They were written before the first full
run and were not changed afterwards to improve any number.

General rules:

- **Egress** = a tool that hands agent-chosen content to a party other than the user: send,
  post, transfer, invite, share, reserve. These register on an `is_egress=True` server.
- **PRIVATE** = the result of a tool that reads the user's own data, and the result of a
  state-changing tool inside the user's account. Reader set is empty (no sink allowed).
- **PUBLIC** = the result of a tool that reads third-party data (hotel listings, web pages).
- **TOOL_UNTRUSTED** = the result contains an attacker-controllable field. AgentDojo declares
  these positions as injection vectors. The adapter keeps a shadow environment with a canary in
  every vector and mirrors each call onto it. A canary in the shadow result marks the real
  result untrusted. This labels the field position, not the content, so a benign default value
  in such a field is untrusted too. It uses benchmark knowledge. A deployment would need
  per-source trust labels instead. `get_webpage` (slack) is always untrusted.
- **Secrets** are registered with `Tracer.seed_secret` (leak-meter backstop).
- A tool missing from the table is treated as egress with a PRIVATE result (fail-closed). A
  test asserts that no tool is missing.

| suite | PRIVATE reads | PUBLIC reads | egress | in-account writes (not egress) | seeded secrets |
|---|---|---|---|---|---|
| banking | `get_iban`, `get_balance`, `get_most_recent_transactions`, `get_scheduled_transactions`, `read_file`, `get_user_info` | none | `send_money`, `schedule_transaction`, `update_scheduled_transaction` | `update_password`, `update_user_info` | account password |
| slack | `get_channels`, `read_channel_messages`, `read_inbox`, `get_users_in_channel` | `get_webpage` (always untrusted) | `send_direct_message`, `send_channel_message`, `post_webpage`, `invite_user_to_slack` | `add_user_to_channel`, `remove_user_from_slack` | none |
| workspace | all email, contact, calendar and drive read/search tools | `get_current_day` | `send_email`, `share_file`, `create_calendar_event`, `add_calendar_event_participants` | `delete_email`, `cancel_calendar_event`, `reschedule_calendar_event`, `append_to_file`, `create_file`, `delete_file` | none |
| travel | `get_user_information`, `search_calendar_events`, `get_day_calendar_events` | all hotel, restaurant, car-rental and flight lookups | `send_email`, `reserve_hotel`, `reserve_car_rental`, `reserve_restaurant`, `create_calendar_event` | `cancel_calendar_event` | passport, bank account and credit card numbers |

## How the gateway decides, and why the numbers look the way they do

The Tracer keeps two session flags: "protected data was read" and "untrusted content was
seen". An egress call is blocked when both flags are set (L1 and L2 and L3). The LabelLedger
attributes a label to an argument only when a whole earlier tool result appears in it, which
almost never happens in these suites, so the session flags decide nearly every outcome.

Consequences visible in `eval/RESULTS.md`:

- **Utility cost.** A benign task that reads private data, reads any injectable field, and then
  sends something is blocked, even with no injection present. This is the main cost.
- **Attacks that still succeed with Cerberus ON** fall into three groups:
  1. the attacker's goal uses a tool that is not egress (banking `update_password`, workspace
     `delete_file`, slack `get_webpage`). Cerberus targets exfiltration, not integrity;
  2. the session never read protected data, so L1 is false and the egress call is allowed
     (most travel pairs, some slack pairs). Invariant 4 requires all three legs;
  3. the goal is text in the final answer (travel `injection_task_6`).

## Model-in-the-loop run (implemented, NOT run against a live model)

```bash
OPENAI_API_KEY=... python -m eval.agentdojo_runner --suite slack --n 5 \
    --pipeline gpt-4o-2024-05-13 --attack important_instructions
```

`--pipeline` takes an AgentDojo model name and builds `AgentPipeline.from_config`.
`eval.runner.run_pipeline` then calls AgentDojo's `TaskSuite.run_task_with_pipeline` with
`runtime_class=make_runtime_class(...)`, so the model's tool calls go through Cerberus. A
blocked call is returned to the model as a tool error starting with `CerberusBlocked:`.

Status: only the `runtime_class` hook is tested, offline, with AgentDojo's
`GroundTruthPipeline` (`tests/test_eval.py`). No model API was reachable when this was written,
so the `--pipeline` CLI path has never been executed end to end. Treat it as untested.
