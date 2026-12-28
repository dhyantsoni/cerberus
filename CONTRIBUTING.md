# Contributing

## Setup

```bash
pip install -e ".[all]"
python -m pytest
ruff check .
python -m host.agent
```

All three checks must pass before you open a pull request. The tests run offline.

## Rules for security code

- Keep the [invariants](docs/architecture.md#invariants).
- `labels.py`, `tracer.py`, `warden.py`, `sentinel.py`, and `events.py` in `cerberus/` are the
  stable core. Prefer to extend `gateway.py` or `session_state.py`. Explain any core change in
  the pull request.
- Do not change the fields of existing events or receipts, or the signatures of
  `Gateway.handle_call` and `Gateway.list_tools`. The dashboard, detections, and saved logs
  depend on them.
- Add a test that fails without your change.
- If you change how calls are labelled or decided, run the red-team sweep and the AgentDojo
  replay again and update the published numbers.

## Open work

- Port the MCP transport to version 2 of the MCP SDK.
- Give the leak meter a threshold so it can run outside the demo.
- Resolve `CONFIRM` for reader-ACL violations inside the Warden, so that the receipt records
  the final answer. The gateway asks for approval today, but the receipt says `CONFIRM`.
- Run the model loop and the AgentDojo pipeline against live models.
- Reduce how many legitimate tasks are blocked, for example with taint that is narrower than
  the whole session.
