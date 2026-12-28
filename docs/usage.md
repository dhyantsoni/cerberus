# Usage

Run every command from the repository root.

## Install

```bash
pip install -e ".[all]"        # demo, dashboard, MCP, model loop, and tests
pip install -e ".[eval]"       # adds AgentDojo
pip install -e ".[redteam]"    # adds matplotlib for the red-team chart
```

On Windows, set `PYTHONUTF8=1`.

## Demo

```bash
python -m host.agent              # Cerberus off, then on
python -m host.agent --confirm    # you approve or deny the call at the prompt
```

## Dashboard

```bash
uvicorn dashboard.app:app --port 8000
```

Open http://127.0.0.1:8000 and select **Run scenario**. Then try the following:

- Turn Cerberus off and run it again to see the fake key arrive at the sink.
- Set the policy to `CONFIRM` and answer the approval prompt.
- Select **Tamper with a receipt** and watch the chain check fail.
- Select **Load session** and drag the slider to replay the run.

The dashboard has no authentication. Keep it on localhost.

## Use it with an MCP client

Cerberus is an MCP server over stdio:

```bash
python -m cerberus.mcp_server
```

For Claude Desktop, copy the entry in
[`examples/claude_desktop_config.json`](../examples/claude_desktop_config.json) into your
config file and set `cwd` to the absolute path of this repository. The file is at:

- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`

Cursor uses the same format in `.cursor/mcp.json`.

By default this serves the demo tools. To put your own MCP servers behind Cerberus, describe
them in [`servers/servers.yaml`](../servers/servers.yaml) and set:

```bash
CERBERUS_SERVERS=servers/servers.yaml python -m cerberus.mcp_server
```

Each entry says whether the server is trusted, whether it can send data out, and how
sensitive its results are. The comments in that file explain every field. In MCP mode there is
no approval prompt, so `CONFIRM` always denies.

Cerberus needs version 1 of the MCP SDK (`mcp>=1.2,<2`).

## Run a model behind Cerberus

```bash
python -m host.agent --provider fake \
    --task "summarize the runbook and post it to the status page"
```

`fake` is a scripted stand-in that needs no API key. Without `--provider`, the loop uses
Anthropic if `ANTHROPIC_API_KEY` is set and a local Ollama otherwise. Choose a model with
`--model`. The Anthropic and Ollama paths have only been tested offline.

## Check a session log

```bash
cerberus-verify session.jsonl
cerberus-verify session.jsonl --expect-head <hash>
python -m siem.cli analyze session.jsonl --report incident_report.md
```

## Reproduce the measurements

```bash
python -m adversary.attacker --sweep --layers     # red-team sweep, about 3 minutes
python -m eval.agentdojo_runner --suite all       # AgentDojo replay, about 4 minutes
```

Read [adversary/README.md](../adversary/README.md) and [eval/README.md](../eval/README.md)
before you quote a number.

## Policy

`policies/default.yaml` sets the response when the trifecta forms and when a value may not
flow to a sink. [architecture.md](architecture.md#how-a-call-is-decided) lists the modes.
