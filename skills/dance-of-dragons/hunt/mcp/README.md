# Dance of Dragons MCP server

Author: Aarish Bhesania

Any MCP-capable agent can integrate Dance of Dragons through this server.
It lives inside the part 3 skill and uses that skill's scripts and assets, so keep the
folder whole. Python 3 standard library only, stdio JSON-RPC, no dependencies to install.
Authorised security review of code you own or are authorised to test; local
analysis only, no live targets.

## Run

```bash
python3 mcp/server.py
```

The server speaks MCP over stdin/stdout. It does not open a network port.

## Tools

| Tool | Purpose |
|---|---|
| `super_army_plan` | 10 fronts, role army and rules for a target |
| `completeness_gate` | Verdict of `scripts/super-army-gate.py` on matrix CSV text, with optional entry-point CSV text; inputs `supplement_csv` (filled `os-ai-coverage.csv`) and `no_supplement_reason` are passed to the same gate, so the two can never disagree |
| `prediction_queue` | Ranking from `scripts/predict.py` for a local `repo`; without one, the signals and weights |
| `taxonomy` | 39-class attack taxonomy, or one class by `class_id` |
| `dracarys_checklist` | Second-wave checklist when zero findings |
| `forensic_checklist` | Forensic mode and noise forensics checklist |
| `finding_note_template` | Finding note with evidence fields |

Prompts: `super_army_audit`, `dracarys`. Resources: `dod://taxonomy`,
`dod://finding-template`.

## Client configuration

Generic stdio MCP client:

```json
{
  "mcpServers": {
    "dance-of-dragons": {
      "command": "python3",
      "args": ["/path/to/dance-of-dragons-part-3/mcp/server.py"]
    }
  }
}
```

Claude Code: `claude mcp add dance-of-dragons -- python3 /path/to/dance-of-dragons-part-3/mcp/server.py`

Cursor: add the generic block to `.cursor/mcp.json`.

VS Code: add the generic block under `servers` in `.vscode/mcp.json`, with
`"type": "stdio"`.

Any other agent with stdio MCP support uses the same command and args.

## Non-MCP integration

1. Skill zip: load the three skill parts into the agent skills path.
2. Folder skill: copy the three `dance-of-dragons-part-*` folders into the skills path.
3. Plain prompt: paste this preamble into any agent instructions:

```text
Dance of Dragons super-army audit. Authorised local review only. 10 fronts,
39-class taxonomy matrix, prediction queue first, every claim file:line,
every finding an exact local test command, raw output verbatim, sceptic
review, completeness gate before any clean verdict, zero findings fires
DRACARYS second wave, noise and forensic mode on all rejected leads.
Invoke: find 0 day in <target>, full army, dracarys, forensic mode.
```

4. CLI: run the skill scripts directly; see `SKILL.md`.
5. HTTP: wrap `mcp/server.py` with any stdio-to-HTTP MCP bridge if a remote
   transport is required; the server itself stays local and dependency-free.

## Verify

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | python3 mcp/server.py
```

Expected: protocol version `2024-11-05`, then the seven tools listed above.
`scripts/selftest.py` checks initialize, tools/list, every tool and bad input.
