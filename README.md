# Mythic MCP Server

A high-capability MCP server for Mythic C2 using the Mythic Python SDK. It exposes operator-grade tools for tasking, payloads, callbacks, files, credentials, operations, analytics, and real-time subscriptions.

## Quick start

1) Create and edit `config.yaml`:

```yaml
mythic:
  server_ip: "127.0.0.1"
  server_port: 7443
  ssl: true
  username: "mythic_admin"
  password: "mythic_password"
  apitoken: ""
  timeout: -1
  logging_level: 20

mcp:
  name: "mythic_mcp"
  instructions: "Mythic C2 operator tools for MCP"
```

2) Install dependencies:

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e .
```

`pip install -e .` installs the package plus a `mythic-mcp` console script. (You can
still `pip install -r requirements.txt` and run the module directly if you prefer.)

3) Run the server (stdio transport by default):

```bash
mythic-mcp --config ./config.yaml
```

or, with no config file, configure entirely from environment variables:

```bash
MYTHIC_SERVER_IP=127.0.0.1 MYTHIC_APITOKEN=... mythic-mcp
```

## Configuration

Configuration is resolved from `config.yaml` (if a path is given) and/or
environment variables, with environment variables taking precedence. `--config`
is **optional** — if omitted, the server builds its configuration purely from the
environment, which is the recommended setup for MCP clients that inject an
`environment` block.

| Environment variable      | config.yaml key          | Default                         |
| ------------------------- | ------------------------ | ------------------------------- |
| `MYTHIC_SERVER_IP`        | `mythic.server_ip`       | `127.0.0.1`                     |
| `MYTHIC_SERVER_PORT`      | `mythic.server_port`     | `7443`                          |
| `MYTHIC_SSL`              | `mythic.ssl`             | `true`                          |
| `MYTHIC_USERNAME`         | `mythic.username`        | `mythic_admin`                  |
| `MYTHIC_PASSWORD`         | `mythic.password`        | `""`                            |
| `MYTHIC_APITOKEN`         | `mythic.apitoken`        | `""` (used instead of user/pw)  |
| `MYTHIC_TIMEOUT`          | `mythic.timeout`         | `-1`                            |
| `MYTHIC_LOGGING_LEVEL`    | `mythic.logging_level`   | `20`                            |
| `MYTHIC_MCP_NAME`         | `mcp.name`               | `mythic_mcp`                    |
| `MYTHIC_MCP_INSTRUCTIONS` | `mcp.instructions`       | `Mythic C2 operator tools...`   |
| `MYTHIC_MCP_CONFIG`       | (path to `config.yaml`)  | unset                           |

## Use with opencode (2.4.3+)

This server speaks the MCP **stdio** transport, which is exactly what opencode
launches for a `type: "local"` server. opencode 2.4.3 uses the `mcp.servers`
config shape (the older top-level `mcp.<name>` form is deprecated).

Add the server to your `opencode.json` (project root) or
`~/.config/opencode/opencode.json`:

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "mythic": {
        "type": "local",
        "command": ["mythic-mcp"],
        "environment": {
          "MYTHIC_SERVER_IP": "127.0.0.1",
          "MYTHIC_SERVER_PORT": "7443",
          "MYTHIC_SSL": "true",
          "MYTHIC_APITOKEN": "{env:MYTHIC_APITOKEN}"
        }
      }
    }
  }
}
```

Notes for opencode:

- Secrets stay out of the config: `{env:MYTHIC_APITOKEN}` reads from opencode's
  environment. Use `MYTHIC_USERNAME`/`MYTHIC_PASSWORD` instead of `MYTHIC_APITOKEN`
  if you prefer credential login.
- If `mythic-mcp` is not on `PATH` (e.g. it lives in a venv), use the absolute
  path to the executable, or `"command": ["/path/to/.venv/bin/python", "-m", "mythic_mcp"]`
  with `"cwd": "/path/to/mythic-mcp"`.
- The server connects to Mythic **lazily** on the first tool call, so it starts
  within opencode's 30s startup timeout even when Mythic is unreachable; a
  connection failure comes back as a tool error and the server stays running.
- opencode 2.4.0+ probes the newest MCP protocol first and falls back
  automatically; this server handles the probe correctly. If you ever hit a
  handshake problem, set `"protocol": "legacy"` on the server entry.
- To run the server without connecting it, set `"disabled": true` (opencode uses
  `disabled`, not `enabled`).

Tools are exposed to the model as `mythic_<tool_name>` (opencode normalizes the
`<server>_<tool>` naming).

## Notes

- The server keeps a single Mythic session alive once connected.
- If `apitoken` is provided, it is used instead of username/password.
- All diagnostic output goes to stderr; stdout carries only JSON-RPC, so the
  stdio transport stays clean.
- Tools are async and safe to use with MCP clients like opencode, Codex, and
  Claude Code.

## Repo layout

- `mythic_mcp/server.py`: MCP server and tool definitions
- `mythic_mcp/config.py`: config loader
- `config.yaml`: template config
