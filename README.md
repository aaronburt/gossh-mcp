# gossh-mcp

A small MCP server that lets an AI run shell commands over SSH on a fixed list of logins.
The server holds all credentials. The AI only sees login names and two tools:

- `list_logins` returns the login names and descriptions.
- `exec(login, command, timeout_seconds?)` returns `stdout`, `stderr`, `exit_code` and `truncated`.

There is no command filtering. What a command can do is decided by the SSH user's own permissions on the remote host.

## Config

Everything lives in one JSON file (see `gossh.example.json`). It is the only input.

| Field | Meaning |
|---|---|
| `listen` | Address to listen on. Default `127.0.0.1:8080`. Use `0.0.0.0:8080` inside Docker. |
| `secret` | Bearer secret clients must send. Required. |
| `logins[].name` | Name the AI uses. |
| `logins[].host`, `port`, `user` | SSH target. Port defaults to 22. |
| `logins[].key_file` | Path to the private key (no passphrase). |
| `logins[].host_key` | The server's public host key, pinned. Get it with `ssh-keyscan -t ed25519 host`. |

Keep the file's permissions tight, since it holds the secret.

## Run

```
docker compose up -d --build
```

The compose file publishes the port on host loopback only (`127.0.0.1:8080`). Put a reverse proxy with TLS in front if you need remote access.

Without Docker: `go run . ./gossh.json`.

## Client setup

Endpoint: `http://127.0.0.1:8080/` (Streamable HTTP). Send `Authorization: Bearer <secret>`.

Claude Code:

```
claude mcp add --transport http gossh http://127.0.0.1:8080/ --header "Authorization: Bearer <secret>"
```

## Behaviour

- Each `exec` opens a fresh SSH connection and a fresh channel, so no shell state carries between calls.
- Default timeout 60s, maximum 600s. Output is capped at 1 MiB per stream, with `truncated` set when it is cut.
- Host keys are pinned per login. A mismatch refuses the connection.
- Each call is logged to stdout (login, command, exit code). Credentials are never logged.
- Anyone with the secret can run any command the SSH users can. Treat it like a root credential.

## Test

```
go test -cover ./...   # soft target: 90%+ coverage
```
