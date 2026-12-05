# gossh-mcp

![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP-6f42c1)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-blue)
![Coverage target](https://img.shields.io/badge/coverage%20target-90%25%2B-brightgreen)

Let an AI run commands on your servers over SSH, without ever handing it your credentials.

## What it does

- You list the servers the AI may use in one config file.
- The AI sees only their names and can run commands on them.
- Keys and secrets stay inside gossh-mcp and are never shown to the AI.

## Why it's simple

- **One config file** holds everything.
- **One secret** controls which clients can connect.
- **No command filtering.** The SSH user's own permissions on the server decide what can run. Give the AI a limited user if you want it limited.

## Quick start

1. Copy `gossh.example.json` to `gossh.json` and fill in your servers and a long random secret.
2. Put your SSH keys in a `keys/` folder.
3. Run `docker compose up -d --build`, or use the published image `ghcr.io/aaronburt/gossh-mcp` (`latest`, or a pinned version such as `1.0`).
4. Connect your AI client to `http://127.0.0.1:8080/` with the header `Authorization: Bearer <your secret>`.

For Claude Code:

```
claude mcp add --transport http gossh http://127.0.0.1:8080/ --header "Authorization: Bearer <your secret>"
```

## What the AI can do

| Tool | Purpose |
|---|---|
| `list_logins` | See which servers are available. |
| `exec` | Run a command on one of them and get back the output and exit code. |

Commands time out after 60 seconds by default, and very long output is cut off, so a runaway command can't hang the server. At most 10 commands run at once (`max_concurrent` in the config). Extra commands wait in a queue, and the result tells the AI how long it waited.

## Good to know

- **Treat the secret like a root password.** Anyone who has it can run whatever your SSH users can.
- By default the port is only reachable from the machine it runs on. Add a reverse proxy with HTTPS if you need remote access.
- Commands run in the SSH user's login shell (falling back to `sh`), so that shell's syntax and messages apply.
- A command that hits its time limit comes back with `timed_out: true` and whatever output it produced. The server then kills the command's process group on the remote host. Commands that start their own session (`setsid`, daemons) can survive, and the cleanup assumes a Linux-style `sh` and `kill` on the host.
- If the AI client cancels a call, the command is stopped the same way. Merely dropping the HTTP connection does not cancel it, so it keeps running until it finishes or times out.
- Output is treated as text. If it is cut at the size limit, it is cut on a character boundary, and any bytes that aren't valid UTF-8 show up as `\ufffd`.
- Server identities are pinned in the config, so a swapped or spoofed server is refused.
- Every command is logged exactly as the AI wrote it, with its login, exit code and timing. Credentials are never logged.

## Contributing

Run `go test -cover ./...`. The project aims for 90%+ coverage.

## Versions

Versions are `MAJOR.MINOR`. Every merge to `main` publishes the next minor (`1.0`, `1.1`, ...) as an image tag and a git tag. To start a new major version, change the number in `VERSION`; the minor then restarts at 0.

## License

MIT
