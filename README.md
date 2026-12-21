# Tesen

Tesen is a lightweight, standalone Docker manager in a single Go binary with an embedded web UI. It is designed for a single host (with optional remote Agent nodes), mobile-first, with no external database.

## Features

- Container list with live CPU/memory/traffic/IO, start/stop/restart, logs (structured, searchable, copy/clear), terminal, inspect, delete, batch operations
- Image management, update checks, pull-and-recreate with rollback, dangling/unused image cleanup
- Compose project list/edit/start/stop, file manager confined to the stack directory
- Navigation dashboard (one card per container, folded port entries), system overview
- Agent nodes: run the same image in Agent mode on remote hosts; node expiry/renewal cycle/cost and in/out traffic statistics
- Telegram bot command control (Dockter-compatible commands), resource alerts and health patrol via Telegram/webhook
- Admin-password gated (first-run setup), dark/light themes, mobile compact cards

## Quick start

```bash
cp docker-compose.example.yml docker-compose.yml
# edit volume paths for your host, then:
docker compose up -d --build
```

Open `http://<host>:8420/` and set the admin password on first run.

> ⚠️ Tesen mounts `/var/run/docker.sock`, which grants full Docker control over the host. The web UI is admin-password gated; still, only expose it on a trusted network or behind a reverse proxy with TLS.

## Agent mode

On a remote host, run the same image with `AGENT_MODE=1` and a long `AGENT_TOKEN`, then add the node in the Agent page. The Agent page can auto-generate a token and a ready-to-copy `docker run` command. Prefer LAN/VPN exposure for Agent ports.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `AGENT_MODE` | unset | `1` runs token-authenticated Agent API only |
| `AGENT_TOKEN` | unset | Agent bearer token (required in Agent mode) |
| `SELF_NAME` | `tesen` | Own container name (self-operation warnings) |
| `TZ` | system | Timezone for log display |

Data (admin credentials, settings, Telegram config, nodes) is stored under `/data` inside the container; mount a volume there to persist.

## License

MIT
