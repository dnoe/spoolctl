# spoolctl

Pure-Go, zero-CGO companion CLI and behind-NAT pull agent for [spoolhook.dev](https://spoolhook.dev).

## Install

```sh
go install github.com/dnoe/spoolctl/cmd/spoolctl@latest
```

## Behind-NAT Pull Bridge

Forward encrypted webhooks from a SpoolHook `pull` queue to an internal ERP, local hot folder, or SQL database without opening inbound firewall ports:

```sh
# HTTP forwarding
spoolctl pull \
  --api-url https://api.spoolhook.dev \
  --api-key sh_live_... \
  --queue q_01J... \
  --forward http://localhost:8080/webhooks \
  --concurrency 4

# Atomic hot-folder directory sink
spoolctl pull \
  --api-key sh_live_... \
  --queue q_01J... \
  --sink-dir /var/spool/inbound \
  --sink-filename-template '{timestamp_ms}_{event_id}{ext}' \
  --sink-ext .json

# Pure-Go SQL sink (postgres://, mysql://, sqlserver://, sqlite://)
spoolctl pull \
  --api-key sh_live_... \
  --queue q_01J... \
  --sink-sql 'sqlite:///var/lib/spoolctl/events.db' \
  --sink-sql-table spoolhook_events \
  --sink-sql-auto-create
```

## Dead-Letter Queue (DLQ)

```sh
# Breakdown by HTTP status, error message, and age
spoolctl dlq stats --queue q_01J...

# Filtered list
spoolctl dlq list --queue q_01J... --status-code 503 --error-contains timeout --limit 50

# Preview matching events without re-enqueuing
spoolctl dlq replay --queue q_01J... --status-min 500 --status-max 599 --dry-run

# Delete a single event
spoolctl dlq delete --queue q_01J... --event evt_01J...
```

## Tools

- `spoolctl send` — send HMAC-signed JSON webhooks (`spoolhook`, `hmac_hook`, `hmac_stripe`, `hmac_github`, `hmac_shopify`)
- `spoolctl dlq list|stats|replay|delete` — inspect stats, filter, replay (with `--dry-run`), or delete dead-lettered events
- `spoolctl dedupe-test` — test JSONPath dedupe/ordering expressions (`$.po_number+$.vendor_id`) offline
- `spoolctl verify` — verify HMAC signatures offline
- `spoolctl mcp` — stdio JSON-RPC MCP server for local developer workflows

## License

MIT

## GitHub Action

Verify HMAC webhook signatures or JSONPath dedupe expressions offline in CI:

```yaml
- uses: dnoe/spoolctl@main
  with:
    command: dedupe-test
    expr: "$.po_number+$.vendor_id"
    input: "fixtures/event.json"
```
