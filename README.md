# spoolctl

Pure-Go, zero-dependency companion CLI and behind-NAT pull agent for [spoolhook.dev](https://spoolhook.dev).

## Install

```sh
go install github.com/dnoe/spoolctl/cmd/spoolctl@latest
```

## Behind-NAT Pull Bridge

Forward encrypted webhooks from a SpoolHook `pull` queue to an internal ERP or localhost server without opening inbound firewall ports:

```sh
spoolctl pull \
  --api-url https://api.spoolhook.dev \
  --api-key sh_live_... \
  --queue q_01J... \
  --forward http://localhost:8080/webhooks \
  --concurrency 4
```

## Tools

- `spoolctl send` — send HMAC-signed JSON webhooks (`spoolhook`, `hmac_hook`, `hmac_stripe`, `hmac_github`, `hmac_shopify`)
- `spoolctl dlq list|replay|delete` — inspect, replay, or purge dead-lettered events
- `spoolctl dedupe-test` — test JSONPath dedupe/ordering expressions (`$.po_number+$.vendor_id`) offline
- `spoolctl verify` — verify HMAC signatures offline
- `spoolctl mcp` — stdio JSON-RPC MCP server for local developer workflows

## License

MIT
