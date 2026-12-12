package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/dnoe/spoolctl/internal/client"
	"github.com/dnoe/spoolctl/internal/jsonpath"
	"github.com/dnoe/spoolctl/internal/mcp"
	"github.com/dnoe/spoolctl/internal/puller"
	"github.com/dnoe/spoolctl/internal/sig"
)

var (
	version = "0.1.0"
	commit  = "dev"
)

type headerFlags []string

func (h *headerFlags) String() string { return strings.Join(*h, ", ") }
func (h *headerFlags) Set(v string) error {
	*h = append(*h, v)
	return nil
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, in io.Reader, out, errOut io.Writer) int {
	if len(args) == 0 {
		printUsage(errOut)
		return 2
	}
	switch args[0] {
	case "version", "--version", "-v":
		fmt.Fprintf(out, "spoolctl %s (%s)\n", version, commit)
		return 0
	case "help", "--help", "-h":
		printUsage(out)
		return 0
	case "pull":
		return runPull(args[1:], out, errOut)
	case "dlq":
		return runDLQ(args[1:], out, errOut)
	case "send":
		return runSend(args[1:], in, out, errOut)
	case "dedupe-test":
		return runDedupeTest(args[1:], in, out, errOut)
	case "verify":
		return runVerify(args[1:], in, out, errOut)
	case "mcp":
		if err := mcp.Serve(in, out, version); err != nil {
			fmt.Fprintf(errOut, "mcp error: %v\n", err)
			return 1
		}
		return 0
	default:
		fmt.Fprintf(errOut, "unknown command %q\n", args[0])
		printUsage(errOut)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, `spoolctl — encrypted webhook spool pull agent, DLQ CLI, and offline verifier

Usage:
  spoolctl pull        --queue <id> --forward <url> [flags]
  spoolctl dlq         <list|replay|delete> --queue <id> [flags]
  spoolctl send        --url <url> --data <json> [flags]
  spoolctl dedupe-test --expr '$.po_number+$.vendor_id' [--input file.json]
  spoolctl verify      --preset <spoolhook|hmac_hook|hmac_stripe|hmac_github|hmac_shopify> --secret <s> --sig <hdr>
  spoolctl mcp         Run offline JSON-RPC MCP server on stdio
  spoolctl version     Print version

Environment:
  SPOOLHOOK_URL        Default API base URL (default: https://api.spoolhook.dev)
  SPOOLHOOK_API_KEY    Default tenant bearer API key
`)
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func runPull(args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	fs.SetOutput(errOut)
	apiURL := fs.String("api-url", envOr("SPOOLHOOK_URL", "https://api.spoolhook.dev"), "SpoolHook API URL")
	apiKey := fs.String("api-key", envOr("SPOOLHOOK_API_KEY", ""), "SpoolHook API key")
	queueID := fs.String("queue", "", "Queue ID")
	forwardURL := fs.String("forward", "", "Local/target HTTP URL to forward webhooks to")
	forwardSecret := fs.String("forward-secret", "", "Optional HMAC secret for re-signing forwarded requests")
	conc := fs.Int("concurrency", 4, "Concurrent forward workers")
	waitSec := fs.Int("wait-sec", 20, "Long-poll wait seconds (0-25)")
	visTimeout := fs.Int("visibility-timeout", 60, "Lease visibility timeout seconds")
	retryDelay := fs.Int64("retry-delay", 15, "Nack delay seconds on target failure")
	once := fs.Bool("once", false, "Pull until queue is drained and exit")
	allowInsecure := fs.Bool("allow-insecure-http", false, "Allow plain http:// for non-loopback --api-url (unsafe)")
	var hdrs headerFlags
	fs.Var(&hdrs, "header", "Extra header Key:Value forwarded to target (repeatable)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "pull: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if *waitSec < 0 || *waitSec > 25 {
		fmt.Fprintln(errOut, "pull: --wait-sec must be between 0 and 25")
		return 2
	}
	if strings.TrimSpace(*queueID) == "" || strings.TrimSpace(*forwardURL) == "" || strings.TrimSpace(*apiKey) == "" {
		fmt.Fprintln(errOut, "pull requires --api-key (or SPOOLHOOK_API_KEY), --queue, and --forward")
		return 2
	}
	extra := make(map[string]string)
	for _, h := range hdrs {
		kv := strings.SplitN(h, ":", 2)
		if len(kv) != 2 {
			fmt.Fprintf(errOut, "invalid --header %q (expected Key:Value)\n", h)
			return 2
		}
		extra[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cli := client.New(*apiURL, *apiKey)
	cli.AllowInsecureHTTP = *allowInsecure
	st, err := puller.Run(ctx, puller.Config{
		Client:            cli,
		QueueID:           *queueID,
		ForwardURL:        *forwardURL,
		ForwardSecret:     *forwardSecret,
		ExtraHeaders:      extra,
		Concurrency:       *conc,
		WaitSec:           *waitSec,
		VisibilityTimeout: *visTimeout,
		RetryDelaySec:     *retryDelay,
		Once:              *once,
		Log:               slog.New(slog.NewTextHandler(errOut, nil)),
	})
	if err != nil {
		fmt.Fprintf(errOut, "pull error: %v\n", err)
		return 1
	}
	enc := json.NewEncoder(out)
	_ = enc.Encode(st)
	return 0
}

func runDLQ(args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errOut, "dlq subcommand required: list | replay | delete")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("dlq "+sub, flag.ContinueOnError)
	fs.SetOutput(errOut)
	apiURL := fs.String("api-url", envOr("SPOOLHOOK_URL", "https://api.spoolhook.dev"), "SpoolHook API URL")
	apiKey := fs.String("api-key", envOr("SPOOLHOOK_API_KEY", ""), "SpoolHook API key")
	queueID := fs.String("queue", "", "Queue ID")
	limit := fs.Int("limit", 50, "Max items to list")
	eventID := fs.String("event", "", "Event ID (for delete or replay; comma-separated for replay)")
	replayAll := fs.Bool("all", false, "Replay all events in the DLQ (for replay)")
	allowInsecure := fs.Bool("allow-insecure-http", false, "Allow plain http:// for non-loopback --api-url (unsafe)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "dlq %s: unexpected positional arguments: %v\n", sub, fs.Args())
		return 2
	}
	if strings.TrimSpace(*queueID) == "" || strings.TrimSpace(*apiKey) == "" {
		fmt.Fprintln(errOut, "dlq requires --api-key (or SPOOLHOOK_API_KEY) and --queue")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cli := client.New(*apiURL, *apiKey)
	cli.AllowInsecureHTTP = *allowInsecure
	switch sub {
	case "list":
		items, err := cli.ListDLQ(ctx, *queueID, *limit)
		if err != nil {
			fmt.Fprintf(errOut, "dlq list failed: %v\n", err)
			return 1
		}
		_ = json.NewEncoder(out).Encode(map[string]any{"items": items})
		return 0
	case "replay":
		var ids []string
		for _, part := range strings.Split(*eventID, ",") {
			if p := strings.TrimSpace(part); p != "" {
				ids = append(ids, p)
			}
		}
		if *replayAll && len(ids) > 0 {
			fmt.Fprintln(errOut, "dlq replay: cannot combine --all with --event")
			return 2
		}
		if !*replayAll && len(ids) == 0 {
			fmt.Fprintln(errOut, "dlq replay requires --event <id[,id...]> or --all")
			return 2
		}
		n, err := cli.ReplayDLQ(ctx, *queueID, ids)
		if err != nil {
			fmt.Fprintf(errOut, "dlq replay failed: %v\n", err)
			return 1
		}
		_ = json.NewEncoder(out).Encode(map[string]any{"replayed": n})
		return 0
	case "delete":
		if strings.TrimSpace(*eventID) == "" {
			fmt.Fprintln(errOut, "dlq delete requires --event")
			return 2
		}
		if err := cli.DeleteDLQ(ctx, *queueID, *eventID); err != nil {
			fmt.Fprintf(errOut, "dlq delete failed: %v\n", err)
			return 1
		}
		_ = json.NewEncoder(out).Encode(map[string]any{"deleted": true, "event_id": *eventID})
		return 0
	default:
		fmt.Fprintf(errOut, "unknown dlq subcommand %q\n", sub)
		return 2
	}
}

func runSend(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	fs.SetOutput(errOut)
	targetURL := fs.String("url", "", "Ingest or webhook target URL")
	secret := fs.String("secret", "", "Optional HMAC secret")
	preset := fs.String("preset", "spoolhook", "Signature preset: spoolhook|hmac_hook|hmac_stripe|hmac_github|hmac_shopify")
	token := fs.String("token", "", "Optional Authorization: Bearer token")
	dedupeKey := fs.String("dedupe-key", "", "Optional X-Hook-Dedupe-Key header")
	orderingKey := fs.String("ordering-key", "", "Optional X-Hook-Ordering-Key header")
	data := fs.String("data", "", "JSON payload string (or omit to read stdin)")
	inputFile := fs.String("input", "", "Read JSON payload from file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "send: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if strings.TrimSpace(*targetURL) == "" {
		fmt.Fprintln(errOut, "send requires --url")
		return 2
	}
	body, err := readInputBytes(*data, *inputFile, in)
	if err != nil {
		fmt.Fprintf(errOut, "read input: %v\n", err)
		return 1
	}
	req, err := http.NewRequest(http.MethodPost, *targetURL, bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(errOut, "request error: %v\n", err)
		return 1
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.TrimSpace(*token) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(*token))
	}
	if strings.TrimSpace(*dedupeKey) != "" {
		req.Header.Set("X-Hook-Dedupe-Key", strings.TrimSpace(*dedupeKey))
	}
	if strings.TrimSpace(*orderingKey) != "" {
		req.Header.Set("X-Hook-Ordering-Key", strings.TrimSpace(*orderingKey))
	}
	if strings.TrimSpace(*secret) != "" {
		hdr, val, err := sig.SignHeader(*preset, *secret, time.Now().Unix(), body)
		if err != nil {
			fmt.Fprintf(errOut, "sign error: %v\n", err)
			return 2
		}
		req.Header.Set(hdr, val)
	}
	cli := &http.Client{Timeout: 15 * time.Second}
	resp, err := cli.Do(req)
	if err != nil {
		fmt.Fprintf(errOut, "send failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	fmt.Fprintf(out, "HTTP %d\n%s\n", resp.StatusCode, strings.TrimSpace(string(respBody)))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 1
	}
	return 0
}

func runDedupeTest(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("dedupe-test", flag.ContinueOnError)
	fs.SetOutput(errOut)
	expr := fs.String("expr", "", "JSONPath expression (e.g. $.po_number+$.vendor_id)")
	data := fs.String("data", "", "JSON payload string")
	inputFile := fs.String("input", "", "Read JSON payload from file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "dedupe-test: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if strings.TrimSpace(*expr) == "" {
		fmt.Fprintln(errOut, "dedupe-test requires --expr")
		return 2
	}
	body, err := readInputBytes(*data, *inputFile, in)
	if err != nil {
		fmt.Fprintf(errOut, "read input: %v\n", err)
		return 1
	}
	key, err := jsonpath.Extract(*expr, body)
	if err != nil {
		_ = json.NewEncoder(out).Encode(map[string]any{"matched": false, "error": err.Error()})
		return 1
	}
	_ = json.NewEncoder(out).Encode(map[string]any{
		"matched": true,
		"key":     key,
		"hash":    jsonpath.HashKey(key),
	})
	return 0
}

func runVerify(args []string, in io.Reader, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(errOut)
	preset := fs.String("preset", "spoolhook", "Signature preset")
	secret := fs.String("secret", "", "Webhook secret")
	sigHeader := fs.String("sig", "", "Signature header value")
	maxAge := fs.Duration("max-age", 300*time.Second, "Maximum signature timestamp age (0 disables age check)")
	data := fs.String("data", "", "Raw payload string")
	inputFile := fs.String("input", "", "Read payload from file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(errOut, "verify: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if strings.TrimSpace(*secret) == "" || strings.TrimSpace(*sigHeader) == "" {
		fmt.Fprintln(errOut, "verify requires --secret and --sig")
		return 2
	}
	body, err := readInputBytes(*data, *inputFile, in)
	if err != nil {
		fmt.Fprintf(errOut, "read input: %v\n", err)
		return 1
	}
	if err := sig.VerifyHeader(*preset, *secret, *sigHeader, body, time.Now(), *maxAge); err != nil {
		_ = json.NewEncoder(out).Encode(map[string]any{"valid": false, "error": err.Error()})
		return 1
	}
	_ = json.NewEncoder(out).Encode(map[string]any{"valid": true})
	return 0
}

func readInputBytes(inline, path string, stdin io.Reader) ([]byte, error) {
	if inline != "" {
		return []byte(inline), nil
	}
	if strings.TrimSpace(path) != "" {
		return os.ReadFile(path)
	}
	const maxStdin = 4 << 20
	b, err := io.ReadAll(io.LimitReader(stdin, maxStdin+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxStdin {
		return nil, fmt.Errorf("stdin payload exceeds %d bytes", maxStdin)
	}
	return b, nil
}
