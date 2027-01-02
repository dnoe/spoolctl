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
	"net/url"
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
	"github.com/dnoe/spoolctl/internal/sink"
)

var (
	version = "0.2.2"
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
  spoolctl pull        --queue <id> (--forward <url> | --sink-dir <dir> | --sink-sql <dsn>) [flags]
  spoolctl dlq         <list|stats|replay|delete> --queue <id> [flags]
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
	sinkDir := fs.String("sink-dir", "", "Write each pulled event atomically to a local hot-folder directory")
	sinkTmpl := fs.String("sink-filename-template", "{timestamp_ms}_{event_id}{ext}", "Filename template for --sink-dir")
	sinkExt := fs.String("sink-ext", ".json", "File extension for --sink-dir")
	sinkNoFsync := fs.Bool("sink-no-fsync", false, "Disable fsync before atomic rename in --sink-dir")
	sinkSkipExisting := fs.Bool("sink-skip-if-exists", true, "Skip writing if target filename already exists in --sink-dir")
	sinkReadyExt := fs.String("sink-dir-ready-ext", "", "Optional zero-byte trigger sidecar extension (e.g. .ready) written after --sink-dir placement")
	sinkSMBRetries := fs.Int("sink-dir-smb-retries", 0, "Bounded retries (0-5) on transient SMB lock/rename errors in --sink-dir")
	sinkSQL := fs.String("sink-sql", "", "Pure-Go SQL DSN (postgres://, mysql://, sqlserver://, sqlite://)")
	sinkSQLDriver := fs.String("sink-sql-driver", "", "Optional SQL driver override (pgx, mysql, sqlserver, sqlite)")
	sinkSQLTable := fs.String("sink-sql-table", "spoolhook_events", "Target SQL table name for --sink-sql")
	sinkSQLAutoCreate := fs.Bool("sink-sql-auto-create", false, "Create target SQL table if missing")
	sinkSQLStaging := fs.Bool("sink-sql-staging", false, "Enable ERP staging columns (staging_status='pending', payload_sha256) in --sink-sql")
	allowInsecureSQL := fs.Bool("allow-insecure-sql", false, "Allow non-TLS remote SQL DSNs for --sink-sql (unsafe)")
	conc := fs.Int("concurrency", 4, "Concurrent delivery workers")
	waitSec := fs.Int("wait-sec", 20, "Long-poll wait seconds (0-25)")
	visTimeout := fs.Int("visibility-timeout", 60, "Lease visibility timeout seconds (5-900)")
	fwdTimeout := fs.Duration("timeout", 15*time.Second, "Per-delivery forward timeout (clamped below --visibility-timeout)")
	retryDelay := fs.Int64("retry-delay", 15, "Nack delay seconds on target failure (0-86400)")
	once := fs.Bool("once", false, "Pull until queue is drained and exit")
	allowInsecure := fs.Bool("allow-insecure-http", false, "Allow plain http:// for non-loopback --api-url (unsafe)")
	var hdrs headerFlags
	fs.Var(&hdrs, "header", "Extra header Key:Value forwarded to HTTP target (repeatable)")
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
	if *conc < 1 || *conc > puller.MaxConcurrency {
		fmt.Fprintf(errOut, "pull: --concurrency must be between 1 and %d\n", puller.MaxConcurrency)
		return 2
	}
	if *visTimeout < 5 || *visTimeout > 900 {
		fmt.Fprintln(errOut, "pull: --visibility-timeout must be between 5 and 900")
		return 2
	}
	if *retryDelay < 0 || *retryDelay > 86400 {
		fmt.Fprintln(errOut, "pull: --retry-delay must be between 0 and 86400")
		return 2
	}
	if *fwdTimeout <= 0 {
		fmt.Fprintln(errOut, "pull: --timeout must be > 0")
		return 2
	}
	destCount := 0
	if strings.TrimSpace(*forwardURL) != "" {
		destCount++
	}
	if strings.TrimSpace(*sinkDir) != "" {
		destCount++
	}
	if strings.TrimSpace(*sinkSQL) != "" {
		destCount++
	}
	if strings.TrimSpace(*queueID) == "" || strings.TrimSpace(*apiKey) == "" || destCount != 1 {
		fmt.Fprintln(errOut, "pull requires --api-key (or SPOOLHOOK_API_KEY), --queue, and exactly one of --forward, --sink-dir, or --sink-sql")
		return 2
	}
	extra := make(map[string]string)
	for _, h := range hdrs {
		kv := strings.SplitN(h, ":", 2)
		if len(kv) != 2 || strings.TrimSpace(kv[0]) == "" {
			fmt.Fprintf(errOut, "invalid --header %q (expected Key:Value)\n", h)
			return 2
		}
		extra[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var customSink sink.Sink
	if strings.TrimSpace(*sinkDir) != "" {
		ds, err := sink.NewDirSink(sink.DirConfig{
			Dir:              *sinkDir,
			FilenameTemplate: *sinkTmpl,
			Extension:        *sinkExt,
			DisableFsync:     *sinkNoFsync,
			SkipIfExists:     *sinkSkipExisting,
			ReadySidecarExt:  *sinkReadyExt,
			SMBRetryCount:    *sinkSMBRetries,
		})
		if err != nil {
			fmt.Fprintf(errOut, "pull --sink-dir error: %v\n", err)
			return 2
		}
		customSink = ds
		defer ds.Close()
	} else if strings.TrimSpace(*sinkSQL) != "" {
		ss, err := sink.NewSQLSink(ctx, sink.SQLConfig{
			DSN:              *sinkSQL,
			Driver:           *sinkSQLDriver,
			Table:            *sinkSQLTable,
			AutoCreate:       *sinkSQLAutoCreate,
			StagingMode:      *sinkSQLStaging,
			AllowInsecureSQL: *allowInsecureSQL,
		})
		if err != nil {
			fmt.Fprintf(errOut, "pull --sink-sql error: %v\n", err)
			return 2
		}
		customSink = ss
		defer ss.Close()
	}

	cli := client.New(*apiURL, *apiKey)
	cli.AllowInsecureHTTP = *allowInsecure
	rdVal := *retryDelay
	st, err := puller.Run(ctx, puller.Config{
		Client:            cli,
		QueueID:           *queueID,
		ForwardURL:        *forwardURL,
		ForwardSecret:     *forwardSecret,
		ExtraHeaders:      extra,
		Sink:              customSink,
		Concurrency:       *conc,
		WaitSec:           *waitSec,
		VisibilityTimeout: *visTimeout,
		RetryDelaySec:     rdVal,
		RetryDelay:        &rdVal,
		ForwardTimeout:    *fwdTimeout,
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
		fmt.Fprintln(errOut, "dlq subcommand required: list | stats | replay | delete")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet("dlq "+sub, flag.ContinueOnError)
	fs.SetOutput(errOut)
	apiURL := fs.String("api-url", envOr("SPOOLHOOK_URL", "https://api.spoolhook.dev"), "SpoolHook API URL")
	apiKey := fs.String("api-key", envOr("SPOOLHOOK_API_KEY", ""), "SpoolHook API key")
	queueID := fs.String("queue", "", "Queue ID")
	allowInsecure := fs.Bool("allow-insecure-http", false, "Allow plain http:// for non-loopback --api-url (unsafe)")

	var (
		limit         *int
		eventID       *string
		replayAll     *bool
		statusCode    *int
		statusMin     *int
		statusMax     *int
		errorContains *string
		since         *int64
		until         *int64
		dryRun        *bool
	)

	addFilterFlags := func() {
		statusCode = fs.Int("status-code", 0, "Filter DLQ items by exact HTTP status code")
		statusMin = fs.Int("status-min", 0, "Filter DLQ items with last_status >= value")
		statusMax = fs.Int("status-max", 0, "Filter DLQ items with last_status <= value")
		errorContains = fs.String("error-contains", "", "Filter DLQ items whose last_error contains substring")
		since = fs.Int64("since", 0, "Filter DLQ items created at or after UNIX timestamp")
		until = fs.Int64("until", 0, "Filter DLQ items created at or before UNIX timestamp")
	}

	switch sub {
	case "list":
		limit = fs.Int("limit", 0, "Max items to list (default 50)")
		addFilterFlags()
	case "stats":
		// stats takes only common connection flags
	case "replay":
		limit = fs.Int("limit", 0, "Max items to replay")
		eventID = fs.String("event", "", "Event ID (comma-separated for replay)")
		replayAll = fs.Bool("all", false, "Replay all events in the DLQ")
		addFilterFlags()
		dryRun = fs.Bool("dry-run", false, "Preview matched DLQ items without re-enqueuing")
	case "delete":
		eventID = fs.String("event", "", "Single event ID to delete")
	default:
		fmt.Fprintf(errOut, "unknown dlq subcommand %q\n", sub)
		return 2
	}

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

	var hasStatusCode, hasStatusMin, hasStatusMax, hasLimit bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "status-code":
			hasStatusCode = true
		case "status-min":
			hasStatusMin = true
		case "status-max":
			hasStatusMax = true
		case "limit":
			hasLimit = true
		}
	})
	if hasLimit && *limit <= 0 {
		fmt.Fprintf(errOut, "dlq %s: --limit must be > 0\n", sub)
		return 2
	}
	if hasStatusCode && (hasStatusMin || hasStatusMax) {
		fmt.Fprintf(errOut, "dlq %s: cannot combine --status-code with --status-min or --status-max\n", sub)
		return 2
	}
	if hasStatusCode && (*statusCode < 0 || *statusCode > 599) {
		fmt.Fprintf(errOut, "dlq %s: --status-code must be between 0 and 599\n", sub)
		return 2
	}
	if hasStatusMin && (*statusMin < 0 || *statusMin > 599) {
		fmt.Fprintf(errOut, "dlq %s: --status-min must be between 0 and 599\n", sub)
		return 2
	}
	if hasStatusMax && (*statusMax < 0 || *statusMax > 599) {
		fmt.Fprintf(errOut, "dlq %s: --status-max must be between 0 and 599\n", sub)
		return 2
	}
	if hasStatusMin && hasStatusMax && *statusMin > *statusMax {
		fmt.Fprintf(errOut, "dlq %s: --status-min cannot exceed --status-max\n", sub)
		return 2
	}

	var dlqFilter client.DLQFilter
	if statusCode != nil {
		sMin, sMax := 0, 0
		hMin, hMax := hasStatusMin, hasStatusMax
		if hasStatusCode {
			sMin, sMax = *statusCode, *statusCode
			hMin, hMax = true, true
		} else {
			if hasStatusMin {
				sMin = *statusMin
			}
			if hasStatusMax {
				sMax = *statusMax
			}
		}
		dlqFilter = client.DLQFilter{
			StatusMin:     sMin,
			StatusMax:     sMax,
			HasStatusMin:  hMin,
			HasStatusMax:  hMax,
			ErrorContains: *errorContains,
			Since:         *since,
			Until:         *until,
			Limit:         *limit,
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cli := client.New(*apiURL, *apiKey)
	cli.AllowInsecureHTTP = *allowInsecure
	switch sub {
	case "list":
		listFilter := dlqFilter
		if listFilter.Limit <= 0 {
			listFilter.Limit = 50
		}
		items, err := cli.ListDLQFiltered(ctx, *queueID, listFilter)
		if err != nil {
			fmt.Fprintf(errOut, "dlq list failed: %v\n", err)
			return 1
		}
		if items == nil {
			items = []client.DLQItem{}
		}
		_ = json.NewEncoder(out).Encode(map[string]any{"items": items})
		return 0
	case "stats":
		st, err := cli.DLQStats(ctx, *queueID)
		if err != nil {
			fmt.Fprintf(errOut, "dlq stats failed: %v\n", err)
			return 1
		}
		_ = json.NewEncoder(out).Encode(st)
		return 0
	case "replay":
		var ids []string
		for _, part := range strings.Split(*eventID, ",") {
			if p := strings.TrimSpace(part); p != "" {
				ids = append(ids, p)
			}
		}
		hasFilter := dlqFilter.HasStatusMin || dlqFilter.HasStatusMax || dlqFilter.StatusMin > 0 || dlqFilter.StatusMax > 0 || strings.TrimSpace(dlqFilter.ErrorContains) != "" || dlqFilter.Since > 0 || dlqFilter.Until > 0
		if *replayAll && len(ids) > 0 {
			fmt.Fprintln(errOut, "dlq replay: cannot combine --all with --event")
			return 2
		}
		if !*replayAll && len(ids) == 0 && !hasFilter {
			fmt.Fprintln(errOut, "dlq replay requires --event <id[,id...]>, filter flags, or --all")
			return 2
		}
		resp, err := cli.ReplayDLQFilteredAll(ctx, *queueID, ids, dlqFilter, *replayAll, *dryRun)
		if err != nil {
			fmt.Fprintf(errOut, "dlq replay failed: %v\n", err)
			return 1
		}
		_ = json.NewEncoder(out).Encode(resp)
		return 0
	case "delete":
		id := strings.TrimSpace(*eventID)
		if id == "" {
			fmt.Fprintln(errOut, "dlq delete requires --event")
			return 2
		}
		if strings.Contains(id, ",") {
			fmt.Fprintln(errOut, "dlq delete accepts a single --event ID (comma-separated IDs are not supported)")
			return 2
		}
		if err := cli.DeleteDLQ(ctx, *queueID, id); err != nil {
			fmt.Fprintf(errOut, "dlq delete failed: %v\n", err)
			return 1
		}
		_ = json.NewEncoder(out).Encode(map[string]any{"deleted": true, "event_id": id})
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
	allowInsecure := fs.Bool("allow-insecure-http", false, "Allow plain http:// for non-loopback --url when sending --token (unsafe)")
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
	if strings.TrimSpace(*token) != "" && !*allowInsecure {
		u, err := url.Parse(*targetURL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			fmt.Fprintln(errOut, "send: invalid --url")
			return 2
		}
		if strings.EqualFold(u.Scheme, "http") {
			host := strings.ToLower(u.Hostname())
			if host != "localhost" && host != "127.0.0.1" && host != "::1" {
				fmt.Fprintln(errOut, "send: refusing to send Bearer token over non-HTTPS non-loopback URL (pass --allow-insecure-http to override)")
				return 2
			}
		}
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
	cli := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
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
	if *maxAge < 0 {
		fmt.Fprintln(errOut, "verify: --max-age must be >= 0")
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
	const maxInputBytes = 4 << 20
	if inline != "" {
		if len(inline) > maxInputBytes {
			return nil, fmt.Errorf("inline payload exceeds %d bytes", maxInputBytes)
		}
		return []byte(inline), nil
	}
	if strings.TrimSpace(path) != "" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxInputBytes+1))
		if err != nil {
			return nil, err
		}
		if len(b) > maxInputBytes {
			return nil, fmt.Errorf("input file payload exceeds %d bytes", maxInputBytes)
		}
		return b, nil
	}
	b, err := io.ReadAll(io.LimitReader(stdin, maxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxInputBytes {
		return nil, fmt.Errorf("stdin payload exceeds %d bytes", maxInputBytes)
	}
	return b, nil
}
