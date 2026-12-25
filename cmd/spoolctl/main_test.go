package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCLIDedupeAndVerify(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"dedupe-test", "--expr", "$.a+$.b", "--data", `{"a":"x","b":42}`}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), `"matched":true`) {
		t.Fatalf("dedupe-test failed code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
	out.Reset()
	errOut.Reset()
	code = run([]string{"version"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "spoolctl ") {
		t.Fatalf("version failed: %d %s", code, out.String())
	}
}

func TestDLQReplayRejectsPositionalArgsAndRequiresEventOrAll(t *testing.T) {
	var replayCalls atomic.Int32
	var lastBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/dlq/replay") {
			replayCalls.Add(1)
			b, _ := io.ReadAll(r.Body)
			lastBody = string(b)
			_ = json.NewEncoder(w).Encode(map[string]any{"replayed": 1})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	// 1. Trailing positional arg must fail usage without calling /dlq/replay.
	var out, errOut bytes.Buffer
	code := run([]string{"dlq", "replay", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "evt_1"}, strings.NewReader(""), &out, &errOut)
	if code != 2 || replayCalls.Load() != 0 {
		t.Fatalf("expected exit 2 and 0 replay calls for trailing positional arg, got code=%d calls=%d err=%s", code, replayCalls.Load(), errOut.String())
	}

	// 2. Neither --event nor --all must fail usage.
	out.Reset()
	errOut.Reset()
	code = run([]string{"dlq", "replay", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1"}, strings.NewReader(""), &out, &errOut)
	if code != 2 || replayCalls.Load() != 0 {
		t.Fatalf("expected exit 2 without --event or --all, got code=%d calls=%d", code, replayCalls.Load())
	}

	// 3. Combining --all and --event must fail usage.
	out.Reset()
	errOut.Reset()
	code = run([]string{"dlq", "replay", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--all", "--event", "evt_1"}, strings.NewReader(""), &out, &errOut)
	if code != 2 || replayCalls.Load() != 0 {
		t.Fatalf("expected exit 2 combining --all and --event, got code=%d calls=%d", code, replayCalls.Load())
	}

	// 4. --event evt_1,evt_2 sends explicit IDs.
	out.Reset()
	errOut.Reset()
	code = run([]string{"dlq", "replay", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--event", "evt_1,evt_2"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || replayCalls.Load() != 1 || !strings.Contains(lastBody, `"evt_1"`) || !strings.Contains(lastBody, `"evt_2"`) {
		t.Fatalf("expected --event replay call, code=%d body=%s err=%s", code, lastBody, errOut.String())
	}

	// 5. --all sends explicit all:true (matching SpoolHook NIT-1033).
	out.Reset()
	errOut.Reset()
	code = run([]string{"dlq", "replay", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--all"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || replayCalls.Load() != 2 || !strings.Contains(lastBody, `"all":true`) {
		t.Fatalf("expected --all replay call with all:true, code=%d body=%s err=%s", code, lastBody, errOut.String())
	}
}

func TestPullCLIAcceptsWaitSecZeroAndRejectsPositionalArgs(t *testing.T) {
	var sawWaitSec bool
	var waitVal float64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		if v, ok := req["wait_sec"].(float64); ok {
			sawWaitSec = true
			waitVal = v
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"events": []any{}})
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	code := run([]string{"pull", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--forward", "http://127.0.0.1:9999", "--once", "--wait-sec", "0", "--timeout", "15s", "--retry-delay", "0"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !sawWaitSec || waitVal != 0 {
		t.Fatalf("expected pull --wait-sec 0 --timeout 15s --retry-delay 0 to succeed and emit wait_sec:0, code=%d saw=%v val=%v err=%s", code, sawWaitSec, waitVal, errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = run([]string{"pull", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--forward", "http://127.0.0.1:9999", "extra_pos"}, strings.NewReader(""), &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 on trailing positional arg in pull, got %d", code)
	}
}

func TestDLQSubcommandFlagValidationAndJSONSerialization(t *testing.T) {
	var deleteCalls atomic.Int32
	var lastDeletePath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/dlq/"):
			deleteCalls.Add(1)
			lastDeletePath = r.URL.Path
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"deleted":true}`))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dlq"):
			_, _ = w.Write([]byte(`{"items":null}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dlq/replay"):
			_, _ = w.Write([]byte(`{"replayed":0,"matched":0,"dry_run":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	// 1. dlq delete --dry-run must be rejected with exit code 2 without deleting.
	code := run([]string{"dlq", "delete", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--event", "evt_1", "--dry-run"}, strings.NewReader(""), &out, &errOut)
	if code != 2 || deleteCalls.Load() != 0 {
		t.Fatalf("expected exit 2 and 0 delete calls for dlq delete --dry-run, got code=%d calls=%d err=%s", code, deleteCalls.Load(), errOut.String())
	}

	// 2. dlq stats --status-code must be rejected with exit code 2.
	out.Reset()
	errOut.Reset()
	code = run([]string{"dlq", "stats", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--status-code", "503"}, strings.NewReader(""), &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 for dlq stats --status-code, got code=%d err=%s", code, errOut.String())
	}

	// 3. dlq delete rejects comma-separated IDs.
	out.Reset()
	errOut.Reset()
	code = run([]string{"dlq", "delete", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--event", "evt_1,evt_2"}, strings.NewReader(""), &out, &errOut)
	if code != 2 || deleteCalls.Load() != 0 {
		t.Fatalf("expected exit 2 for comma-separated dlq delete, got code=%d calls=%d", code, deleteCalls.Load())
	}

	// 4. dlq delete trims whitespace around --event.
	out.Reset()
	errOut.Reset()
	code = run([]string{"dlq", "delete", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--event", "  evt_9  "}, strings.NewReader(""), &out, &errOut)
	if code != 0 || deleteCalls.Load() != 1 || !strings.HasSuffix(lastDeletePath, "/dlq/evt_9") {
		t.Fatalf("expected trimmed delete evt_9, code=%d calls=%d path=%s err=%s", code, deleteCalls.Load(), lastDeletePath, errOut.String())
	}
	if !strings.Contains(out.String(), `"event_id":"evt_9"`) {
		t.Fatalf("expected trimmed event_id in output, got %s", out.String())
	}

	// 5. dlq list outputs "items":[] instead of "items":null.
	out.Reset()
	errOut.Reset()
	code = run([]string{"dlq", "list", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), `"items":[]`) {
		t.Fatalf("expected empty items array, code=%d out=%s err=%s", code, out.String(), errOut.String())
	}

	// 6. dlq replay --dry-run preserves "matched":0.
	out.Reset()
	errOut.Reset()
	code = run([]string{"dlq", "replay", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--all", "--dry-run"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), `"matched":0`) {
		t.Fatalf("expected matched:0 on dry-run replay, code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
}

func TestVerifyRejectsNegativeMaxAge(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"verify", "--preset", "spoolhook", "--secret", "sec", "--sig", "t=1700000000,v1=deadbeef", "--max-age", "-5m", "--data", "{}"}, strings.NewReader(""), &out, &errOut)
	if code != 2 {
		t.Fatalf("expected exit 2 for negative --max-age, got code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
}

func TestDLQStatusCodeZeroAndConflictingFlags(t *testing.T) {
	var lastListQuery string
	var lastReplayBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dlq"):
			lastListQuery = r.URL.RawQuery
			_, _ = w.Write([]byte(`{"items":[]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dlq/replay"):
			b, _ := io.ReadAll(r.Body)
			lastReplayBody = string(b)
			_, _ = w.Write([]byte(`{"replayed":1,"matched":1}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	// --status-code 0 on list emits status_min=0 & status_max=0.
	var out, errOut bytes.Buffer
	code := run([]string{"dlq", "list", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--status-code", "0"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(lastListQuery, "status_min=0") || !strings.Contains(lastListQuery, "status_max=0") {
		t.Fatalf("expected dlq list --status-code 0 to send status_min=0&status_max=0, code=%d query=%q err=%s", code, lastListQuery, errOut.String())
	}

	// --status-code 0 on replay counts as a filter and emits status_min:0 & status_max:0.
	out.Reset()
	errOut.Reset()
	code = run([]string{"dlq", "replay", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--status-code", "0"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(lastReplayBody, `"status_min":0`) || !strings.Contains(lastReplayBody, `"status_max":0`) {
		t.Fatalf("expected dlq replay --status-code 0 to send status_min:0 & status_max:0, code=%d body=%q err=%s", code, lastReplayBody, errOut.String())
	}

	// Conflicting and out-of-range status flags exit 2.
	invalidCases := [][]string{
		{"dlq", "list", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--status-code", "503", "--status-min", "500"},
		{"dlq", "replay", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--status-code", "0", "--status-max", "400"},
		{"dlq", "list", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--status-code", "-1"},
		{"dlq", "list", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--status-code", "600"},
		{"dlq", "list", "--api-url", srv.URL, "--api-key", "sh_test", "--queue", "q_1", "--status-min", "500", "--status-max", "400"},
	}
	for _, tc := range invalidCases {
		out.Reset()
		errOut.Reset()
		if code := run(tc, strings.NewReader(""), &out, &errOut); code != 2 {
			t.Fatalf("expected exit 2 for %v, got code=%d out=%s err=%s", tc, code, out.String(), errOut.String())
		}
	}
}

func TestSendCleartextTokenAndRedirectGuards(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"send", "--url", "http://api.example.com/hook", "--token", "sh_live_secret", "--data", "{}"}, strings.NewReader(""), &out, &errOut)
	if code != 2 || !strings.Contains(errOut.String(), "non-HTTPS") {
		t.Fatalf("expected exit 2 refusing non-loopback http with --token, got code=%d err=%s", code, errOut.String())
	}

	// Loopback http:// with --token is allowed, and redirects must NOT be followed.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		if r.URL.Path == "/ok" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		t.Fatalf("send must NOT follow redirect to %s", r.URL.Path)
	}))
	defer srv.Close()

	out.Reset()
	errOut.Reset()
	code = run([]string{"send", "--url", srv.URL + "/ok", "--token", "sh_loop", "--data", "{}"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || !strings.Contains(out.String(), "HTTP 200") {
		t.Fatalf("expected loopback http with --token to succeed, code=%d out=%s err=%s", code, out.String(), errOut.String())
	}

	out.Reset()
	errOut.Reset()
	code = run([]string{"send", "--url", srv.URL + "/redirect", "--token", "sh_loop", "--data", "{}"}, strings.NewReader(""), &out, &errOut)
	if code != 1 || !strings.Contains(out.String(), "HTTP 302") {
		t.Fatalf("expected send to stop at HTTP 302 without following redirect, code=%d out=%s err=%s", code, out.String(), errOut.String())
	}
}
