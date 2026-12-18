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
