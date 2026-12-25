package puller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dnoe/spoolctl/internal/client"
)

func TestPullerNackSendsHTTPStatusHonorsZeroRetryDelayAndFailsFastOn401(t *testing.T) {
	var pulled atomic.Int32
	var gotNackStatus int
	var gotDelay int64 = -1

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/queues/q_unauth/pull":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ok":false,"error":"unauthorized"}`))
		case "/v1/queues/q_1/pull":
			if pulled.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"events": []map[string]any{{
						"event_id":         "evt_503",
						"queue_id":         "q_1",
						"attempt_count":    1,
						"lease_token":      "ls_1",
						"lease_expires_at": time.Now().Add(-10 * time.Minute).Unix(), // simulated skewed server wall clock
						"body":             map[string]any{"ok": true},
					}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"events": []any{}})
		case "/v1/queues/q_1/nack":
			var req client.NackRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotNackStatus = req.HTTPStatus
			gotDelay = req.DelaySec
			_ = json.NewEncoder(w).Encode(map[string]any{"nacked": true, "dlq": false})
		}
	}))
	defer api.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("maint"))
	}))
	defer target.Close()

	// 1. Permanent 401 fails fast on --once instead of hanging forever.
	cliUnauth := client.New(api.URL, "bad_key")
	if _, err := Run(context.Background(), Config{
		Client: cliUnauth, QueueID: "q_unauth", ForwardURL: target.URL, Once: true,
	}); err == nil {
		t.Fatal("expected permanent 401 error from Run")
	}

	// 2. Clock-skewed LeaseExpires is NOT skipped; 503 sends http_status:503 and preserves retry_delay=0.
	zero := int64(0)
	cli := client.New(api.URL, "good_key")
	st, err := Run(context.Background(), Config{
		Client:            cli,
		QueueID:           "q_1",
		ForwardURL:        target.URL,
		VisibilityTimeout: 30,
		RetryDelay:        &zero,
		Once:              true,
	})
	if err != nil {
		t.Fatalf("expected clean drain with NACK, got %v", err)
	}
	if st.Nacked != 1 || gotNackStatus != http.StatusServiceUnavailable || gotDelay != 0 {
		t.Fatalf("unexpected NACK telemetry: st=%+v status=%d delay=%d", st, gotNackStatus, gotDelay)
	}
}

func TestPullerPropagatesDeliveryAndReplayHeaders(t *testing.T) {
	var pulled atomic.Int32
	var gotHeaders http.Header

	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/queues/q_rep/pull":
			if pulled.Add(1) == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"events": []map[string]any{{
						"event_id":      "evt_rep",
						"queue_id":      "q_rep",
						"delivery_id":   "dlv_from_api",
						"attempt_count": 2,
						"is_replay":     true,
						"replay_count":  4,
						"lease_token":   "ls_rep",
						"body":          map[string]any{"ok": true},
					}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"events": []any{}})
		case "/v1/queues/q_rep/ack":
			_ = json.NewEncoder(w).Encode(map[string]any{"acked": true})
		}
	}))
	defer api.Close()

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	cli := client.New(api.URL, "good_key")
	st, err := Run(context.Background(), Config{
		Client:     cli,
		QueueID:    "q_rep",
		ForwardURL: target.URL,
		Once:       true,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if st.Acked != 1 {
		t.Fatalf("expected 1 acked, got %+v", st)
	}
	if gotHeaders.Get("X-SpoolHook-Delivery-Id") != "dlv_from_api" ||
		gotHeaders.Get("X-SpoolHook-Replay") != "true" ||
		gotHeaders.Get("X-SpoolHook-Replay-Count") != "4" {
		t.Fatalf("unexpected propagated headers: dlv=%q replay=%q count=%q",
			gotHeaders.Get("X-SpoolHook-Delivery-Id"),
			gotHeaders.Get("X-SpoolHook-Replay"),
			gotHeaders.Get("X-SpoolHook-Replay-Count"))
	}
}
