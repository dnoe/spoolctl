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

func TestPullerHonorsServerLeaseExpiresAtAndMaxConcurrency(t *testing.T) {
	// 1. Concurrency > MaxConcurrency must be rejected.
	if _, err := Run(context.Background(), Config{
		Client:      client.New("http://127.0.0.1:1", "sh_test"),
		QueueID:     "q_1",
		ForwardURL:  "http://127.0.0.1:1",
		Concurrency: MaxConcurrency + 1,
	}); err == nil {
		t.Fatal("expected error for Concurrency > MaxConcurrency")
	}

	// 2. Server-granted shorter future LeaseExpires (4s on 60s vis / 30s timeout) tightens delivery deadline.
	var pulledShort, nackedShort atomic.Int32
	spoolShort := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/queues/q_short/pull":
			if pulledShort.Add(1) > 1 {
				_ = json.NewEncoder(w).Encode(client.PullResponse{})
				return
			}
			_ = json.NewEncoder(w).Encode(client.PullResponse{
				Events: []client.LeasedEvent{
					{
						EventID:      "evt_short",
						QueueID:      "q_short",
						AttemptCount: 1,
						LeaseToken:   "tok_short",
						LeaseExpires: time.Now().Add(4 * time.Second).Unix(),
						Body:         json.RawMessage(`{"ok":true}`),
					},
				},
			})
		case "/v1/queues/q_short/nack":
			nackedShort.Add(1)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer spoolShort.Close()

	slowTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer slowTarget.Close()

	start := time.Now()
	stShort, err := Run(context.Background(), Config{
		Client:            client.New(spoolShort.URL, "sh_test"),
		QueueID:           "q_short",
		ForwardURL:        slowTarget.URL,
		VisibilityTimeout: 60,
		ForwardTimeout:    30 * time.Second,
		Once:              true,
		Concurrency:       1,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("short lease expected clean nack drain, got %v (stats=%+v)", err, stShort)
	}
	if nackedShort.Load() != 1 || elapsed > 5*time.Second {
		t.Fatalf("expected tightened delivery timeout <= 5s and 1 nack, got elapsed=%v nacked=%d stats=%+v", elapsed, nackedShort.Load(), stShort)
	}

	// 3. Nearly-expired future LeaseExpires (1s remaining) is skipped without calling target.
	var pulledNear, deliveredNear atomic.Int32
	spoolNear := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if pulledNear.Add(1) > 1 {
			_ = json.NewEncoder(w).Encode(client.PullResponse{})
			return
		}
		_ = json.NewEncoder(w).Encode(client.PullResponse{
			Events: []client.LeasedEvent{
				{
					EventID:      "evt_near",
					QueueID:      "q_near",
					AttemptCount: 1,
					LeaseToken:   "tok_near",
					LeaseExpires: time.Now().Add(1 * time.Second).Unix(),
					Body:         json.RawMessage(`{"ok":true}`),
				},
			},
		})
	}))
	defer spoolNear.Close()

	targetNear := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deliveredNear.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer targetNear.Close()

	stNear, err := Run(context.Background(), Config{
		Client:            client.New(spoolNear.URL, "sh_test"),
		QueueID:           "q_near",
		ForwardURL:        targetNear.URL,
		VisibilityTimeout: 60,
		Once:              true,
		Concurrency:       1,
	})
	if err == nil {
		t.Fatalf("expected error from --once when event lease is nearly expired, got stats=%+v", stNear)
	}
	if deliveredNear.Load() != 0 || stNear.Errors != 1 {
		t.Fatalf("expected nearly-expired lease skipped (delivered=0, errors=1), got delivered=%d stats=%+v", deliveredNear.Load(), stNear)
	}
}
