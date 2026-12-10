package puller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/dnoe/spoolctl/internal/client"
)

func TestPullForwardAckAndNack(t *testing.T) {
	var pulled, acked, nacked atomic.Int32
	spoolSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/queues/q_1/pull":
			if pulled.Add(1) > 1 {
				_ = json.NewEncoder(w).Encode(client.PullResponse{})
				return
			}
			_ = json.NewEncoder(w).Encode(client.PullResponse{
				Events: []client.LeasedEvent{
					{EventID: "evt_ok", QueueID: "q_1", AttemptCount: 1, LeaseToken: "tok_ok", Body: json.RawMessage(`{"ok":true}`)},
					{EventID: "evt_fail", QueueID: "q_1", AttemptCount: 1, LeaseToken: "tok_fail", Body: json.RawMessage(`{"ok":false}`)},
				},
			})
		case "/v1/queues/q_1/ack":
			acked.Add(1)
			w.WriteHeader(http.StatusOK)
		case "/v1/queues/q_1/nack":
			nacked.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer spoolSrv.Close()

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-SpoolHook-Event-Id") == "evt_ok" && r.Header.Get("X-SpoolHook-Signature") != "" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer targetSrv.Close()

	st, err := Run(context.Background(), Config{
		Client:        client.New(spoolSrv.URL, "sh_test"),
		QueueID:       "q_1",
		ForwardURL:    targetSrv.URL,
		ForwardSecret: "sec_fwd",
		Once:          true,
		Concurrency:   2,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if st.Pulled != 2 || st.Acked != 1 || st.Nacked != 1 || acked.Load() != 1 || nacked.Load() != 1 {
		t.Fatalf("unexpected stats: %+v acked=%d nacked=%d", st, acked.Load(), nacked.Load())
	}
}
