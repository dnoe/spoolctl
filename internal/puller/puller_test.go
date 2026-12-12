package puller

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dnoe/spoolctl/internal/client"
	"github.com/dnoe/spoolctl/internal/sig"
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
					{
						EventID:      "evt_ok",
						QueueID:      "q_1",
						AttemptCount: 1,
						LeaseToken:   "tok_ok",
						Headers: map[string]string{
							"Authorization":      "Bearer stolen",
							"Cookie":             "session=evil",
							"X-Forwarded-For":    "1.2.3.4",
							"X-Hook-Signature":   "t=1,v1=stale",
							"X-Hook-Dedupe-Key":  "po-1",
							"X-GitHub-Event":     "push",
						},
						Body: json.RawMessage(`{"ok":true}`),
					},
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
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Forwarded-For") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Header.Get("X-SpoolHook-Event-Id") == "evt_ok" &&
			r.Header.Get("X-SpoolHook-Signature") != "" &&
			r.Header.Get("X-Hook-Signature") == r.Header.Get("X-SpoolHook-Signature") &&
			r.Header.Get("X-Hook-Dedupe-Key") == "po-1" &&
			r.Header.Get("X-GitHub-Event") == "push" {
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

func TestPullForwardPreservesExactBodyBase64Bytes(t *testing.T) {
	rawPayload := []byte("{\n  \"url\": \"https://a?x=1&y=2\"\n}")
	var gotBody []byte
	var gotSig string
	var acked atomic.Int32

	spoolSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/queues/q_1/pull":
			_ = json.NewEncoder(w).Encode(client.PullResponse{
				Events: []client.LeasedEvent{
					{
						EventID:      "evt_raw_1",
						QueueID:      "q_1",
						AttemptCount: 1,
						LeaseToken:   "tok_raw_1",
						// Intentionally compact/HTML-escaped Body alongside exact BodyBase64:
						Body:       json.RawMessage(`{"url":"https://a?x=1\u0026y=2"}`),
						BodyBase64: base64.StdEncoding.EncodeToString(rawPayload),
					},
				},
			})
		case "/v1/queues/q_1/ack":
			acked.Add(1)
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer spoolSrv.Close()

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = b
		gotSig = r.Header.Get("X-SpoolHook-Signature")
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	st, err := Run(context.Background(), Config{
		Client:        client.New(spoolSrv.URL, "sh_test"),
		QueueID:       "q_1",
		ForwardURL:    targetSrv.URL,
		ForwardSecret: "whsec_exact",
		Once:          true,
		Concurrency:   1,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if st.Acked != 1 || acked.Load() != 1 {
		t.Fatalf("expected 1 acked event, got %+v acked=%d", st, acked.Load())
	}
	if !bytes.Equal(gotBody, rawPayload) {
		t.Fatalf("forwarded body mutated:\ngot:  %q\nwant: %q", gotBody, rawPayload)
	}
	if err := sig.VerifySpoolHook("whsec_exact", gotSig, rawPayload, time.Now(), 5*time.Minute); err != nil {
		t.Fatalf("signature over exact raw body failed: %v (sig=%q)", err, gotSig)
	}
}
