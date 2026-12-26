package client

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestClientDrains32x256KiBChunkedPullBatches(t *testing.T) {
	const total = 32
	const batchSize = 8 // simulates server 3 MiB budget returning 8 x 250 KiB base64 events per pull
	pad := strings.Repeat("z", 250<<10)
	var mu sync.Mutex
	next := 0
	acked := make(map[string]bool)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/pull") {
			var req PullRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.BodyEncoding != "base64" {
				t.Errorf("expected body_encoding=base64, got %q", req.BodyEncoding)
			}
			mu.Lock()
			var evs []LeasedEvent
			for i := 0; i < batchSize && next < total; i++ {
				id := fmt.Sprintf("evt_%02d", next)
				next++
				raw := fmt.Sprintf(`{"i":%d,"pad":"%s"}`, next, pad)
				evs = append(evs, LeasedEvent{
					EventID:      id,
					QueueID:      "q_32",
					AttemptCount: 1,
					LeaseToken:   "ls_" + id,
					BodyBase64:   base64.StdEncoding.EncodeToString([]byte(raw)),
				})
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(PullResponse{Events: evs})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/ack") {
			var ack AckRequest
			_ = json.NewDecoder(r.Body).Decode(&ack)
			mu.Lock()
			acked[ack.LeaseToken] = true
			mu.Unlock()
			_, _ = w.Write([]byte(`{"acked":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cli := New(srv.URL, "sh_test")
	for {
		evs, err := cli.Pull(context.Background(), "q_32", PullRequest{MaxEvents: 32, WaitSec: 0, BodyEncoding: "base64"})
		if err != nil {
			t.Fatalf("Pull: %v", err)
		}
		if len(evs) == 0 {
			break
		}
		for _, ev := range evs {
			if _, err := base64.StdEncoding.DecodeString(ev.BodyBase64); err != nil {
				t.Fatalf("decode %s: %v", ev.EventID, err)
			}
			if err := cli.Ack(context.Background(), "q_32", ev.LeaseToken); err != nil {
				t.Fatalf("Ack %s: %v", ev.EventID, err)
			}
		}
	}
	if len(acked) != total {
		t.Fatalf("expected %d acked events, got %d", total, len(acked))
	}
}
