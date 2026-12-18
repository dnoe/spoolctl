package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRefusesPlaintextHTTPForNonLoopback(t *testing.T) {
	cli := New("http://api.example.com", "sh_live_secret")
	if _, err := cli.ListDLQ(context.Background(), "q_1", 10); err == nil || !strings.Contains(err.Error(), "non-HTTPS") {
		t.Fatalf("expected non-HTTPS error for non-loopback http URL, got %v", err)
	}

	cli.AllowInsecureHTTP = true
	if err := cli.validateBaseURL(); err != nil {
		t.Fatalf("expected AllowInsecureHTTP to allow override, got %v", err)
	}

	loopCli := New("http://127.0.0.1:8080", "sh_test_secret")
	if err := loopCli.validateBaseURL(); err != nil {
		t.Fatalf("expected loopback http to be allowed, got %v", err)
	}
}

func TestReplayResponseMatchedZeroAndEmptyDLQList(t *testing.T) {
	b, err := json.Marshal(ReplayResponse{Replayed: 0, Matched: 0, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"matched":0`) {
		t.Fatalf("expected matched:0 in JSON, got %s", string(b))
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"items":null}`))
	}))
	defer srv.Close()

	cli := New(srv.URL, "sh_test")
	items, err := cli.ListDLQFiltered(context.Background(), "q_1", DLQFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if items == nil {
		t.Fatalf("expected non-nil empty slice for null items")
	}
}
