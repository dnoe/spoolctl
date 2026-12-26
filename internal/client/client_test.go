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

func TestClientDoesNotFollowRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/queues/q_1/dlq" {
			http.Redirect(w, r, "/other", http.StatusFound)
			return
		}
		t.Fatalf("client must NOT follow redirect to %s", r.URL.Path)
	}))
	defer srv.Close()

	cli := New(srv.URL, "sh_test")
	_, err := cli.ListDLQ(context.Background(), "q_1", 10)
	if err == nil {
		t.Fatal("expected error for 302 redirect response")
	}
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.StatusCode != http.StatusFound {
		t.Fatalf("expected APIError(302), got %v", err)
	}
}

func TestDLQFilterZeroStatusEmittedWhenHasStatusFlagsSet(t *testing.T) {
	var gotQuery string
	var gotReplayBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/dlq"):
			gotQuery = r.URL.RawQuery
			_, _ = w.Write([]byte(`{"items":[]}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/dlq/replay"):
			buf := make([]byte, 1024)
			n, _ := r.Body.Read(buf)
			gotReplayBody = string(buf[:n])
			_, _ = w.Write([]byte(`{"replayed":0,"matched":0}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cli := New(srv.URL, "sh_test")
	f := DLQFilter{StatusMin: 0, StatusMax: 0, HasStatusMin: true, HasStatusMax: true}
	if _, err := cli.ListDLQFiltered(context.Background(), "q_1", f); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotQuery, "status_min=0") || !strings.Contains(gotQuery, "status_max=0") {
		t.Fatalf("expected status_min=0 and status_max=0 in query, got %q", gotQuery)
	}
	if _, err := cli.ReplayDLQFilteredAll(context.Background(), "q_1", nil, f, false, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotReplayBody, `"status_min":0`) || !strings.Contains(gotReplayBody, `"status_max":0`) {
		t.Fatalf("expected status_min:0 and status_max:0 in replay body, got %q", gotReplayBody)
	}
}

func TestClientRejectsOversizedResponseExplicitly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := make([]byte, 1<<20)
		for i := range chunk {
			chunk[i] = ' '
		}
		// Write 33 MiB (> 32 MiB limit) to trigger explicit limit sentinel error.
		for range 33 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	cli := New(srv.URL, "key")
	_, err := cli.Pull(context.Background(), "q_1", PullRequest{MaxEvents: 32, BodyEncoding: "base64"})
	if err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected explicit byte-limit error, got %v", err)
	}
}
