package client

import (
	"context"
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
