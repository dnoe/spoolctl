package sink

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPSinkDisablesRedirectsAndReturnsTypedStatusError(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect} {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redirect" {
				http.Redirect(w, r, "/login", code)
				return
			}
			t.Fatalf("HTTPSink must NOT follow redirect to %s (got %s)", r.URL.Path, r.Method)
		}))
		s, err := NewHTTPSink(HTTPConfig{TargetURL: target.URL + "/redirect"})
		if err != nil {
			target.Close()
			t.Fatal(err)
		}
		err = s.Deliver(context.Background(), EventMeta{EventID: "evt_1", QueueID: "q_1", AttemptCount: 1}, []byte(`{"ok":true}`))
		target.Close()
		var httpErr *HTTPStatusError
		if !errors.As(err, &httpErr) || httpErr.StatusCode != code {
			t.Fatalf("expected HTTPStatusError(%d), got %v", code, err)
		}
	}
}

func TestHTTPSinkDeliveryAndReplayHeaders(t *testing.T) {
	var gotHeaders http.Header
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	s, err := NewHTTPSink(HTTPConfig{TargetURL: target.URL})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Fresh delivery generates dlv_<hex> and omits replay headers.
	if err := s.Deliver(context.Background(), EventMeta{EventID: "evt_1", QueueID: "q_1", AttemptCount: 1}, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	dlv := gotHeaders.Get("X-SpoolHook-Delivery-Id")
	if !strings.HasPrefix(dlv, "dlv_") || len(dlv) != len("dlv_")+16 {
		t.Fatalf("expected generated dlv_<16hex>, got %q", dlv)
	}
	if gotHeaders.Get("X-SpoolHook-Replay") != "" || gotHeaders.Get("X-SpoolHook-Replay-Count") != "" {
		t.Fatalf("unexpected replay headers on fresh delivery: replay=%q count=%q", gotHeaders.Get("X-SpoolHook-Replay"), gotHeaders.Get("X-SpoolHook-Replay-Count"))
	}

	// 2. Explicit DeliveryID and IsReplay=true with ReplayCount=0 emits count 1.
	if err := s.Deliver(context.Background(), EventMeta{EventID: "evt_2", QueueID: "q_1", DeliveryID: "dlv_custom", AttemptCount: 2, IsReplay: true}, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if gotHeaders.Get("X-SpoolHook-Delivery-Id") != "dlv_custom" || gotHeaders.Get("X-SpoolHook-Replay") != "true" || gotHeaders.Get("X-SpoolHook-Replay-Count") != "1" {
		t.Fatalf("unexpected replay headers: dlv=%q replay=%q count=%q", gotHeaders.Get("X-SpoolHook-Delivery-Id"), gotHeaders.Get("X-SpoolHook-Replay"), gotHeaders.Get("X-SpoolHook-Replay-Count"))
	}

	// 3. ReplayCount > 0 emits replay headers even when IsReplay is false.
	if err := s.Deliver(context.Background(), EventMeta{EventID: "evt_3", QueueID: "q_1", AttemptCount: 3, ReplayCount: 3}, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if gotHeaders.Get("X-SpoolHook-Replay") != "true" || gotHeaders.Get("X-SpoolHook-Replay-Count") != "3" {
		t.Fatalf("unexpected replay count headers: replay=%q count=%q", gotHeaders.Get("X-SpoolHook-Replay"), gotHeaders.Get("X-SpoolHook-Replay-Count"))
	}
}
