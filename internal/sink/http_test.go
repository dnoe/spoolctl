package sink

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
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
