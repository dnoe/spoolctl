package sink

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dnoe/spoolctl/internal/sig"
)

// HTTPConfig configures forwarding pulled events to an HTTP target endpoint.
type HTTPConfig struct {
	TargetURL     string
	ForwardSecret string
	ExtraHeaders  map[string]string
	Client        *http.Client
	Now           func() time.Time
}

// HTTPSink forwards pulled events over HTTP with filtered safe headers and HMAC signatures.
type HTTPSink struct {
	cfg HTTPConfig
}

// NewHTTPSink constructs an HTTP forwarding sink.
func NewHTTPSink(cfg HTTPConfig) (*HTTPSink, error) {
	if strings.TrimSpace(cfg.TargetURL) == "" {
		return nil, errors.New("http sink requires target URL")
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 15 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &HTTPSink{cfg: cfg}, nil
}

// Deliver posts the event payload to TargetURL and returns an error on non-2xx responses.
func (s *HTTPSink) Deliver(ctx context.Context, meta EventMeta, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.TargetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range meta.Headers {
		if !isAllowedForwardedHeader(k) {
			continue
		}
		req.Header.Set(k, sanitizeHeaderValue(v))
	}
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range s.cfg.ExtraHeaders {
		req.Header.Set(k, sanitizeHeaderValue(v))
	}
	req.Header.Set("X-SpoolHook-Event-Id", meta.EventID)
	req.Header.Set("X-SpoolHook-Queue-Id", meta.QueueID)
	req.Header.Set("X-SpoolHook-Delivery-Attempt", strconv.Itoa(meta.AttemptCount))
	if meta.OrderingKey != "" {
		req.Header.Set("X-SpoolHook-Ordering-Key", sanitizeHeaderValue(meta.OrderingKey))
	}
	if meta.DedupeKey != "" && req.Header.Get("X-Hook-Dedupe-Key") == "" {
		req.Header.Set("X-Hook-Dedupe-Key", sanitizeHeaderValue(meta.DedupeKey))
	}
	if s.cfg.ForwardSecret != "" {
		sigVal := sig.SignSpoolHook(s.cfg.ForwardSecret, s.cfg.Now().Unix(), body)
		req.Header.Set("X-SpoolHook-Signature", sigVal)
		req.Header.Set("X-Hook-Signature", sigVal)
	}
	resp, err := s.cfg.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("target HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
}

// Close implements Sink.
func (s *HTTPSink) Close() error {
	return nil
}

func isAllowedForwardedHeader(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	if lk == "" || strings.ContainsAny(lk, "\r\n:") {
		return false
	}
	if lk == "content-type" || lk == "x-github-event" || lk == "x-shopify-topic" {
		return true
	}
	if strings.HasPrefix(lk, "x-hook-") && lk != "x-hook-signature" {
		return true
	}
	return false
}

func sanitizeHeaderValue(v string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == 0 {
			return -1
		}
		return r
	}, v)
}
