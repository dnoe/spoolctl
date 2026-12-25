package sink

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dnoe/spoolctl/internal/sig"
)

const (
	maxHTTPDrainBytes    = 64 << 10
	defaultIdleConnsHost = 16
)

// HTTPStatusError is returned when HTTPSink receives a non-2xx HTTP status (including 3xx redirects).
type HTTPStatusError struct {
	StatusCode int
	Body       string
}

func (e *HTTPStatusError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("target HTTP %d", e.StatusCode)
	}
	return fmt.Sprintf("target HTTP %d: %s", e.StatusCode, e.Body)
}

// HTTPConfig configures forwarding pulled events to an HTTP target endpoint.
type HTTPConfig struct {
	TargetURL           string
	ForwardSecret       string
	ExtraHeaders        map[string]string
	Client              *http.Client
	MaxIdleConnsPerHost int
	Now                 func() time.Time
}

// HTTPSink forwards pulled events over HTTP with filtered safe headers, no redirect following, and HMAC signatures.
type HTTPSink struct {
	cfg HTTPConfig
}

// NewDefaultHTTPClient creates an HTTP client that disables redirects and sizes keep-alive pooling cleanly.
func NewDefaultHTTPClient(timeout time.Duration, maxIdlePerHost int) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if maxIdlePerHost < defaultIdleConnsHost {
		maxIdlePerHost = defaultIdleConnsHost
	}
	var tr *http.Transport
	if def, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = def.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.MaxIdleConnsPerHost = maxIdlePerHost
	if tr.MaxIdleConns < maxIdlePerHost*2 {
		tr.MaxIdleConns = maxIdlePerHost * 2
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// NewHTTPSink constructs an HTTP forwarding sink.
func NewHTTPSink(cfg HTTPConfig) (*HTTPSink, error) {
	if strings.TrimSpace(cfg.TargetURL) == "" {
		return nil, errors.New("http sink requires target URL")
	}
	if cfg.Client == nil {
		cfg.Client = NewDefaultHTTPClient(15*time.Second, cfg.MaxIdleConnsPerHost)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &HTTPSink{cfg: cfg}, nil
}

// Deliver posts the event payload to TargetURL and returns an error on non-2xx responses (including 3xx redirects).
func (s *HTTPSink) Deliver(ctx context.Context, meta EventMeta, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.TargetURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	if len(meta.Headers) > 0 {
		keys := make([]string, 0, len(meta.Headers))
		for k := range meta.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !isAllowedForwardedHeader(k) {
				continue
			}
			req.Header.Set(k, sanitizeHeaderValue(meta.Headers[k]))
		}
	}
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range s.cfg.ExtraHeaders {
		req.Header.Set(k, sanitizeHeaderValue(v))
	}
	req.Header.Set("X-SpoolHook-Event-Id", meta.EventID)
	req.Header.Set("X-SpoolHook-Queue-Id", meta.QueueID)
	deliveryID := sanitizeHeaderValue(meta.DeliveryID)
	if deliveryID == "" {
		deliveryID = "dlv_" + randomHex(8)
	}
	req.Header.Set("X-SpoolHook-Delivery-Id", deliveryID)
	req.Header.Set("X-SpoolHook-Delivery-Attempt", strconv.Itoa(meta.AttemptCount))
	if meta.IsReplay || meta.ReplayCount > 0 {
		req.Header.Set("X-SpoolHook-Replay", "true")
		replayCount := meta.ReplayCount
		if replayCount < 1 {
			replayCount = 1
		}
		req.Header.Set("X-SpoolHook-Replay-Count", strconv.Itoa(replayCount))
	}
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
	// Drain bounded remainder so HTTP/1.1 keep-alive connections can be reused under concurrency.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxHTTPDrainBytes))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return &HTTPStatusError{
		StatusCode: resp.StatusCode,
		Body:       strings.TrimSpace(string(raw)),
	}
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

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
