package puller

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dnoe/spoolctl/internal/client"
	"github.com/dnoe/spoolctl/internal/sig"
)

type Config struct {
	Client            *client.Client
	QueueID           string
	ForwardURL        string
	ForwardSecret     string
	ExtraHeaders      map[string]string
	Concurrency       int
	MaxBatch          int
	WaitSec           int
	VisibilityTimeout int
	RetryDelaySec     int64
	ForwardTimeout    time.Duration
	ForwardClient     *http.Client
	Log               *slog.Logger
	Once              bool
}

type Stats struct {
	Pulled int64
	Acked  int64
	Nacked int64
	Errors int64
}

// Run polls the SpoolHook queue and forwards events to Config.ForwardURL until ctx is canceled (or Once drains).
func Run(ctx context.Context, cfg Config) (Stats, error) {
	var st Stats
	if cfg.Client == nil || strings.TrimSpace(cfg.QueueID) == "" || strings.TrimSpace(cfg.ForwardURL) == "" {
		return st, fmt.Errorf("client, queue ID, and forward URL are required")
	}
	conc := cfg.Concurrency
	if conc <= 0 {
		conc = 4
	}
	batch := cfg.MaxBatch
	if batch <= 0 {
		batch = conc
	}
	if batch > 32 {
		batch = 32
	}
	waitSec := cfg.WaitSec
	if waitSec < 0 {
		waitSec = 20
	}
	if waitSec > 25 {
		waitSec = 25
	}
	vis := cfg.VisibilityTimeout
	if vis <= 0 {
		vis = 60
	}
	retryDelay := cfg.RetryDelaySec
	if retryDelay <= 0 {
		retryDelay = 15
	}
	fwdTimeout := cfg.ForwardTimeout
	if fwdTimeout <= 0 {
		fwdTimeout = 15 * time.Second
	}
	fwdCli := cfg.ForwardClient
	if fwdCli == nil {
		fwdCli = &http.Client{Timeout: fwdTimeout}
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}

	var inFlight atomic.Int64
	slotFreed := make(chan struct{}, 1)
	notifySlot := func() {
		select {
		case slotFreed <- struct{}{}:
		default:
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup

	for {
		if ctx.Err() != nil {
			break
		}
		var free int
		for {
			if ctx.Err() != nil {
				break
			}
			free = conc - int(inFlight.Load())
			if free > 0 {
				break
			}
			select {
			case <-slotFreed:
			case <-ctx.Done():
			}
		}
		if ctx.Err() != nil {
			break
		}
		reqMax := min(batch, free)
		events, err := cfg.Client.Pull(ctx, cfg.QueueID, client.PullRequest{
			MaxEvents:         reqMax,
			WaitSec:           waitSec,
			VisibilityTimeout: vis,
		})
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			mu.Lock()
			st.Errors++
			mu.Unlock()
			log.Warn("pull failed", "err", err)
			select {
			case <-time.After(2 * time.Second):
			case <-ctx.Done():
			}
			continue
		}
		if len(events) == 0 {
			if cfg.Once {
				if inFlight.Load() == 0 {
					break
				}
				select {
				case <-slotFreed:
				case <-ctx.Done():
				}
				continue
			}
			continue
		}
		for _, ev := range events {
			mu.Lock()
			st.Pulled++
			mu.Unlock()
			inFlight.Add(1)
			wg.Add(1)
			go func(ev client.LeasedEvent) {
				defer wg.Done()
				defer func() {
					inFlight.Add(-1)
					notifySlot()
				}()
				if ev.LeaseExpires > 0 && time.Now().Unix() >= ev.LeaseExpires-2 {
					log.Warn("skipping event with expired lease", "event_id", ev.EventID, "lease_expires_at", ev.LeaseExpires)
					return
				}
				// Use a fresh bounded context for forwarding & ack/nack so graceful shutdown drains in-flight work.
				opCtx, cancel := context.WithTimeout(context.Background(), fwdTimeout+5*time.Second)
				defer cancel()
				fwdErr := forwardOne(opCtx, fwdCli, cfg, ev)
				if fwdErr == nil {
					if ackErr := cfg.Client.Ack(opCtx, cfg.QueueID, ev.LeaseToken); ackErr != nil {
						log.Warn("ack failed", "event_id", ev.EventID, "err", ackErr)
						mu.Lock()
						st.Errors++
						mu.Unlock()
						return
					}
					mu.Lock()
					st.Acked++
					mu.Unlock()
					return
				}
				reason := fwdErr.Error()
				if len(reason) > 256 {
					reason = reason[:256]
				}
				if nackErr := cfg.Client.Nack(opCtx, cfg.QueueID, ev.LeaseToken, retryDelay, reason); nackErr != nil {
					log.Warn("nack failed", "event_id", ev.EventID, "err", nackErr)
					mu.Lock()
					st.Errors++
					mu.Unlock()
					return
				}
				mu.Lock()
				st.Nacked++
				mu.Unlock()
			}(ev)
		}
	}
	wg.Wait()
	return st, nil
}

func forwardOne(ctx context.Context, cli *http.Client, cfg Config, ev client.LeasedEvent) error {
	var body []byte
	if ev.BodyBase64 != "" {
		decoded, err := base64.StdEncoding.DecodeString(ev.BodyBase64)
		if err != nil {
			return fmt.Errorf("decode body_base64: %w", err)
		}
		body = decoded
	} else {
		body = []byte(ev.Body)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.ForwardURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	for k, v := range ev.Headers {
		if !isAllowedForwardedHeader(k) {
			continue
		}
		req.Header.Set(k, sanitizeHeaderValue(v))
	}
	if req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range cfg.ExtraHeaders {
		req.Header.Set(k, sanitizeHeaderValue(v))
	}
	req.Header.Set("X-SpoolHook-Event-Id", ev.EventID)
	req.Header.Set("X-SpoolHook-Queue-Id", ev.QueueID)
	req.Header.Set("X-SpoolHook-Delivery-Attempt", strconv.Itoa(ev.AttemptCount))
	if ev.OrderingKey != "" {
		req.Header.Set("X-SpoolHook-Ordering-Key", sanitizeHeaderValue(ev.OrderingKey))
	}
	if cfg.ForwardSecret != "" {
		sigVal := sig.SignSpoolHook(cfg.ForwardSecret, time.Now().Unix(), body)
		req.Header.Set("X-SpoolHook-Signature", sigVal)
		req.Header.Set("X-Hook-Signature", sigVal)
	}
	resp, err := cli.Do(req)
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
