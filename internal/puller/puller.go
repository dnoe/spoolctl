package puller

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/dnoe/spoolctl/internal/client"
	"github.com/dnoe/spoolctl/internal/sink"
)

const (
	// MaxConcurrency caps worker goroutines spawned by puller.Run.
	MaxConcurrency = 64

	maxOnceTransientPullErrors = 3
	maxPullBackoff             = 30 * time.Second
	ackTimeout                 = 10 * time.Second
)

type Config struct {
	Client            *client.Client
	QueueID           string
	ForwardURL        string
	ForwardSecret     string
	ExtraHeaders      map[string]string
	Sink              sink.Sink // optional custom destination (DirSink, SQLSink, etc.); defaults to HTTPSink using ForwardURL
	Concurrency       int
	MaxBatch          int
	WaitSec           int
	VisibilityTimeout int
	RetryDelaySec     int64
	RetryDelay        *int64 // optional explicit override allowing 0s retry delay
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

// Run polls the SpoolHook queue and delivers events to Config.Sink (or HTTPSink using Config.ForwardURL) until ctx is canceled (or Once drains).
func Run(ctx context.Context, cfg Config) (Stats, error) {
	var st Stats
	if cfg.Client == nil || strings.TrimSpace(cfg.QueueID) == "" {
		return st, fmt.Errorf("client and queue ID are required")
	}
	conc := cfg.Concurrency
	if conc <= 0 {
		conc = 4
	}
	if conc > MaxConcurrency {
		return st, fmt.Errorf("concurrency must be between 1 and %d", MaxConcurrency)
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
	if vis < 5 || vis > 900 {
		return st, fmt.Errorf("visibility timeout must be between 5 and 900 seconds")
	}
	fwdTimeout := cfg.ForwardTimeout
	if fwdTimeout <= 0 {
		fwdTimeout = 15 * time.Second
	}
	// Keep forward timeout strictly below lease visibility so deliveries can finish before lease expiry.
	maxFwd := time.Duration(vis-2) * time.Second
	if maxFwd < time.Second {
		maxFwd = time.Second
	}
	if fwdTimeout > maxFwd {
		fwdTimeout = maxFwd
	}
	var retryDelay int64 = 15
	if cfg.RetryDelay != nil {
		if *cfg.RetryDelay < 0 || *cfg.RetryDelay > 86400 {
			return st, fmt.Errorf("retry delay must be between 0 and 86400 seconds")
		}
		retryDelay = *cfg.RetryDelay
	} else if cfg.RetryDelaySec > 0 {
		if cfg.RetryDelaySec > 86400 {
			return st, fmt.Errorf("retry delay must be between 0 and 86400 seconds")
		}
		retryDelay = cfg.RetryDelaySec
	}

	fwdCli := cfg.ForwardClient
	if fwdCli == nil {
		fwdCli = sink.NewDefaultHTTPClient(fwdTimeout, conc)
	}
	dst := cfg.Sink
	ownsSink := false
	if dst == nil {
		if strings.TrimSpace(cfg.ForwardURL) == "" {
			return st, fmt.Errorf("forward URL or Sink is required")
		}
		var err error
		dst, err = sink.NewHTTPSink(sink.HTTPConfig{
			TargetURL:           cfg.ForwardURL,
			ForwardSecret:       cfg.ForwardSecret,
			ExtraHeaders:        cfg.ExtraHeaders,
			Client:              fwdCli,
			MaxIdleConnsPerHost: conc,
		})
		if err != nil {
			return st, err
		}
		ownsSink = true
	}
	if ownsSink {
		defer dst.Close()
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
	var transientPullErrs int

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
			BodyEncoding:      "base64",
		})
		pulledAt := time.Now()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			mu.Lock()
			st.Errors++
			mu.Unlock()
			log.Warn("pull failed", "err", err)

			if isPermanentPullError(err) {
				wg.Wait()
				return st, err
			}
			transientPullErrs++
			if cfg.Once && transientPullErrs >= maxOnceTransientPullErrors {
				wg.Wait()
				return st, fmt.Errorf("pull failed after %d attempts: %w", transientPullErrs, err)
			}
			backoff := pullBackoff(transientPullErrs)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
			}
			continue
		}
		transientPullErrs = 0

		if len(events) == 0 {
			if cfg.Once {
				break
			}
			continue
		}
		leaseDeadline := pulledAt.Add(time.Duration(vis) * time.Second)
		for _, ev := range events {
			deadline := leaseDeadline
			if ev.LeaseExpires > 0 {
				srvDeadline := time.Unix(ev.LeaseExpires, 0)
				if srvDeadline.After(pulledAt) && srvDeadline.Before(deadline) {
					deadline = srvDeadline
				}
			}
			mu.Lock()
			st.Pulled++
			mu.Unlock()
			inFlight.Add(1)
			wg.Add(1)
			go func(ev client.LeasedEvent, deadline time.Time) {
				defer wg.Done()
				defer func() {
					inFlight.Add(-1)
					notifySlot()
				}()
				remaining := time.Until(deadline)
				if remaining <= 2*time.Second {
					log.Warn("skipping event with expired lease", "event_id", ev.EventID, "lease_expires_at", ev.LeaseExpires)
					mu.Lock()
					st.Errors++
					mu.Unlock()
					return
				}
				delivTimeout := fwdTimeout
				if maxDeliv := remaining - 2*time.Second; delivTimeout > maxDeliv {
					delivTimeout = maxDeliv
				}
				delivCtx, delivCancel := context.WithTimeout(context.Background(), delivTimeout)
				fwdErr := deliverOne(delivCtx, dst, ev)
				delivCancel()

				ackCtx, ackCancel := context.WithTimeout(context.Background(), ackTimeout)
				defer ackCancel()

				if fwdErr == nil {
					if ackErr := cfg.Client.Ack(ackCtx, cfg.QueueID, ev.LeaseToken); ackErr != nil {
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

				httpStatus := 0
				var httpErr *sink.HTTPStatusError
				if errors.As(fwdErr, &httpErr) {
					httpStatus = httpErr.StatusCode
				}
				reason := truncateUTF8(fwdErr.Error(), 256)
				if nackErr := cfg.Client.NackWithStatus(ackCtx, cfg.QueueID, ev.LeaseToken, retryDelay, reason, httpStatus); nackErr != nil {
					log.Warn("nack failed", "event_id", ev.EventID, "err", nackErr)
					mu.Lock()
					st.Errors++
					mu.Unlock()
					return
				}
				mu.Lock()
				st.Nacked++
				mu.Unlock()
			}(ev, deadline)
		}
	}
	wg.Wait()
	if cfg.Once && st.Errors > 0 {
		return st, fmt.Errorf("pull --once completed with %d error(s)", st.Errors)
	}
	return st, nil
}

func isPermanentPullError(err error) bool {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		return apiErr.IsPermanent()
	}
	msg := err.Error()
	return strings.Contains(msg, "invalid SPOOLHOOK_URL") ||
		strings.Contains(msg, "refusing to send Bearer API key") ||
		strings.Contains(msg, "unsupported URL scheme")
}

func pullBackoff(attempt int) time.Duration {
	if attempt <= 0 {
		attempt = 1
	}
	if attempt > 5 {
		attempt = 5
	}
	base := time.Duration(1<<uint(attempt-1)) * time.Second
	if base > maxPullBackoff {
		base = maxPullBackoff
	}
	jitter := time.Duration(rand.Int63n(int64(base/2) + 1))
	d := base + jitter
	if d > maxPullBackoff {
		return maxPullBackoff
	}
	return d
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func deliverOne(ctx context.Context, dst sink.Sink, ev client.LeasedEvent) error {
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
	meta := sink.EventMeta{
		EventID:      ev.EventID,
		QueueID:      ev.QueueID,
		DeliveryID:   ev.DeliveryID,
		AttemptCount: ev.AttemptCount,
		IsReplay:     ev.IsReplay,
		ReplayCount:  ev.ReplayCount,
		OrderingKey:  ev.OrderingKey,
		CreatedAt:    ev.CreatedAt,
		Headers:      ev.Headers,
	}
	for k, v := range ev.Headers {
		if strings.EqualFold(k, "X-Hook-Dedupe-Key") {
			meta.DedupeKey = v
			break
		}
	}
	return dst.Deliver(ctx, meta, body)
}
