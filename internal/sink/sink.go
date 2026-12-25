// Package sink implements delivery destinations for spoolctl pulled events
// (HTTP webhook forwarding, atomic local hot-folder drops, and pure-Go SQL inserts).
package sink

import "context"

// EventMeta describes the leased event being delivered to a sink.
type EventMeta struct {
	EventID      string
	QueueID      string
	DeliveryID   string
	AttemptCount int
	IsReplay     bool
	ReplayCount  int
	OrderingKey  string
	DedupeKey    string
	CreatedAt    int64
	Headers      map[string]string
}

// Sink delivers a single webhook event payload to a destination.
type Sink interface {
	Deliver(ctx context.Context, meta EventMeta, body []byte) error
	Close() error
}
