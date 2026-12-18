package sink

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDirSinkAtomicDeliveryAndTraversalGuard(t *testing.T) {
	dir := t.TempDir()
	s, err := NewDirSink(DirConfig{
		Dir:              dir,
		FilenameTemplate: "{queue_id}_{event_id}{ext}",
		Extension:        "json",
		SkipIfExists:     true,
		Now:              func() time.Time { return time.Unix(1700000000, 0).UTC() },
	})
	if err != nil {
		t.Fatalf("NewDirSink: %v", err)
	}
	defer s.Close()

	payload := []byte(`{"invoice":"INV-1"}`)
	meta := EventMeta{
		EventID:     "../evil/evt_1",
		QueueID:     "q_prod",
		OrderingKey: "acct/1",
	}
	if err := s.Deliver(context.Background(), meta, payload); err != nil {
		t.Fatalf("Deliver: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var files []os.DirEntry
	for _, ent := range entries {
		if !ent.IsDir() {
			files = append(files, ent)
		}
	}
	if len(files) != 1 {
		t.Fatalf("expected 1 file in sink dir, got %d", len(files))
	}
	name := files[0].Name()
	if strings.Contains(name, "..") || strings.Contains(name, "/") || strings.HasPrefix(name, ".spool-") {
		t.Fatalf("unexpected filename %q", name)
	}
	got, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || string(got) != string(payload) {
		t.Fatalf("unexpected file contents: %q err=%v", string(got), err)
	}

	// SkipIfExists idempotency: second delivery with different bytes keeps original file
	if err := s.Deliver(context.Background(), meta, []byte(`{"invoice":"MUTATED"}`)); err != nil {
		t.Fatalf("second Deliver: %v", err)
	}
	got2, _ := os.ReadFile(filepath.Join(dir, name))
	if string(got2) != string(payload) {
		t.Fatalf("SkipIfExists should preserve first file, got %q", string(got2))
	}
}

func TestSQLSinkSQLiteAutoCreateAndIdempotency(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "events.db")
	s, err := NewSQLSink(context.Background(), SQLConfig{
		DSN:        "sqlite://" + dbPath,
		Table:      "webhook_events",
		AutoCreate: true,
	})
	if err != nil {
		t.Fatalf("NewSQLSink sqlite: %v", err)
	}
	defer s.Close()

	meta := EventMeta{
		EventID:      "evt_sql_1",
		QueueID:      "q_orders",
		OrderingKey:  "cust_99",
		DedupeKey:    "dedupe_99",
		AttemptCount: 1,
		CreatedAt:    1700000123,
		Headers:      map[string]string{"X-Hook-Event": "order.paid"},
	}
	body := []byte(`{"id":99,"status":"paid"}`)
	if err := s.Deliver(context.Background(), meta, body); err != nil {
		t.Fatalf("first SQL Deliver: %v", err)
	}
	// Duplicate redelivery of same event_id must succeed idempotently (no error, no 2nd row).
	meta.AttemptCount = 2
	if err := s.Deliver(context.Background(), meta, []byte(`{"id":99,"status":"duplicate"}`)); err != nil {
		t.Fatalf("duplicate SQL Deliver: %v", err)
	}

	var count int
	var gotPayload string
	if err := s.DB().QueryRow(`SELECT COUNT(*), MAX(payload) FROM webhook_events WHERE event_id = ?`, "evt_sql_1").Scan(&count, &gotPayload); err != nil {
		t.Fatalf("QueryRow: %v", err)
	}
	if count != 1 || gotPayload != string(body) {
		t.Fatalf("expected 1 original row, got count=%d payload=%q", count, gotPayload)
	}

	// Reject SQL-injection table names
	if _, err := NewSQLSink(context.Background(), SQLConfig{DSN: "sqlite://" + dbPath, Table: "events; DROP TABLE users"}); err == nil {
		t.Fatalf("expected invalid SQL table error")
	}
}
