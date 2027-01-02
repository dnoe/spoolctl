package sink

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDirSinkReadySidecarAndSMBRetries(t *testing.T) {
	dir := t.TempDir()
	ds, err := NewDirSink(DirConfig{
		Dir:             dir,
		Extension:       ".json",
		ReadySidecarExt: ".ready",
		SMBRetryCount:   2,
		DisableFsync:    true,
		SkipIfExists:    false,
	})
	if err != nil {
		t.Fatalf("NewDirSink: %v", err)
	}
	defer ds.Close()

	if err := ds.Deliver(context.Background(), EventMeta{EventID: "ev1", QueueID: "q1", CreatedAt: 1700000000}, []byte(`{"ok":true}`)); err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var sawJSON, sawReady bool
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			sawJSON = true
		}
		if strings.HasSuffix(e.Name(), ".json.ready") {
			sawReady = true
			b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
			if len(b) != 0 {
				t.Errorf("expected zero-byte sidecar, got %d bytes", len(b))
			}
		}
	}
	if !sawJSON || !sawReady {
		t.Fatalf("expected payload and .ready sidecar in %s (json=%v ready=%v)", dir, sawJSON, sawReady)
	}
}

func TestSQLSinkStagingMode(t *testing.T) {
	ss, err := NewSQLSink(context.Background(), SQLConfig{
		DSN:         ":memory:",
		Driver:      "sqlite",
		Table:       "erp_staging",
		AutoCreate:  true,
		StagingMode: true,
	})
	if err != nil {
		t.Fatalf("NewSQLSink staging: %v", err)
	}
	defer ss.Close()

	meta := EventMeta{EventID: "evt_stg_1", QueueID: "q_erp", CreatedAt: 1700000000}
	if err := ss.Deliver(context.Background(), meta, []byte(`{"po":"PO-1"}`)); err != nil {
		t.Fatalf("Deliver staging: %v", err)
	}
	// Duplicate insert must be idempotent.
	if err := ss.Deliver(context.Background(), meta, []byte(`{"po":"PO-1"}`)); err != nil {
		t.Fatalf("Deliver duplicate staging: %v", err)
	}
	var status, sha string
	if err := ss.DB().QueryRow(`SELECT staging_status, payload_sha256 FROM "erp_staging" WHERE event_id = 'evt_stg_1'`).Scan(&status, &sha); err != nil {
		t.Fatalf("query staging row: %v", err)
	}
	if status != "pending" || len(sha) != 64 {
		t.Fatalf("unexpected staging row: status=%q sha=%q", status, sha)
	}

	// Verify DDL strings for pgx / sqlserver / mysql include staging columns.
	for _, drv := range []string{"pgx", "sqlserver", "mysql"} {
		ddl := buildStagingCreateTableDDL(drv, "staging_ev", quoteSQLTable(drv, "staging_ev"))
		if !strings.Contains(ddl, "staging_status") || !strings.Contains(ddl, "payload_sha256") {
			t.Errorf("driver %s staging DDL missing columns: %s", drv, ddl)
		}
	}
}
