package sink

import (
	"context"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestSQLSinkDSNParsingDDLAndQuoting(t *testing.T) {
	// IPv6 MySQL URL without port + special password chars + default charset=utf8mb4
	drv, dsn, err := resolveSQLDriverAndDSN("", "mysql://app:p%40ss@[::1]/events")
	if err != nil || drv != "mysql" {
		t.Fatalf("mysql IPv6 parse failed: drv=%q err=%v", drv, err)
	}
	if !strings.Contains(dsn, "tcp([::1]:3306)") || !strings.Contains(dsn, "charset=utf8mb4") || !strings.Contains(dsn, "p@ss") {
		t.Fatalf("unexpected mysql normalized DSN: %q", dsn)
	}

	// mssql:// scheme rewritten to sqlserver:// (remote plaintext allowed only with allowInsecure=true)
	if _, _, err := resolveSQLDriverAndDSN("", "mssql://sa:pw@db.local:1433?database=hooks&encrypt=disable"); err == nil {
		t.Fatal("expected remote plaintext mssql:// to be rejected without allowInsecure")
	}
	drv, dsn, err = resolveSQLDriverAndDSNWithTLS("", "mssql://sa:pw@db.local:1433?database=hooks&encrypt=disable", true)
	if err != nil || drv != "sqlserver" || !strings.HasPrefix(dsn, "sqlserver://") {
		t.Fatalf("mssql rewrite failed: drv=%q dsn=%q err=%v", drv, dsn, err)
	}
	// Remote postgres:// and mysql:// require TLS unless allowInsecure=true.
	if _, _, err := resolveSQLDriverAndDSN("", "postgres://u:canary@db.example.com/app"); err == nil || strings.Contains(err.Error(), "canary") {
		t.Fatalf("expected non-TLS postgres error without secret, got %v", err)
	}
	if _, _, err := resolveSQLDriverAndDSN("", "mysql://u:canary@db.example.com/app"); err == nil || strings.Contains(err.Error(), "canary") {
		t.Fatalf("expected non-TLS mysql error without secret, got %v", err)
	}
	if _, _, err := resolveSQLDriverAndDSN("", "postgres://u:pw@db.example.com/app?sslmode=require"); err != nil {
		t.Fatalf("expected TLS postgres DSN to pass, got %v", err)
	}
	if _, _, err := resolveSQLDriverAndDSN("", "mysql://u:pw@db.example.com/app?tls=true"); err != nil {
		t.Fatalf("expected TLS mysql DSN to pass, got %v", err)
	}

	// Windows sqlite:///C:/... path normalized
	drv, dsn, err = resolveSQLDriverAndDSN("", "sqlite:///C:/spool/events.db")
	if err != nil || drv != "sqlite" || dsn != "C:/spool/events.db" {
		t.Fatalf("windows sqlite path failed: drv=%q dsn=%q err=%v", drv, dsn, err)
	}

	// Invalid explicit driver rejected
	if _, _, err := resolveSQLDriverAndDSN("oracle", "oracle://host/db"); err == nil {
		t.Fatal("expected unsupported driver error")
	}

	// DDL & insert query checks across dialects
	mysqlDDL := buildCreateTableDDL("mysql", "order", quoteSQLTable("mysql", "order"))
	if !strings.Contains(mysqlDDL, "`order`") || !strings.Contains(mysqlDDL, "utf8mb4") || !strings.Contains(mysqlDDL, "VARCHAR(512)") || !strings.Contains(mysqlDDL, "dedupe_key TEXT") {
		t.Fatalf("unexpected mysql DDL: %s", mysqlDDL)
	}
	mysqlIns := buildInsertQuery("mysql", quoteSQLTable("mysql", "order"))
	if strings.Contains(strings.ToUpper(mysqlIns), "INSERT IGNORE") || !strings.Contains(mysqlIns, "ON DUPLICATE KEY UPDATE") {
		t.Fatalf("mysql insert must use ON DUPLICATE KEY UPDATE instead of INSERT IGNORE: %s", mysqlIns)
	}
	mssqlIns := buildInsertQuery("sqlserver", quoteSQLTable("sqlserver", "dbo.order"))
	if !strings.Contains(mssqlIns, "[dbo].[order]") || !strings.Contains(mssqlIns, "UPDLOCK, HOLDLOCK") {
		t.Fatalf("sqlserver insert missing quoting or UPDLOCK/HOLDLOCK: %s", mssqlIns)
	}
}

func TestSQLSinkSQLiteConcurrencyBinaryAndLongKeys(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "concurrent.db")
	// Reserved word table name "order"
	s, err := NewSQLSink(ctx, SQLConfig{
		DSN:        "sqlite://" + dbPath,
		Table:      "order",
		AutoCreate: true,
	})
	if err != nil {
		t.Fatalf("NewSQLSink: %v", err)
	}
	defer s.Close()

	// Concurrent deliveries with 8 workers must never hit SQLITE_BUSY.
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := range 32 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			meta := EventMeta{
				EventID:      fmt.Sprintf("evt_c_%03d", i),
				QueueID:      "q_conc",
				OrderingKey:  strings.Repeat("o", 256),
				DedupeKey:    strings.Repeat("d", 4096),
				AttemptCount: 1,
				Headers:      map[string]string{"X-Test": "ok\x00nul"},
			}
			if err := s.Deliver(ctx, meta, []byte(`{"i":1}`)); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent SQLite Deliver failed: %v", err)
	}

	// Binary/non-UTF-8 + NUL payload stored as base64 without corruption.
	bin := []byte{0x00, 0xff, 0xfe, 0x41, 0x00, 0x80}
	if err := s.Deliver(ctx, EventMeta{
		EventID: "evt_bin_1", QueueID: "q_bin", AttemptCount: 1, Headers: nil,
	}, bin); err != nil {
		t.Fatalf("binary Deliver failed: %v", err)
	}
	var payload, enc, hdrs string
	if err := s.DB().QueryRow(`SELECT payload, payload_encoding, headers_json FROM "order" WHERE event_id = 'evt_bin_1'`).Scan(&payload, &enc, &hdrs); err != nil {
		t.Fatal(err)
	}
	if enc != "base64" || hdrs != "{}" {
		t.Fatalf("unexpected binary row encoding=%q hdrs=%q", enc, hdrs)
	}
	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || string(decoded) != string(bin) {
		t.Fatalf("binary payload mismatch: decoded=%x err=%v", decoded, err)
	}

	// :memory: SQLite must keep single connection so table persists across Deliver calls.
	mem, err := NewSQLSink(ctx, SQLConfig{DSN: "sqlite://:memory:", Table: "events", AutoCreate: true})
	if err != nil {
		t.Fatalf("NewSQLSink :memory: failed: %v", err)
	}
	defer mem.Close()
	if err := mem.Deliver(ctx, EventMeta{EventID: "evt_mem_1", QueueID: "q_1"}, []byte(`{}`)); err != nil {
		t.Fatalf(":memory: Deliver failed: %v", err)
	}

	// Recycled SQLite connection must retain busy_timeout=5000 via DSN _pragma.
	s.DB().SetConnMaxLifetime(1)
	if err := s.DB().PingContext(ctx); err != nil {
		t.Fatalf("ping after recycle: %v", err)
	}
	var busy int
	if err := s.DB().QueryRowContext(ctx, `PRAGMA busy_timeout;`).Scan(&busy); err != nil {
		t.Fatalf("query busy_timeout after recycle: %v", err)
	}
	if busy < 5000 {
		t.Fatalf("expected busy_timeout>=5000 on recycled SQLite conn, got %d", busy)
	}
}

func TestRedactDSNNoSecretLeak(t *testing.T) {
	canary := "SUPER_SECRET_CANARY_987654"
	cases := []string{
		"mysql://admin:" + canary + "@bad host:3306/db",
		"mysql://admin:" + canary + "@/missinghost",
		"mysql://admin:" + canary + "@[unclosed/db",
		"postgres://admin:" + canary + "@db.example.com:5432/app",
		"sqlserver://admin:" + canary + "@db.example.com:1433?encrypt=disable",
		"admin:" + canary + "@tcp(db.example.com:3306)/app",
		"mysql://user:" + canary + "%ZZ@host/db",
	}
	for _, raw := range cases {
		if r := redactDSN(raw); strings.Contains(r, canary) {
			t.Fatalf("redactDSN(%q) leaked canary: %q", raw, r)
		}
		if _, _, err := resolveSQLDriverAndDSN("", raw); err != nil && strings.Contains(err.Error(), canary) {
			t.Fatalf("resolveSQLDriverAndDSN leaked canary: %v", err)
		}
	}
}
