package sink

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"
)

func TestSQLTLSBypassAndUnixScrubbing(t *testing.T) {
	// @unix( credential scrubbing
	unixDSN := "alice:s3cr3tPass@unix(/var/run/mysqld/mysqld.sock)/app"
	if got := scrubSecretsFromError(unixDSN, errors.New("dial failed for "+unixDSN)); strings.Contains(got, "s3cr3tPass") {
		t.Fatalf("expected @unix( password scrubbed, got %q", got)
	}
	// libpq password= scrubbing
	libpqSecret := "host=db.example.com user=alice password=pgSecretValue dbname=app sslmode=require"
	if got := scrubSecretsFromError(libpqSecret, errors.New("connect failed: pgSecretValue")); strings.Contains(got, "pgSecretValue") {
		t.Fatalf("expected libpq password scrubbed, got %q", got)
	}

	rejected := []struct {
		name   string
		driver string
		dsn    string
	}{
		{"libpq_localhost_suffix", "pgx", "host=localhost.evil.com dbname=app"},
		{"libpq_127_prefix_multi", "pgx", "host=127.0.0.1,db.evil.com dbname=app"},
		{"libpq_hostaddr_remote", "pgx", "host=localhost hostaddr=203.0.113.5 dbname=app"},
		{"libpq_sslmode_prefer", "pgx", "host=db.example.com dbname=app sslmode=prefer"},
		{"pgurl_query_host_bypass", "pgx", "postgres://u:pw@localhost/app?host=evil.example.com"},
		{"pgurl_query_hostaddr_bypass", "pgx", "postgres://u:pw@localhost/app?hostaddr=1.2.3.4"},
		{"pgurl_multi_host_bypass", "pgx", "postgres://u:pw@localhost,evil.example.com/app"},
		{"mysql_skip_verify", "mysql", "mysql://u:pw@db.example.com/app?tls=skip-verify"},
		{"mysql_preferred", "mysql", "mysql://u:pw@db.example.com/app?tls=preferred"},
		{"sqlserver_default_omitted", "sqlserver", "sqlserver://sa:pw@db.example.com:1433?database=hooks"},
		{"sqlserver_optional", "sqlserver", "sqlserver://sa:pw@db.example.com:1433?database=hooks&encrypt=optional&trustservercertificate=false"},
		{"sqlserver_missing_trust_false", "sqlserver", "sqlserver://sa:pw@db.example.com:1433?database=hooks&encrypt=true"},
		{"sqlserver_trust_true", "sqlserver", "sqlserver://sa:pw@db.example.com:1433?database=hooks&encrypt=true&trustservercertificate=true"},
		{"sqlserver_adonet_omitted", "sqlserver", "server=db.example.com;database=hooks"},
	}
	for _, tc := range rejected {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if _, _, err := resolveSQLDriverAndDSN(tc.driver, tc.dsn); err == nil {
				t.Fatalf("expected DSN %q to be rejected by TLS guard", tc.dsn)
			}
		})
	}

	accepted := []struct {
		name   string
		driver string
		dsn    string
	}{
		{"libpq_localhost_exact", "pgx", "host=localhost dbname=app"},
		{"libpq_unix_socket", "pgx", "host=/var/run/postgresql dbname=app"},
		{"libpq_remote_verify_full", "pgx", "host=db.example.com dbname=app sslmode=verify-full"},
		{"libpq_quoted_pw_remote_require", "pgx", "host=db.example.com password='a b\\'' sslmode=require"},
		{"pgurl_query_host_require", "pgx", "postgres://u:pw@localhost/app?host=evil.example.com&sslmode=require"},
		{"sqlserver_remote_strict_verified", "sqlserver", "sqlserver://sa:pw@db.example.com:1433?database=hooks&encrypt=true&trustservercertificate=false"},
		{"sqlserver_remote_adonet_verified", "sqlserver", "server=db.example.com;database=hooks;encrypt=true;trustservercertificate=false"},
		{"mysql_remote_tls_true", "mysql", "mysql://u:pw@db.example.com/app?tls=true"},
	}
	for _, tc := range accepted {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			if _, _, err := resolveSQLDriverAndDSN(tc.driver, tc.dsn); err != nil {
				t.Fatalf("expected DSN %q to be accepted, got %v", tc.dsn, err)
			}
		})
	}
}

func TestDirSinkHardlinkFallbackAndUTF8Truncation(t *testing.T) {
	dir := t.TempDir()
	s, err := NewDirSink(DirConfig{
		Dir:              dir,
		FilenameTemplate: strings.Repeat("é", 200) + "{ext}",
		Extension:        ".json",
		SkipIfExists:     true,
	})
	if err != nil {
		t.Fatalf("NewDirSink: %v", err)
	}
	defer s.Close()

	// UTF-8 safe truncation: must remain valid UTF-8 and <= maxRenderedFilenameBytes.
	name := s.renderFilename(EventMeta{EventID: "evt_utf8"})
	if len(name) > maxRenderedFilenameBytes || !utf8.ValidString(name) || !strings.HasSuffix(name, ".json") {
		t.Fatalf("invalid truncated UTF-8 filename (len=%d, valid=%v): %q", len(name), utf8.ValidString(name), name)
	}

	// Hardlink unsupported fallback preserves first file and rejects non-ENOENT link errors.
	s2, err := NewDirSink(DirConfig{
		Dir:              dir,
		FilenameTemplate: "{event_id}{ext}",
		Extension:        ".json",
		SkipIfExists:     true,
	})
	if err != nil {
		t.Fatalf("NewDirSink s2: %v", err)
	}
	defer s2.Close()

	s2.linkFn = func(oldname, newname string) error { return syscall.ENOTSUP }
	if err := s2.Deliver(context.Background(), EventMeta{EventID: "fallback_1"}, []byte(`{"v":1}`)); err != nil {
		t.Fatalf("fallback first deliver failed: %v", err)
	}
	if err := s2.Deliver(context.Background(), EventMeta{EventID: "fallback_1"}, []byte(`{"v":2}`)); err != nil {
		t.Fatalf("fallback second deliver failed: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "fallback_1.json"))
	if err != nil || string(got) != `{"v":1}` {
		t.Fatalf("expected fallback SkipIfExists to preserve first file, got %q err=%v", string(got), err)
	}

	// Unexpected non-unsupported os.Link error (e.g. EACCES) must fail instead of falling back to Rename.
	s2.linkFn = func(oldname, newname string) error { return syscall.EACCES }
	if err := s2.Deliver(context.Background(), EventMeta{EventID: "fallback_eacces"}, []byte(`{"v":3}`)); err == nil {
		t.Fatal("expected EACCES from os.Link to return error without Rename fallback")
	}
}
