package sink

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func FuzzResolveSQLDriverAndDSNNoSecretLeak(f *testing.F) {
	f.Add("mysql://admin:CANARY_SECRET_1@bad host:3306/db")
	f.Add("postgres://user:CANARY_SECRET_2@db.example.com:5432/app?sslmode=disable")
	f.Add("sqlserver://sa:CANARY_SECRET_3@db.example.com:1433?encrypt=disable")
	f.Add("user:CANARY_SECRET_4@tcp(db.example.com:3306)/app")
	f.Add("mysql://u:CANARY_SECRET_5%ZZ@/db")
	f.Fuzz(func(t *testing.T, raw string) {
		canary := "CANARY_SECRET_"
		// Inject canary into malformed strings that already contain '@'.
		if strings.Contains(raw, canary) {
			if _, _, err := resolveSQLDriverAndDSN("", raw); err != nil && strings.Contains(err.Error(), canary) {
				t.Fatalf("leaked canary in error for %q: %v", redactDSN(raw), err)
			}
			if r := redactDSN(raw); strings.Contains(r, canary) {
				t.Fatalf("redactDSN leaked canary: %q", r)
			}
		}
	})
}

func FuzzDirSinkRenderFilename(f *testing.F) {
	f.Add("evt_123", "q_1", "ord", "dedupe")
	f.Add(strings.Repeat("a", 300), "../evil", "a/b\\c", "x:y?z")
	f.Add("CON", "NUL", "COM1", "LPT9")
	dir := f.TempDir()
	ds, err := NewDirSink(DirConfig{Dir: dir, Extension: ".json", Now: func() time.Time { return time.Unix(1700000000, 0).UTC() }})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, evtID, qID, ord, dedupe string) {
		name := ds.renderFilename(EventMeta{EventID: evtID, QueueID: qID, OrderingKey: ord, DedupeKey: dedupe})
		if len(name) == 0 || len(name) > maxRenderedFilenameBytes {
			t.Fatalf("invalid filename len=%d: %q", len(name), name)
		}
		if strings.ContainsAny(name, "/\\\x00") || strings.Contains(name, "..") {
			t.Fatalf("unsafe filename: %q", name)
		}
		if filepath.Base(name) != name {
			t.Fatalf("filename escapes directory: %q", name)
		}
	})
}
