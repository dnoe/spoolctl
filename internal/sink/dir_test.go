package sink

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDirSinkHardeningGuardsAndConcurrency(t *testing.T) {
	dir := t.TempDir()
	// Seed a legacy stale temp file to verify startup cleanup.
	stale := filepath.Join(dir, ".spool-legacy.tmp")
	if err := os.WriteFile(stale, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Extension containing ".." must be rejected before sanitizing.
	if _, err := NewDirSink(DirConfig{Dir: dir, Extension: "..json"}); err == nil {
		t.Fatal("expected invalid extension error for ..json")
	}

	s, err := NewDirSink(DirConfig{
		Dir:              dir,
		FilenameTemplate: "{dedupe_key}_{event_id}{ext}",
		Extension:        ".json",
		SkipIfExists:     true,
		Now:              func() time.Time { return time.Unix(1700000000, 0).UTC() },
	})
	if err != nil {
		t.Fatalf("NewDirSink: %v", err)
	}
	defer s.Close()

	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("expected stale temp file removed on startup")
	}

	// Windows reserved DOS device name gets prefixed with "_"
	name := s.renderFilename(EventMeta{EventID: "evt1"})
	s2, _ := NewDirSink(DirConfig{Dir: dir, FilenameTemplate: "CON{ext}"})
	if res := s2.renderFilename(EventMeta{EventID: "evt1"}); res != "_CON.json" {
		t.Fatalf("expected _CON.json for Windows reserved name, got %q", res)
	}
	_ = name

	// Very long dedupe_key capped <= 240 bytes while preserving event_id and extension.
	longName := s.renderFilename(EventMeta{
		EventID:   "evt_keep",
		DedupeKey: strings.Repeat("a", 400),
	})
	if len(longName) > maxRenderedFilenameBytes || !strings.HasSuffix(longName, "_evt_keep.json") {
		t.Fatalf("unexpected capped filename (len=%d): %q", len(longName), longName)
	}

	// Concurrent SkipIfExists delivery must preserve the winning payload without clobbering.
	var wg sync.WaitGroup
	first := []byte(`{"winner":true}`)
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			payload := first
			if i > 0 {
				payload = []byte(`{"winner":false}`)
			}
			_ = s.Deliver(context.Background(), EventMeta{EventID: "evt_race", DedupeKey: "dk"}, payload)
		}(i)
	}
	wg.Wait()
	got, err := os.ReadFile(filepath.Join(dir, s.renderFilename(EventMeta{EventID: "evt_race", DedupeKey: "dk"})))
	if err != nil || len(got) == 0 {
		t.Fatalf("expected winning file persisted, got %q err=%v", got, err)
	}
}
