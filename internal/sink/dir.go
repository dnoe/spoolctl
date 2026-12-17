package sink

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DirConfig configures atomic hot-folder file delivery via temp-file + fsync + os.Rename.
type DirConfig struct {
	Dir              string
	FilenameTemplate string // default "{timestamp_ms}_{event_id}{ext}"
	Extension        string // default ".json"
	Fsync            bool   // default true when constructed via NewDirSink unless DisableFsync is set
	DisableFsync     bool
	SkipIfExists     bool
	Now              func() time.Time
}

// DirSink writes each event payload atomically into a local directory without partial reads.
type DirSink struct {
	absDir       string
	tmpl         string
	ext          string
	fsync        bool
	skipIfExists bool
	now          func() time.Time
}

// NewDirSink validates configuration, ensures Dir exists, and constructs a DirSink.
func NewDirSink(cfg DirConfig) (*DirSink, error) {
	rawDir := strings.TrimSpace(cfg.Dir)
	if rawDir == "" {
		return nil, errors.New("dir sink requires non-empty --sink-dir")
	}
	absDir, err := filepath.Abs(rawDir)
	if err != nil {
		return nil, fmt.Errorf("resolve dir %q: %w", rawDir, err)
	}
	if err := os.MkdirAll(absDir, 0o750); err != nil {
		return nil, fmt.Errorf("create sink directory %q: %w", absDir, err)
	}
	ext := strings.TrimSpace(cfg.Extension)
	if ext == "" {
		ext = ".json"
	}
	if !strings.HasPrefix(ext, ".") {
		ext = "." + ext
	}
	ext = sanitizePathToken(ext)
	if ext == "." || strings.Contains(ext, "..") {
		return nil, fmt.Errorf("invalid file extension %q", cfg.Extension)
	}
	tmpl := strings.TrimSpace(cfg.FilenameTemplate)
	if tmpl == "" {
		tmpl = "{timestamp_ms}_{event_id}{ext}"
	}
	fsync := cfg.Fsync || !cfg.DisableFsync
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &DirSink{
		absDir:       absDir,
		tmpl:         tmpl,
		ext:          ext,
		fsync:        fsync,
		skipIfExists: cfg.SkipIfExists,
		now:          nowFn,
	}, nil
}

// Deliver writes body to a hidden temp file in absDir, optionally fsyncs, and atomically renames it into place.
func (d *DirSink) Deliver(ctx context.Context, meta EventMeta, body []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	filename := d.renderFilename(meta)
	target := filepath.Join(d.absDir, filename)
	if filepath.Dir(target) != d.absDir || filename == "" || filename == "." || filename == ".." {
		return fmt.Errorf("unsafe rendered filename %q", filename)
	}
	if d.skipIfExists {
		if _, err := os.Stat(target); err == nil {
			return nil
		}
	}

	tmp, err := os.CreateTemp(d.absDir, ".spool-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	written := 0
	for written < len(body) {
		n, wErr := tmp.Write(body[written:])
		written += n
		if wErr != nil {
			_ = tmp.Close()
			return fmt.Errorf("write temp file: %w", wErr)
		}
	}
	if d.fsync {
		if sErr := tmp.Sync(); sErr != nil {
			_ = tmp.Close()
			return fmt.Errorf("fsync temp file: %w", sErr)
		}
	}
	if cErr := tmp.Close(); cErr != nil {
		return fmt.Errorf("close temp file: %w", cErr)
	}
	_ = os.Chmod(tmpName, 0o640)
	if rErr := os.Rename(tmpName, target); rErr != nil {
		return fmt.Errorf("rename temp file to %q: %w", target, rErr)
	}
	cleanup = false
	return nil
}

// Close implements Sink.
func (d *DirSink) Close() error {
	return nil
}

func (d *DirSink) renderFilename(meta EventMeta) string {
	now := d.now().UTC()
	tsSec := meta.CreatedAt
	if tsSec <= 0 {
		tsSec = now.Unix()
	}
	tsMs := now.UnixMilli()
	if meta.CreatedAt > 0 {
		tsMs = meta.CreatedAt * 1000
	}
	eventID := sanitizePathToken(meta.EventID)
	if eventID == "" {
		eventID = "event"
	}
	queueID := sanitizePathToken(meta.QueueID)
	if queueID == "" {
		queueID = "queue"
	}
	ordKey := sanitizePathToken(meta.OrderingKey)
	if ordKey == "" {
		ordKey = "none"
	}
	dedupeKey := sanitizePathToken(meta.DedupeKey)
	if dedupeKey == "" {
		dedupeKey = "none"
	}
	repl := strings.NewReplacer(
		"{event_id}", eventID,
		"{queue_id}", queueID,
		"{ordering_key}", ordKey,
		"{dedupe_key}", dedupeKey,
		"{timestamp}", strconv.FormatInt(tsSec, 10),
		"{timestamp_ms}", strconv.FormatInt(tsMs, 10),
		"{ext}", d.ext,
	)
	name := repl.Replace(d.tmpl)
	name = strings.ReplaceAll(name, "/", "_")
	name = strings.ReplaceAll(name, "\\", "_")
	name = strings.TrimLeft(name, ".")
	if name == "" {
		name = eventID + d.ext
	}
	return name
}

func sanitizePathToken(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.ReplaceAll(b.String(), "..", "_")
	return out
}
