package sink

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	maxRenderedFilenameBytes = 240
	stagingDirName           = ".spool-tmp"
)

// DirConfig configures atomic hot-folder file delivery via temp-file + fsync + atomic link/rename.
type DirConfig struct {
	Dir              string
	FilenameTemplate string // default "{timestamp_ms}_{event_id}{ext}"
	Extension        string // default ".json"
	DisableFsync     bool
	SkipIfExists     bool
	Now              func() time.Time
}

// DirSink writes each event payload atomically into a local directory without partial reads.
type DirSink struct {
	absDir       string
	tmpDir       string
	tmpl         string
	ext          string
	fsync        bool
	skipIfExists bool
	now          func() time.Time
}

// NewDirSink validates configuration, ensures Dir and staging dir exist, sweeps stale temp files, and constructs a DirSink.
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
	tmpDir := filepath.Join(absDir, stagingDirName)
	if err := os.MkdirAll(tmpDir, 0o750); err != nil {
		return nil, fmt.Errorf("create staging directory %q: %w", tmpDir, err)
	}
	sweepStaleTempFiles(tmpDir)
	sweepStaleTempFiles(absDir)

	rawExt := strings.TrimSpace(cfg.Extension)
	if rawExt == "" {
		rawExt = ".json"
	}
	if strings.Contains(rawExt, "..") || strings.ContainsAny(rawExt, "/\\:\x00") {
		return nil, fmt.Errorf("invalid file extension %q", cfg.Extension)
	}
	ext := rawExt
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
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &DirSink{
		absDir:       absDir,
		tmpDir:       tmpDir,
		tmpl:         tmpl,
		ext:          ext,
		fsync:        !cfg.DisableFsync,
		skipIfExists: cfg.SkipIfExists,
		now:          nowFn,
	}, nil
}

func sweepStaleTempFiles(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		nm := ent.Name()
		if strings.HasPrefix(nm, ".spool-") && strings.HasSuffix(nm, ".tmp") {
			_ = os.Remove(filepath.Join(dir, nm))
		}
	}
}

// Deliver writes body to a temp file in the staging directory, chmods and optionally fsyncs,
// atomically places it into absDir (no-overwrite os.Link when SkipIfExists is true), and fsyncs absDir.
func (d *DirSink) Deliver(ctx context.Context, meta EventMeta, body []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	filename := d.renderFilename(meta)
	target := filepath.Join(d.absDir, filename)
	if filepath.Dir(target) != d.absDir || filename == "" || filename == "." || filename == ".." {
		return fmt.Errorf("unsafe rendered filename %q", filename)
	}

	tmp, err := os.CreateTemp(d.tmpDir, ".spool-*.tmp")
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
	if cErr := tmp.Chmod(0o640); cErr != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", cErr)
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

	if d.skipIfExists {
		err := os.Link(tmpName, target)
		if err == nil {
			_ = os.Remove(tmpName)
			cleanup = false
			if d.fsync {
				if sErr := syncDir(d.absDir); sErr != nil {
					return fmt.Errorf("fsync sink directory: %w", sErr)
				}
			}
			return nil
		}
		if errors.Is(err, os.ErrExist) {
			return nil
		}
		// Fallback for filesystems that do not support hardlinks.
		if _, statErr := os.Lstat(target); statErr == nil {
			return nil
		}
		if rErr := os.Rename(tmpName, target); rErr != nil {
			return fmt.Errorf("place temp file to %q: %w", target, rErr)
		}
		cleanup = false
		if d.fsync {
			if sErr := syncDir(d.absDir); sErr != nil {
				return fmt.Errorf("fsync sink directory: %w", sErr)
			}
		}
		return nil
	}

	if rErr := os.Rename(tmpName, target); rErr != nil {
		return fmt.Errorf("rename temp file to %q: %w", target, rErr)
	}
	cleanup = false
	if d.fsync {
		if sErr := syncDir(d.absDir); sErr != nil {
			return fmt.Errorf("fsync sink directory: %w", sErr)
		}
	}
	return nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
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
	name = sanitizeTemplateResult(name)
	if name == "" {
		name = eventID + d.ext
	}
	if len(name) > maxRenderedFilenameBytes {
		sum := sha256.Sum256([]byte(meta.EventID + "\x00" + name))
		hashSuffix := "_" + hex.EncodeToString(sum[:6]) + d.ext
		keep := maxRenderedFilenameBytes - len(hashSuffix)
		if keep < 1 {
			keep = 1
		}
		prefix := strings.TrimRight(name[:min(len(name), keep)], "._-")
		name = prefix + hashSuffix
	}
	if isWindowsReservedName(name) {
		name = "_" + name
	}
	return name
}

func sanitizeTemplateResult(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == '/' || c == '\\' || c == ':' || c == '<' || c == '>' || c == '"' || c == '|' || c == '?' || c == '*' {
			b.WriteByte('_')
		} else {
			b.WriteByte(c)
		}
	}
	out := strings.ReplaceAll(b.String(), "..", "_")
	out = strings.TrimLeft(out, ".")
	out = strings.TrimRight(out, ". ")
	return out
}

func isWindowsReservedName(name string) bool {
	base := name
	if idx := strings.IndexByte(base, '.'); idx >= 0 {
		base = base[:idx]
	}
	switch strings.ToUpper(base) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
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
