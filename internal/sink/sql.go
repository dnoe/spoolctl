package sink

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	mysqldrv "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"
	_ "modernc.org/sqlite"
)

var validSQLTableRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)

// SQLConfig configures pure-Go SQL table insertion for pulled webhook events.
type SQLConfig struct {
	DSN              string
	Driver           string // optional: pgx | mysql | sqlserver | sqlite (auto-detected from DSN if omitted)
	Table            string // default "spoolhook_events"
	AutoCreate       bool
	StagingMode      bool // adds staging_status='pending' and payload_sha256 columns for ERP staging pipelines
	AllowInsecureSQL bool
}

// SQLSink inserts pulled events idempotently into PostgreSQL, MySQL, SQL Server, or SQLite
// using pure-Go CGO-free drivers, keyed by event_id to prevent duplicate rows on retries.
type SQLSink struct {
	db          *sql.DB
	driver      string
	table       string
	quotedTable string
	stagingMode bool
}

// NewSQLSink opens the SQL connection, optionally creates the target table, and verifies connectivity.
func NewSQLSink(ctx context.Context, cfg SQLConfig) (*SQLSink, error) {
	dsn := strings.TrimSpace(cfg.DSN)
	if dsn == "" {
		return nil, errors.New("sql sink requires non-empty --sink-sql DSN")
	}
	driver, normDSN, err := resolveSQLDriverAndDSNWithTLS(cfg.Driver, dsn, cfg.AllowInsecureSQL)
	if err != nil {
		return nil, err
	}
	table := strings.TrimSpace(cfg.Table)
	if table == "" {
		table = "spoolhook_events"
	}
	if !validSQLTableRE.MatchString(table) {
		return nil, fmt.Errorf("invalid SQL table identifier %q", table)
	}

	openDSN := normDSN
	if driver == "sqlite" {
		openDSN = withSQLitePragmas(normDSN)
	}
	db, err := sql.Open(driver, openDSN)
	if err != nil {
		return nil, fmt.Errorf("open sql %s (%s): %s", driver, redactDSN(dsn), scrubSecretsFromError(dsn, err))
	}
	if driver == "sqlite" {
		// Serialize SQLite access to prevent SQLITE_BUSY under concurrent pull workers and keep :memory: consistent.
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
	} else {
		db.SetMaxOpenConns(8)
		db.SetMaxIdleConns(4)
		db.SetConnMaxLifetime(15 * time.Minute)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sql %s (%s): %s", driver, redactDSN(dsn), scrubSecretsFromError(dsn, err))
	}
	if driver == "sqlite" {
		var busyTimeout int
		if err := db.QueryRowContext(pingCtx, `PRAGMA busy_timeout;`).Scan(&busyTimeout); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("verify sqlite busy_timeout: %w", err)
		}
		if busyTimeout < 5000 {
			if _, err := db.ExecContext(pingCtx, `PRAGMA busy_timeout = 5000;`); err != nil {
				_ = db.Close()
				return nil, fmt.Errorf("configure sqlite busy_timeout: %w", err)
			}
		}
		if !isSQLiteMemoryDSN(normDSN) {
			var mode string
			if err := db.QueryRowContext(pingCtx, `PRAGMA journal_mode = WAL;`).Scan(&mode); err != nil {
				_ = db.Close()
				return nil, fmt.Errorf("configure sqlite journal_mode WAL: %w", err)
			}
			if !strings.EqualFold(mode, "wal") {
				_ = db.Close()
				return nil, fmt.Errorf("configure sqlite journal_mode WAL: got %q", mode)
			}
		}
	}

	s := &SQLSink{
		db:          db,
		driver:      driver,
		table:       table,
		quotedTable: quoteSQLTable(driver, table),
		stagingMode: cfg.StagingMode,
	}
	if cfg.AutoCreate {
		ddlCtx, ddlCancel := context.WithTimeout(ctx, 10*time.Second)
		defer ddlCancel()
		if err := s.ensureTable(ddlCtx); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("ensure sql table %q: %w", table, err)
		}
	}
	return s, nil
}

// Deliver performs an idempotent insert (no-op if event_id already exists).
func (s *SQLSink) Deliver(ctx context.Context, meta EventMeta, body []byte) error {
	hdrBytes, err := marshalSanitizedHeaders(meta.Headers)
	if err != nil {
		return fmt.Errorf("marshal headers: %w", err)
	}
	createdAt := meta.CreatedAt
	if createdAt <= 0 {
		createdAt = time.Now().UTC().Unix()
	}
	receivedAt := time.Now().UTC().Format(time.RFC3339Nano)
	payloadText, payloadEncoding := encodePayloadForSQL(body)

	query := s.insertQuery()
	args := []any{
		meta.EventID,
		meta.QueueID,
		meta.OrderingKey,
		meta.DedupeKey,
		meta.AttemptCount,
		createdAt,
		receivedAt,
		string(hdrBytes),
		payloadText,
		payloadEncoding,
	}
	if s.stagingMode {
		sum := sha256.Sum256(body)
		args = append(args, "pending", hex.EncodeToString(sum[:]))
	}
	_, err = s.db.ExecContext(ctx, query, args...)
	if err != nil {
		if s.driver == "sqlserver" && isMSSQLDuplicateKeyError(err) {
			return nil
		}
		return fmt.Errorf("insert sql %s: %w", s.driver, err)
	}
	return nil
}

func (s *SQLSink) insertQuery() string {
	if s.stagingMode {
		return buildStagingInsertQuery(s.driver, s.quotedTable)
	}
	return buildInsertQuery(s.driver, s.quotedTable)
}

func buildStagingInsertQuery(driver, quotedTable string) string {
	switch driver {
	case "pgx":
		return fmt.Sprintf(`INSERT INTO %s (event_id, queue_id, ordering_key, dedupe_key, attempt_count, created_at_unix, received_at_utc, headers_json, payload, payload_encoding, staging_status, payload_sha256)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
ON CONFLICT (event_id) DO NOTHING`, quotedTable)
	case "sqlite":
		return fmt.Sprintf(`INSERT INTO %s (event_id, queue_id, ordering_key, dedupe_key, attempt_count, created_at_unix, received_at_utc, headers_json, payload, payload_encoding, staging_status, payload_sha256)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(event_id) DO NOTHING`, quotedTable)
	case "mysql":
		return fmt.Sprintf(`INSERT INTO %s (event_id, queue_id, ordering_key, dedupe_key, attempt_count, created_at_unix, received_at_utc, headers_json, payload, payload_encoding, staging_status, payload_sha256)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE event_id = event_id`, quotedTable)
	case "sqlserver":
		return fmt.Sprintf(`IF NOT EXISTS (SELECT 1 FROM %s WITH (UPDLOCK, HOLDLOCK) WHERE event_id = @p1)
INSERT INTO %s (event_id, queue_id, ordering_key, dedupe_key, attempt_count, created_at_unix, received_at_utc, headers_json, payload, payload_encoding, staging_status, payload_sha256)
VALUES (@p1, @p2, @p3, @p4, @p5, @p6, @p7, @p8, @p9, @p10, @p11, @p12)`, quotedTable, quotedTable)
	default:
		return ""
	}
}

func buildInsertQuery(driver, quotedTable string) string {
	switch driver {
	case "pgx":
		return fmt.Sprintf(`INSERT INTO %s (event_id, queue_id, ordering_key, dedupe_key, attempt_count, created_at_unix, received_at_utc, headers_json, payload, payload_encoding)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT (event_id) DO NOTHING`, quotedTable)
	case "sqlite":
		return fmt.Sprintf(`INSERT INTO %s (event_id, queue_id, ordering_key, dedupe_key, attempt_count, created_at_unix, received_at_utc, headers_json, payload, payload_encoding)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(event_id) DO NOTHING`, quotedTable)
	case "mysql":
		return fmt.Sprintf(`INSERT INTO %s (event_id, queue_id, ordering_key, dedupe_key, attempt_count, created_at_unix, received_at_utc, headers_json, payload, payload_encoding)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON DUPLICATE KEY UPDATE event_id = event_id`, quotedTable)
	case "sqlserver":
		return fmt.Sprintf(`IF NOT EXISTS (SELECT 1 FROM %s WITH (UPDLOCK, HOLDLOCK) WHERE event_id = @p1)
INSERT INTO %s (event_id, queue_id, ordering_key, dedupe_key, attempt_count, created_at_unix, received_at_utc, headers_json, payload, payload_encoding)
VALUES (@p1, @p2, @p3, @p4, @p5, @p6, @p7, @p8, @p9, @p10)`, quotedTable, quotedTable)
	default:
		return ""
	}
}

func encodePayloadForSQL(body []byte) (string, string) {
	if utf8.Valid(body) && !bytes.ContainsRune(body, 0) {
		return string(body), "utf8"
	}
	return base64.StdEncoding.EncodeToString(body), "base64"
}

func marshalSanitizedHeaders(hdrs map[string]string) ([]byte, error) {
	clean := make(map[string]string, len(hdrs))
	for k, v := range hdrs {
		ck := strings.ReplaceAll(k, "\x00", "")
		cv := strings.ReplaceAll(v, "\x00", "")
		clean[ck] = cv
	}
	return json.Marshal(clean)
}

func isMSSQLDuplicateKeyError(err error) bool {
	var sqlErr mssql.Error
	if errors.As(err, &sqlErr) {
		return sqlErr.Number == 2627 || sqlErr.Number == 2601
	}
	return false
}

func quoteSQLTable(driver, table string) string {
	parts := strings.Split(table, ".")
	for i, p := range parts {
		switch driver {
		case "mysql":
			parts[i] = "`" + p + "`"
		case "sqlserver":
			parts[i] = "[" + p + "]"
		default:
			parts[i] = `"` + p + `"`
		}
	}
	return strings.Join(parts, ".")
}

// Close closes the underlying *sql.DB connection pool.
func (s *SQLSink) Close() error {
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}

// DB exposes the underlying *sql.DB for testing/diagnostics.
func (s *SQLSink) DB() *sql.DB {
	return s.db
}

func (s *SQLSink) ensureTable(ctx context.Context) error {
	var ddl string
	if s.stagingMode {
		ddl = buildStagingCreateTableDDL(s.driver, s.table, s.quotedTable)
	} else {
		ddl = buildCreateTableDDL(s.driver, s.table, s.quotedTable)
	}
	if ddl == "" {
		return fmt.Errorf("unsupported SQL driver %q", s.driver)
	}
	_, err := s.db.ExecContext(ctx, ddl)
	return err
}

func buildStagingCreateTableDDL(driver, rawTable, quotedTable string) string {
	switch driver {
	case "pgx":
		return fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	event_id VARCHAR(128) PRIMARY KEY,
	queue_id VARCHAR(128) NOT NULL,
	ordering_key VARCHAR(512) NOT NULL DEFAULT '',
	dedupe_key TEXT NOT NULL DEFAULT '',
	attempt_count INTEGER NOT NULL DEFAULT 1,
	created_at_unix BIGINT NOT NULL,
	received_at_utc VARCHAR(64) NOT NULL,
	headers_json JSONB NOT NULL,
	payload TEXT NOT NULL,
	payload_encoding VARCHAR(16) NOT NULL DEFAULT 'utf8',
	staging_status VARCHAR(32) NOT NULL DEFAULT 'pending',
	payload_sha256 VARCHAR(64) NOT NULL DEFAULT ''
)`, quotedTable)
	case "sqlite":
		return fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	event_id TEXT PRIMARY KEY,
	queue_id TEXT NOT NULL,
	ordering_key TEXT NOT NULL DEFAULT '',
	dedupe_key TEXT NOT NULL DEFAULT '',
	attempt_count INTEGER NOT NULL DEFAULT 1,
	created_at_unix INTEGER NOT NULL,
	received_at_utc TEXT NOT NULL,
	headers_json TEXT NOT NULL,
	payload TEXT NOT NULL,
	payload_encoding TEXT NOT NULL DEFAULT 'utf8',
	staging_status TEXT NOT NULL DEFAULT 'pending',
	payload_sha256 TEXT NOT NULL DEFAULT ''
)`, quotedTable)
	case "mysql":
		return fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	event_id VARCHAR(128) PRIMARY KEY,
	queue_id VARCHAR(128) NOT NULL,
	ordering_key VARCHAR(512) NOT NULL DEFAULT '',
	dedupe_key TEXT NOT NULL,
	attempt_count INT NOT NULL DEFAULT 1,
	created_at_unix BIGINT NOT NULL,
	received_at_utc VARCHAR(64) NOT NULL,
	headers_json TEXT NOT NULL,
	payload LONGTEXT NOT NULL,
	payload_encoding VARCHAR(16) NOT NULL DEFAULT 'utf8',
	staging_status VARCHAR(32) NOT NULL DEFAULT 'pending',
	payload_sha256 VARCHAR(64) NOT NULL DEFAULT ''
) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`, quotedTable)
	case "sqlserver":
		return fmt.Sprintf(`IF OBJECT_ID(N'%s', N'U') IS NULL
CREATE TABLE %s (
	event_id NVARCHAR(128) PRIMARY KEY,
	queue_id NVARCHAR(128) NOT NULL,
	ordering_key NVARCHAR(512) NOT NULL DEFAULT '',
	dedupe_key NVARCHAR(MAX) NOT NULL DEFAULT '',
	attempt_count INT NOT NULL DEFAULT 1,
	created_at_unix BIGINT NOT NULL,
	received_at_utc NVARCHAR(64) NOT NULL,
	headers_json NVARCHAR(MAX) NOT NULL,
	payload NVARCHAR(MAX) NOT NULL,
	payload_encoding NVARCHAR(16) NOT NULL DEFAULT 'utf8',
	staging_status NVARCHAR(32) NOT NULL DEFAULT 'pending',
	payload_sha256 NVARCHAR(64) NOT NULL DEFAULT ''
)`, rawTable, quotedTable)
	default:
		return ""
	}
}

func buildCreateTableDDL(driver, rawTable, quotedTable string) string {
	switch driver {
	case "pgx":
		return fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	event_id VARCHAR(128) PRIMARY KEY,
	queue_id VARCHAR(128) NOT NULL,
	ordering_key VARCHAR(512) NOT NULL DEFAULT '',
	dedupe_key TEXT NOT NULL DEFAULT '',
	attempt_count INTEGER NOT NULL DEFAULT 1,
	created_at_unix BIGINT NOT NULL,
	received_at_utc VARCHAR(64) NOT NULL,
	headers_json JSONB NOT NULL,
	payload TEXT NOT NULL,
	payload_encoding VARCHAR(16) NOT NULL DEFAULT 'utf8'
)`, quotedTable)
	case "sqlite":
		return fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	event_id TEXT PRIMARY KEY,
	queue_id TEXT NOT NULL,
	ordering_key TEXT NOT NULL DEFAULT '',
	dedupe_key TEXT NOT NULL DEFAULT '',
	attempt_count INTEGER NOT NULL DEFAULT 1,
	created_at_unix INTEGER NOT NULL,
	received_at_utc TEXT NOT NULL,
	headers_json TEXT NOT NULL,
	payload TEXT NOT NULL,
	payload_encoding TEXT NOT NULL DEFAULT 'utf8'
)`, quotedTable)
	case "mysql":
		return fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	event_id VARCHAR(128) PRIMARY KEY,
	queue_id VARCHAR(128) NOT NULL,
	ordering_key VARCHAR(512) NOT NULL DEFAULT '',
	dedupe_key TEXT NOT NULL,
	attempt_count INT NOT NULL DEFAULT 1,
	created_at_unix BIGINT NOT NULL,
	received_at_utc VARCHAR(64) NOT NULL,
	headers_json TEXT NOT NULL,
	payload LONGTEXT NOT NULL,
	payload_encoding VARCHAR(16) NOT NULL DEFAULT 'utf8'
) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`, quotedTable)
	case "sqlserver":
		return fmt.Sprintf(`IF OBJECT_ID(N'%s', N'U') IS NULL
CREATE TABLE %s (
	event_id NVARCHAR(128) PRIMARY KEY,
	queue_id NVARCHAR(128) NOT NULL,
	ordering_key NVARCHAR(512) NOT NULL DEFAULT '',
	dedupe_key NVARCHAR(MAX) NOT NULL DEFAULT '',
	attempt_count INT NOT NULL DEFAULT 1,
	created_at_unix BIGINT NOT NULL,
	received_at_utc NVARCHAR(64) NOT NULL,
	headers_json NVARCHAR(MAX) NOT NULL,
	payload NVARCHAR(MAX) NOT NULL,
	payload_encoding NVARCHAR(16) NOT NULL DEFAULT 'utf8'
)`, rawTable, quotedTable)
	default:
		return ""
	}
}

func isSQLiteMemoryDSN(dsn string) bool {
	lower := strings.ToLower(strings.TrimSpace(dsn))
	return lower == ":memory:" || strings.Contains(lower, "mode=memory")
}

func withSQLitePragmas(normDSN string) string {
	trimmed := strings.TrimSpace(normDSN)
	if strings.EqualFold(trimmed, ":memory:") {
		return "file::memory:?_pragma=busy_timeout(5000)"
	}
	sep := "?"
	if strings.Contains(trimmed, "?") {
		sep = "&"
	}
	out := trimmed
	if !strings.Contains(strings.ToLower(out), "busy_timeout") {
		out += sep + "_pragma=busy_timeout(5000)"
		sep = "&"
	}
	if !isSQLiteMemoryDSN(out) && !strings.Contains(strings.ToLower(out), "journal_mode") {
		out += sep + "_pragma=journal_mode(WAL)"
	}
	return out
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// redactDSN strips embedded userinfo/passwords from SQL URLs and Go MySQL DSNs,
// even when the DSN is syntactically malformed.
func redactDSN(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "<empty>"
	}
	if idx := strings.Index(s, "://"); idx >= 0 {
		scheme := s[:idx]
		rest := s[idx+3:]
		// Authority ends at first '/', '?', or '#'.
		endAuth := len(rest)
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			endAuth = i
		}
		authority := rest[:endAuth]
		tail := rest[endAuth:]
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			return scheme + "://***@" + authority[at+1:] + tail
		}
		// Even without an authority delimiter, if a stray '@' appears anywhere in a malformed URL, omit the prefix.
		if at := strings.LastIndexByte(rest, '@'); at >= 0 {
			return scheme + "://***@" + rest[at+1:]
		}
		return scheme + "://<redacted>"
	}
	// Go MySQL DSN syntax: user:password@tcp(host:port)/db or @unix(/path)/db
	lower := strings.ToLower(s)
	for _, marker := range []string{"@tcp(", "@unix("} {
		if idx := strings.Index(lower, marker); idx >= 0 {
			return "***" + s[idx:]
		}
	}
	if strings.Contains(s, "@") {
		return "<redacted>"
	}
	return "<redacted>"
}

func scrubSecretsFromError(rawDSN string, err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	s := strings.TrimSpace(rawDSN)
	if s != "" && strings.Contains(msg, s) {
		msg = strings.ReplaceAll(msg, s, redactDSN(s))
	}
	if u, perr := url.Parse(s); perr == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			msg = strings.ReplaceAll(msg, pw, "***")
		}
		if usr := u.User.Username(); usr != "" && len(usr) >= 4 {
			msg = strings.ReplaceAll(msg, usr, "***")
		}
	} else if idx := strings.Index(s, "://"); idx >= 0 {
		rest := s[idx+3:]
		if at := strings.LastIndexByte(rest, '@'); at >= 0 {
			cred := rest[:at]
			if colon := strings.IndexByte(cred, ':'); colon >= 0 {
				pw := cred[colon+1:]
				if pw != "" {
					msg = strings.ReplaceAll(msg, pw, "***")
				}
			}
		}
	} else {
		lowerS := strings.ToLower(s)
		scrubbed := false
		for _, marker := range []string{"@tcp(", "@unix("} {
			if idx := strings.Index(lowerS, marker); idx > 0 {
				cred := s[:idx]
				if colon := strings.IndexByte(cred, ':'); colon >= 0 {
					pw := cred[colon+1:]
					if pw != "" {
						msg = strings.ReplaceAll(msg, pw, "***")
					}
				}
				scrubbed = true
				break
			}
		}
		if !scrubbed {
			if kv, err := parseLibpqDSN(s); err == nil {
				for _, pw := range kv["password"] {
					if pw != "" {
						msg = strings.ReplaceAll(msg, pw, "***")
					}
				}
			}
		}
	}
	return msg
}

// parseLibpqDSN parses whitespace-separated libpq key=value pairs supporting
// single-quoted values with \' and \\ escaping.
func parseLibpqDSN(s string) (map[string][]string, error) {
	out := make(map[string][]string)
	i := 0
	n := len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' || s[i] == '\v' || s[i] == '\f') {
			i++
		}
		if i >= n {
			break
		}
		kStart := i
		for i < n && s[i] != '=' && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r' {
			i++
		}
		key := strings.ToLower(strings.TrimSpace(s[kStart:i]))
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
			i++
		}
		if key == "" || i >= n || s[i] != '=' {
			return nil, fmt.Errorf("invalid libpq DSN syntax")
		}
		i++ // skip '='
		for i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
			i++
		}
		var val string
		if i < n && s[i] == '\'' {
			i++ // skip opening quote
			var b strings.Builder
			closed := false
			for i < n {
				c := s[i]
				if c == '\\' && i+1 < n {
					i++
					b.WriteByte(s[i])
					i++
					continue
				}
				if c == '\'' {
					i++
					closed = true
					break
				}
				b.WriteByte(c)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated quoted value in libpq DSN")
			}
			val = b.String()
		} else {
			vStart := i
			for i < n && s[i] != ' ' && s[i] != '\t' && s[i] != '\n' && s[i] != '\r' && s[i] != '\v' && s[i] != '\f' {
				if s[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				i++
			}
			rawVal := s[vStart:i]
			if strings.ContainsRune(rawVal, '\\') {
				var b strings.Builder
				for j := 0; j < len(rawVal); j++ {
					if rawVal[j] == '\\' && j+1 < len(rawVal) {
						j++
					}
					b.WriteByte(rawVal[j])
				}
				val = b.String()
			} else {
				val = rawVal
			}
		}
		out[key] = append(out[key], val)
	}
	return out, nil
}

func isLocalPostgresHostEntry(h string, allowUnix bool) bool {
	h = strings.TrimSpace(h)
	if h == "" {
		return true
	}
	if allowUnix && strings.HasPrefix(h, "/") {
		return true
	}
	return isLoopbackHost(h)
}

func stripOptionalPort(hostPort string) string {
	hp := strings.TrimSpace(hostPort)
	if hp == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(hp); err == nil {
		return h
	}
	return hp
}

func isValidStrictSSLMode(mode string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "require", "verify-ca", "verify-full":
		return true
	default:
		return false
	}
}

func validateRemoteSQLTLS(driver, rawDSN, normDSN string, allowInsecure bool) error {
	if allowInsecure || driver == "sqlite" {
		return nil
	}
	switch driver {
	case "pgx":
		lower := strings.ToLower(strings.TrimSpace(normDSN))
		isURL := strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://")
		if !isURL {
			kv, err := parseLibpqDSN(normDSN)
			if err != nil {
				return fmt.Errorf("invalid postgres DSN %s", redactDSN(rawDSN))
			}
			allLocal := true
			for _, rawHost := range kv["host"] {
				for _, part := range strings.Split(rawHost, ",") {
					if !isLocalPostgresHostEntry(part, true) {
						allLocal = false
					}
				}
			}
			for _, rawAddr := range kv["hostaddr"] {
				for _, part := range strings.Split(rawAddr, ",") {
					if !isLocalPostgresHostEntry(part, false) {
						allLocal = false
					}
				}
			}
			if allLocal {
				return nil
			}
			modes := kv["sslmode"]
			mode := ""
			if len(modes) > 0 {
				mode = strings.ToLower(strings.TrimSpace(modes[len(modes)-1]))
			}
			if isValidStrictSSLMode(mode) {
				return nil
			}
			if mode == "" {
				return fmt.Errorf("refusing non-TLS remote postgres DSN %s (missing sslmode=require); pass --allow-insecure-sql to override", redactDSN(rawDSN))
			}
			return fmt.Errorf("refusing non-TLS remote postgres DSN %s (sslmode=%s); pass --allow-insecure-sql to override", redactDSN(rawDSN), mode)
		}
		u, err := url.Parse(normDSN)
		if err != nil {
			return fmt.Errorf("invalid postgres URL %s", redactDSN(rawDSN))
		}
		allLocal := true
		for _, part := range strings.Split(u.Host, ",") {
			if !isLocalPostgresHostEntry(stripOptionalPort(part), true) {
				allLocal = false
			}
		}
		var sslmode string
		for k, vals := range u.Query() {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "host":
				for _, v := range vals {
					for _, part := range strings.Split(v, ",") {
						if !isLocalPostgresHostEntry(part, true) {
							allLocal = false
						}
					}
				}
			case "hostaddr":
				for _, v := range vals {
					for _, part := range strings.Split(v, ",") {
						if !isLocalPostgresHostEntry(part, false) {
							allLocal = false
						}
					}
				}
			case "sslmode":
				if len(vals) > 0 {
					sslmode = strings.ToLower(strings.TrimSpace(vals[len(vals)-1]))
				}
			}
		}
		if allLocal {
			return nil
		}
		if isValidStrictSSLMode(sslmode) {
			return nil
		}
		if sslmode == "" {
			sslmode = "prefer/unset"
		}
		return fmt.Errorf("refusing non-TLS remote postgres DSN %s (sslmode=%s); pass --allow-insecure-sql to override", redactDSN(rawDSN), sslmode)
	case "mysql":
		cfg, err := mysqldrv.ParseDSN(normDSN)
		if err != nil {
			return fmt.Errorf("invalid mysql DSN %s", redactDSN(rawDSN))
		}
		if cfg.Net == "unix" {
			return nil
		}
		host, _, herr := net.SplitHostPort(cfg.Addr)
		if herr != nil {
			host = cfg.Addr
		}
		if isLoopbackHost(host) {
			return nil
		}
		tlsMode := strings.ToLower(strings.TrimSpace(cfg.TLSConfig))
		if tlsMode == "" || tlsMode == "false" || tlsMode == "skip-verify" || tlsMode == "preferred" {
			return fmt.Errorf("refusing non-TLS remote mysql DSN %s (set tls=true or pass --allow-insecure-sql)", redactDSN(rawDSN))
		}
		return nil
	case "sqlserver":
		lower := strings.ToLower(strings.TrimSpace(normDSN))
		if strings.HasPrefix(lower, "sqlserver://") {
			u, err := url.Parse(normDSN)
			if err != nil {
				return fmt.Errorf("invalid sqlserver DSN %s", redactDSN(rawDSN))
			}
			if isLoopbackHost(u.Hostname()) {
				return nil
			}
			var enc, trust string
			for k, vals := range u.Query() {
				if len(vals) == 0 {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(k)) {
				case "encrypt":
					enc = strings.ToLower(strings.TrimSpace(vals[len(vals)-1]))
				case "trustservercertificate":
					trust = strings.ToLower(strings.TrimSpace(vals[len(vals)-1]))
				}
			}
			if enc != "true" && enc != "strict" {
				if enc == "" {
					enc = "unset"
				}
				return fmt.Errorf("refusing non-TLS remote sqlserver DSN %s (encrypt=%s; require encrypt=true&trustservercertificate=false); pass --allow-insecure-sql to override", redactDSN(rawDSN), enc)
			}
			if trust != "false" {
				if trust == "" {
					trust = "unset"
				}
				return fmt.Errorf("refusing remote sqlserver DSN without certificate verification %s (trustservercertificate=%s; require trustservercertificate=false); pass --allow-insecure-sql to override", redactDSN(rawDSN), trust)
			}
			return nil
		}
		// ADO.NET semicolon key=value DSN
		var hosts []string
		var enc, trust string
		for _, part := range strings.Split(normDSN, ";") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			eq := strings.IndexByte(part, '=')
			if eq <= 0 {
				return fmt.Errorf("invalid sqlserver DSN %s", redactDSN(rawDSN))
			}
			k := strings.ToLower(strings.TrimSpace(part[:eq]))
			v := strings.TrimSpace(part[eq+1:])
			switch k {
			case "server", "data source", "addr", "address", "network address":
				h := v
				if idx := strings.IndexByte(h, ','); idx >= 0 {
					h = h[:idx]
				}
				if idx := strings.IndexByte(h, '\\'); idx >= 0 {
					h = h[:idx]
				}
				hosts = append(hosts, h)
			case "encrypt":
				enc = strings.ToLower(v)
			case "trustservercertificate":
				trust = strings.ToLower(v)
			}
		}
		if len(hosts) == 0 {
			return fmt.Errorf("refusing remote sqlserver DSN without server host %s", redactDSN(rawDSN))
		}
		allLocal := true
		for _, h := range hosts {
			if !isLoopbackHost(stripOptionalPort(h)) {
				allLocal = false
			}
		}
		if allLocal {
			return nil
		}
		if enc != "true" && enc != "strict" {
			if enc == "" {
				enc = "unset"
			}
			return fmt.Errorf("refusing non-TLS remote sqlserver DSN %s (encrypt=%s; require encrypt=true;trustservercertificate=false); pass --allow-insecure-sql to override", redactDSN(rawDSN), enc)
		}
		if trust != "false" {
			if trust == "" {
				trust = "unset"
			}
			return fmt.Errorf("refusing remote sqlserver DSN without certificate verification %s (trustservercertificate=%s; require trustservercertificate=false); pass --allow-insecure-sql to override", redactDSN(rawDSN), trust)
		}
		return nil
	}
	return nil
}

func resolveSQLDriverAndDSN(explicitDriver, rawDSN string) (string, string, error) {
	return resolveSQLDriverAndDSNWithTLS(explicitDriver, rawDSN, false)
}

func resolveSQLDriverAndDSNWithTLS(explicitDriver, rawDSN string, allowInsecure bool) (string, string, error) {
	lower := strings.ToLower(strings.TrimSpace(rawDSN))
	drv := strings.ToLower(strings.TrimSpace(explicitDriver))
	switch drv {
	case "":
	case "postgres", "postgresql", "pgx":
		drv = "pgx"
	case "mysql":
		drv = "mysql"
	case "sqlite", "sqlite3":
		drv = "sqlite"
	case "mssql", "sqlserver":
		drv = "sqlserver"
	default:
		return "", "", fmt.Errorf("unsupported SQL driver %q (expected pgx, mysql, sqlserver, or sqlite)", explicitDriver)
	}

	if drv == "" {
		switch {
		case strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://"):
			drv = "pgx"
		case strings.HasPrefix(lower, "mysql://"):
			drv = "mysql"
		case strings.HasPrefix(lower, "sqlserver://") || strings.HasPrefix(lower, "mssql://"):
			drv = "sqlserver"
		case strings.HasPrefix(lower, "sqlite://") || strings.HasPrefix(lower, "file:") || lower == ":memory:" || strings.HasSuffix(lower, ".db") || strings.HasSuffix(lower, ".sqlite"):
			drv = "sqlite"
		default:
			if strings.Contains(lower, "@tcp(") || strings.Contains(lower, "@unix(") {
				drv = "mysql"
			} else {
				return "", "", errors.New("unable to infer SQL driver from --sink-sql DSN (use postgres://, mysql://, sqlserver://, sqlite:// or pass --sink-sql-driver)")
			}
		}
	}

	normDSN := strings.TrimSpace(rawDSN)
	switch drv {
	case "sqlserver":
		if strings.HasPrefix(lower, "mssql://") {
			normDSN = "sqlserver://" + normDSN[len("mssql://"):]
		}
	case "sqlite":
		if strings.HasPrefix(lower, "sqlite://") {
			normDSN = normDSN[len("sqlite://"):]
			// Normalize Windows drive-letter URLs such as sqlite:///C:/path/to.db -> C:/path/to.db.
			if len(normDSN) >= 3 && normDSN[0] == '/' &&
				((normDSN[1] >= 'A' && normDSN[1] <= 'Z') || (normDSN[1] >= 'a' && normDSN[1] <= 'z')) &&
				normDSN[2] == ':' {
				normDSN = normDSN[1:]
			}
		}
	case "mysql":
		if strings.HasPrefix(lower, "mysql://") {
			u, err := url.Parse(normDSN)
			if err != nil || u.Hostname() == "" {
				return "", "", fmt.Errorf("invalid mysql URL %s", redactDSN(rawDSN))
			}
			cfg := mysqldrv.NewConfig()
			cfg.Net = "tcp"
			port := u.Port()
			if port == "" {
				port = "3306"
			}
			cfg.Addr = net.JoinHostPort(u.Hostname(), port)
			if u.User != nil {
				cfg.User = u.User.Username()
				if pw, ok := u.User.Password(); ok {
					cfg.Passwd = pw
				}
			}
			cfg.DBName = strings.TrimPrefix(u.Path, "/")
			q := u.Query()
			if q.Get("charset") == "" {
				q.Set("charset", "utf8mb4")
			}
			if tlsVal := strings.TrimSpace(q.Get("tls")); tlsVal != "" {
				cfg.TLSConfig = tlsVal
				q.Del("tls")
			}
			if len(q) > 0 {
				cfg.Params = make(map[string]string, len(q))
				for k, vals := range q {
					if len(vals) > 0 {
						cfg.Params[k] = vals[0]
					}
				}
			}
			normDSN = cfg.FormatDSN()
		}
	}
	if err := validateRemoteSQLTLS(drv, rawDSN, normDSN, allowInsecure); err != nil {
		return "", "", err
	}
	return drv, normDSN, nil
}
