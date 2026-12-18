package sink

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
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
	DSN        string
	Driver     string // optional: pgx | mysql | sqlserver | sqlite (auto-detected from DSN if omitted)
	Table      string // default "spoolhook_events"
	AutoCreate bool
}

// SQLSink inserts pulled events idempotently into PostgreSQL, MySQL, SQL Server, or SQLite
// using pure-Go CGO-free drivers, keyed by event_id to prevent duplicate rows on retries.
type SQLSink struct {
	db          *sql.DB
	driver      string
	table       string
	quotedTable string
}

// NewSQLSink opens the SQL connection, optionally creates the target table, and verifies connectivity.
func NewSQLSink(ctx context.Context, cfg SQLConfig) (*SQLSink, error) {
	dsn := strings.TrimSpace(cfg.DSN)
	if dsn == "" {
		return nil, errors.New("sql sink requires non-empty --sink-sql DSN")
	}
	driver, normDSN, err := resolveSQLDriverAndDSN(cfg.Driver, dsn)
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

	db, err := sql.Open(driver, normDSN)
	if err != nil {
		return nil, fmt.Errorf("open sql %s: %w", driver, err)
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
		return nil, fmt.Errorf("ping sql %s: %w", driver, err)
	}
	if driver == "sqlite" {
		if _, err := db.ExecContext(pingCtx, `PRAGMA busy_timeout = 5000;`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configure sqlite busy_timeout: %w", err)
		}
		lowerDSN := strings.ToLower(strings.TrimSpace(normDSN))
		if lowerDSN != ":memory:" && !strings.Contains(lowerDSN, "mode=memory") {
			_, _ = db.ExecContext(pingCtx, `PRAGMA journal_mode = WAL;`)
		}
	}

	s := &SQLSink{
		db:          db,
		driver:      driver,
		table:       table,
		quotedTable: quoteSQLTable(driver, table),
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
	_, err = s.db.ExecContext(ctx, query,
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
	)
	if err != nil {
		if s.driver == "sqlserver" && isMSSQLDuplicateKeyError(err) {
			return nil
		}
		return fmt.Errorf("insert sql %s: %w", s.driver, err)
	}
	return nil
}

func (s *SQLSink) insertQuery() string {
	return buildInsertQuery(s.driver, s.quotedTable)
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
	ddl := buildCreateTableDDL(s.driver, s.table, s.quotedTable)
	if ddl == "" {
		return fmt.Errorf("unsupported SQL driver %q", s.driver)
	}
	_, err := s.db.ExecContext(ctx, ddl)
	return err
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

func resolveSQLDriverAndDSN(explicitDriver, rawDSN string) (string, string, error) {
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
				return "", "", fmt.Errorf("invalid mysql URL %q", rawDSN)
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
	return drv, normDSN, nil
}
