package sink

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"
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
	db     *sql.DB
	driver string
	table  string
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
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(15 * time.Minute)

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := db.PingContext(pingCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping sql %s: %w", driver, err)
	}

	s := &SQLSink{
		db:     db,
		driver: driver,
		table:  table,
	}
	if cfg.AutoCreate {
		if err := s.ensureTable(ctx); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("ensure sql table %q: %w", table, err)
		}
	}
	return s, nil
}

// Deliver performs an idempotent insert (no-op if event_id already exists).
func (s *SQLSink) Deliver(ctx context.Context, meta EventMeta, body []byte) error {
	hdrBytes, err := json.Marshal(meta.Headers)
	if err != nil {
		return fmt.Errorf("marshal headers: %w", err)
	}
	createdAt := meta.CreatedAt
	if createdAt <= 0 {
		createdAt = time.Now().UTC().Unix()
	}
	receivedAt := time.Now().UTC().Format(time.RFC3339Nano)
	payloadText := string(body)

	var query string
	switch s.driver {
	case "pgx":
		query = fmt.Sprintf(`INSERT INTO %s (event_id, queue_id, ordering_key, dedupe_key, attempt_count, created_at_unix, received_at_utc, headers_json, payload)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
ON CONFLICT (event_id) DO NOTHING`, s.table)
	case "sqlite":
		query = fmt.Sprintf(`INSERT OR IGNORE INTO %s (event_id, queue_id, ordering_key, dedupe_key, attempt_count, created_at_unix, received_at_utc, headers_json, payload)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, s.table)
	case "mysql":
		query = fmt.Sprintf(`INSERT IGNORE INTO %s (event_id, queue_id, ordering_key, dedupe_key, attempt_count, created_at_unix, received_at_utc, headers_json, payload)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, s.table)
	case "sqlserver":
		query = fmt.Sprintf(`IF NOT EXISTS (SELECT 1 FROM %s WHERE event_id = @p1)
INSERT INTO %s (event_id, queue_id, ordering_key, dedupe_key, attempt_count, created_at_unix, received_at_utc, headers_json, payload)
VALUES (@p1, @p2, @p3, @p4, @p5, @p6, @p7, @p8, @p9)`, s.table, s.table)
	default:
		return fmt.Errorf("unsupported SQL driver %q", s.driver)
	}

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
	)
	if err != nil {
		return fmt.Errorf("insert sql %s: %w", s.driver, err)
	}
	return nil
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
	switch s.driver {
	case "pgx":
		ddl = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	event_id VARCHAR(128) PRIMARY KEY,
	queue_id VARCHAR(128) NOT NULL,
	ordering_key VARCHAR(255) NOT NULL DEFAULT '',
	dedupe_key VARCHAR(255) NOT NULL DEFAULT '',
	attempt_count INTEGER NOT NULL DEFAULT 1,
	created_at_unix BIGINT NOT NULL,
	received_at_utc VARCHAR(64) NOT NULL,
	headers_json JSONB NOT NULL,
	payload TEXT NOT NULL
)`, s.table)
	case "sqlite":
		ddl = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	event_id TEXT PRIMARY KEY,
	queue_id TEXT NOT NULL,
	ordering_key TEXT NOT NULL DEFAULT '',
	dedupe_key TEXT NOT NULL DEFAULT '',
	attempt_count INTEGER NOT NULL DEFAULT 1,
	created_at_unix INTEGER NOT NULL,
	received_at_utc TEXT NOT NULL,
	headers_json TEXT NOT NULL,
	payload TEXT NOT NULL
)`, s.table)
	case "mysql":
		ddl = fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
	event_id VARCHAR(128) PRIMARY KEY,
	queue_id VARCHAR(128) NOT NULL,
	ordering_key VARCHAR(255) NOT NULL DEFAULT '',
	dedupe_key VARCHAR(255) NOT NULL DEFAULT '',
	attempt_count INT NOT NULL DEFAULT 1,
	created_at_unix BIGINT NOT NULL,
	received_at_utc VARCHAR(64) NOT NULL,
	headers_json TEXT NOT NULL,
	payload LONGTEXT NOT NULL
)`, s.table)
	case "sqlserver":
		ddl = fmt.Sprintf(`IF OBJECT_ID(N'%s', N'U') IS NULL
CREATE TABLE %s (
	event_id NVARCHAR(128) PRIMARY KEY,
	queue_id NVARCHAR(128) NOT NULL,
	ordering_key NVARCHAR(255) NOT NULL DEFAULT '',
	dedupe_key NVARCHAR(255) NOT NULL DEFAULT '',
	attempt_count INT NOT NULL DEFAULT 1,
	created_at_unix BIGINT NOT NULL,
	received_at_utc NVARCHAR(64) NOT NULL,
	headers_json NVARCHAR(MAX) NOT NULL,
	payload NVARCHAR(MAX) NOT NULL
)`, s.table, s.table)
	default:
		return fmt.Errorf("unsupported SQL driver %q", s.driver)
	}
	_, err := s.db.ExecContext(ctx, ddl)
	return err
}

func resolveSQLDriverAndDSN(explicitDriver, rawDSN string) (string, string, error) {
	lower := strings.ToLower(strings.TrimSpace(rawDSN))
	drv := strings.ToLower(strings.TrimSpace(explicitDriver))
	switch drv {
	case "postgres", "postgresql", "pgx":
		drv = "pgx"
	case "sqlite", "sqlite3":
		drv = "sqlite"
	case "mssql", "sqlserver":
		drv = "sqlserver"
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
			// Support bare go-sql-driver/mysql DSN like user:pass@tcp(host:3306)/db
			if strings.Contains(lower, "@tcp(") || strings.Contains(lower, "@unix(") {
				drv = "mysql"
			} else {
				return "", "", errors.New("unable to infer SQL driver from --sink-sql DSN (use postgres://, mysql://, sqlserver://, sqlite:// or pass --sink-sql-driver)")
			}
		}
	}

	normDSN := rawDSN
	if drv == "sqlite" && strings.HasPrefix(lower, "sqlite://") {
		normDSN = rawDSN[len("sqlite://"):]
	} else if drv == "mysql" && strings.HasPrefix(lower, "mysql://") {
		u, err := url.Parse(rawDSN)
		if err != nil || u.Host == "" {
			return "", "", fmt.Errorf("invalid mysql URL %q", rawDSN)
		}
		userPass := ""
		if u.User != nil {
			pw, hasPW := u.User.Password()
			if hasPW {
				userPass = u.User.Username() + ":" + pw + "@"
			} else {
				userPass = u.User.Username() + "@"
			}
		}
		host := u.Host
		if !strings.Contains(host, ":") {
			host += ":3306"
		}
		dbName := strings.TrimPrefix(u.Path, "/")
		q := u.RawQuery
		if q != "" {
			q = "?" + q
		}
		normDSN = fmt.Sprintf("%stcp(%s)/%s%s", userPass, host, dbName, q)
	}
	return drv, normDSN, nil
}
