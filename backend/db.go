package main

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// isUniqueViolation reports whether err is a Postgres unique-constraint error.
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// isForeignKeyViolation reports whether err is a Postgres foreign-key error.
// In the background workers it means the host (or rule) was deleted while a
// cycle was running: there is nothing left to store, and nothing to report.
func isForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

//go:embed schema.sql
var schemaSQL string

// Limits every database session of the application runs with: a statement
// that does not finish, a lock that is not released or a sort that spills to
// disk must stop on its own instead of taking the database with it. The
// limit on temporary files can be set by a superuser only (see openDB).
const (
	dbStatementTimeout = "5min"
	dbLockTimeout      = "30s"
	dbIdleInTxTimeout  = "5min"
	dbTempFileLimit    = "2GB"
	dbLongTimeout      = "2h" // maintenance statements (longExec)
)

// appRole is the role the application's statements run as when the role it
// signs in with is a superuser (the one the official PostgreSQL image
// creates): it can read and write the tables and nothing else, so an
// ordinary statement of the application has no access to the server's
// files and programs. The session can still return to the role it signed
// in with; a role without superuser rights in DATABASE_URL is the stronger
// separation.
const appRole = "driftband_app"

func openDB(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 10

	// Postgres may not be ready the instant the app starts; retry briefly.
	// The schema is applied on a pool of its own, as the role that owns
	// the tables.
	var owner *pgxpool.Pool
	deadline := time.Now().Add(60 * time.Second)
	for {
		owner, err = pgxpool.NewWithConfig(ctx, cfg.Copy())
		if err == nil {
			if err = owner.Ping(ctx); err == nil {
				break
			}
			owner.Close()
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("database not reachable: %w", err)
		}
		time.Sleep(time.Second)
	}
	defer owner.Close()

	if _, err := owner.Exec(ctx, schemaSQL); err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	var super bool
	if err := owner.QueryRow(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&super); err != nil {
		return nil, fmt.Errorf("role: %w", err)
	}
	if super {
		if _, err := owner.Exec(ctx, restrictedRoleSQL); err != nil {
			return nil, fmt.Errorf("role: %w", err)
		}
	}

	cfg.ConnConfig.RuntimeParams["statement_timeout"] = dbStatementTimeout
	cfg.ConnConfig.RuntimeParams["lock_timeout"] = dbLockTimeout
	cfg.ConnConfig.RuntimeParams["idle_in_transaction_session_timeout"] = dbIdleInTxTimeout
	if super {
		cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
			// Only a superuser may set the limit; it stays in force after
			// the session has given its rights up.
			_, err := c.Exec(ctx, "SET temp_file_limit = '"+dbTempFileLimit+"'; SET ROLE "+appRole)
			return err
		}
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// restrictedRoleSQL creates appRole and lets it use the tables. The lock
// makes instances that start on one database at the same time take turns.
const restrictedRoleSQL = `
SELECT pg_advisory_xact_lock(7261746501);
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '` + appRole + `') THEN
    CREATE ROLE ` + appRole + ` NOLOGIN;
  END IF;
END $$;
GRANT USAGE ON SCHEMA public TO ` + appRole + `;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ` + appRole + `;
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public TO ` + appRole + `;
`

// longExec runs a maintenance statement that may rightly take longer than
// dbStatementTimeout (a retention sweep, deleting an organization).
func longExec(ctx context.Context, db *pgxpool.Pool, sql string, args ...any) (pgconn.CommandTag, error) {
	tx, err := db.Begin(ctx)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = '"+dbLongTimeout+"'"); err != nil {
		return pgconn.CommandTag{}, err
	}
	ct, err := tx.Exec(ctx, sql, args...)
	if err != nil {
		return ct, err
	}
	return ct, tx.Commit(ctx)
}

// defaultProfiles are created for every new organization. The first is default.
var defaultProfiles = []struct {
	Name       string
	IntervalS  int
	PingCount  int
	PacketSize int
	Default    bool
}{
	{"Standard", 60, 20, 56, true},
	{"Fast", 30, 20, 56, false},
	{"Coarse", 300, 20, 56, false},
	{"Large packet", 60, 15, 1400, false},
}
