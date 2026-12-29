// Package database opens the Postgres pool and applies embedded migrations.
package database

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Open parses dsn and returns a ready pool.
func Open(ctx context.Context, dsn string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("database: parse dsn: %w", err)
	}
	cfg.MaxConns = 10
	cfg.MinConns = 1
	cfg.MaxConnLifetime = 30 * time.Minute
	cfg.MaxConnIdleTime = 5 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = map[string]string{}
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = "valari"

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("database: open: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("database: ping: %w", err)
	}
	return pool, nil
}

// EnsureDatabase creates the database named in dsn when it does not exist yet.
// It connects to the "postgres" maintenance database with the same host,
// credentials and TLS settings. It is used by local/Termux auto-setup
// (VALARI_DATABASE_AUTO_CREATE=true) so no psql/createdb client is required.
func EnsureDatabase(ctx context.Context, dsn string) error {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("database: parse dsn: %w", err)
	}
	name := cfg.ConnConfig.Database
	if name == "" || name == "postgres" {
		return nil
	}
	adminCfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("database: parse dsn: %w", err)
	}
	adminCfg.ConnConfig.Database = "postgres"
	adminCfg.MinConns = 0
	admin, err := pgxpool.NewWithConfig(ctx, adminCfg)
	if err != nil {
		return fmt.Errorf("database: ensure open: %w", err)
	}
	defer admin.Close()
	ensureCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := admin.Ping(ensureCtx); err != nil {
		return fmt.Errorf("database: ensure ping: %w", err)
	}
	var exists bool
	if err := admin.QueryRow(ensureCtx, `SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)`, name).Scan(&exists); err != nil {
		return fmt.Errorf("database: ensure lookup %s: %w", name, err)
	}
	if exists {
		return nil
	}
	if _, err := admin.Exec(ensureCtx, `CREATE DATABASE `+pgx.Identifier{name}.Sanitize()); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42P04" { // duplicate_database race
			return nil
		}
		return fmt.Errorf("database: create %s: %w", name, err)
	}
	return nil
}
