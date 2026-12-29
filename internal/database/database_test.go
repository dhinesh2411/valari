package database

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestOpenRejectsMalformedDSN(t *testing.T) {
	if _, err := Open(context.Background(), ":// not a dsn"); err == nil {
		t.Fatal("malformed DSN accepted")
	} else if !strings.Contains(err.Error(), "parse dsn") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestOpenFailsWhenDatabaseUnreachable(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	dsn := fmt.Sprintf("postgres://valari:valari@127.0.0.1:%d/valari?sslmode=disable&connect_timeout=1", port)
	start := time.Now()
	pool, err := Open(ctx, dsn)
	if err == nil {
		pool.Close()
		t.Fatal("Open succeeded against a closed port")
	}
	if !strings.Contains(err.Error(), "database:") {
		t.Fatalf("unexpected error: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("Open did not honor its connect timeout (%s)", time.Since(start))
	}
}

func TestErrNoMigrationsSentinel(t *testing.T) {
	if ErrNoMigrations == nil || !errors.Is(ErrNoMigrations, ErrNoMigrations) {
		t.Fatal("ErrNoMigrations sentinel invalid")
	}
	if !strings.Contains(ErrNoMigrations.Error(), "no .sql files") {
		t.Fatalf("ErrNoMigrations message = %q", ErrNoMigrations.Error())
	}
}

func TestEnsureDatabaseNoopForPostgresAndInvalidDSN(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// The maintenance database itself is a no-op and must not dial anything.
	if err := EnsureDatabase(ctx, "postgres://user:pw@127.0.0.1:1/postgres?sslmode=disable"); err != nil {
		t.Fatalf("EnsureDatabase(postgres) = %v", err)
	}
	if err := EnsureDatabase(ctx, "://bad"); err == nil {
		t.Fatal("invalid DSN accepted")
	}
}
