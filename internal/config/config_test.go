package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func clearConfigEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"VALARI_ADDR", "VALARI_DATABASE_URL", "VALARI_MIGRATE", "VALARI_DATABASE_AUTO_CREATE",
		"VALARI_AUTH_USERNAME", "VALARI_AUTH_PASSWORD", "VALARI_AUTH_PASSWORD_HASH",
		"VALARI_DEV_MODE", "VALARI_JWT_TTL", "VALARI_APPROVAL_TIMEOUT",
		"VALARI_OPENCODE_BIN", "VALARI_WORKDIR", "VALARI_API_URL", "VALARI_OOB_BASE_URL",
		"VALARI_H1_DB", "VALARI_SESSION_TIMEOUT", "VALARI_PLANNER_TIMEOUT",
		"VALARI_SERVICE_TOKEN_TTL", "VALARI_MAX_PLANNER_ROUNDS",
		"VALARI_MAX_TASK_BUDGET_TOKENS", "VALARI_MAX_TASK_BUDGET_TURNS",
		"VALARI_DEFAULT_TASK_BUDGET_TOKENS", "VALARI_DEFAULT_TASK_BUDGET_TURNS",
		"VALARI_MAX_INTENTS_PER_ROUND", "VALARI_BROWSER_URL", "VALARI_BROWSER_TOKEN",
		"VALARI_NOTIFY_WEBHOOK_URL", "VALARI_NOTIFY_MIN_SEVERITY", "VALARI_NOTIFY_APPROVAL_AGE",
		"VALARI_FINDING_EVIDENCE_THRESHOLD", "VALARI_OPENCODE_ENV_PASSTHROUGH",
		"VALARI_CORS_ORIGINS", "VALARI_JWT_SECRET", "VALARI_ENCRYPTION_KEY",
	} {
		t.Setenv(k, "")
	}
}

func baseEnv(t *testing.T) {
	t.Helper()
	clearConfigEnv(t)
	t.Setenv("VALARI_DATABASE_URL", "postgres://valari@127.0.0.1:5432/valari?sslmode=disable")
	t.Setenv("VALARI_AUTH_USERNAME", "admin")
	t.Setenv("VALARI_AUTH_PASSWORD", "test-password-123")
	t.Setenv("VALARI_JWT_SECRET", strings.Repeat("j", 40))
	t.Setenv("VALARI_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 32)))
}

func TestLoadDefaults(t *testing.T) {
	baseEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.Addr != "127.0.0.1:8080" || cfg.APIURL != "http://127.0.0.1:8080" {
		t.Fatalf("addr/api = %q %q", cfg.Addr, cfg.APIURL)
	}
	if cfg.JWTTTL != 12*time.Hour || cfg.ApprovalTimeout != 30*time.Minute {
		t.Fatalf("durations = %v %v", cfg.JWTTTL, cfg.ApprovalTimeout)
	}
	if cfg.ServiceTokenTTL != 24*time.Hour || cfg.SessionTimeout != 2*time.Hour || cfg.PlannerTimeout != time.Hour {
		t.Fatalf("agent durations = %v %v %v", cfg.ServiceTokenTTL, cfg.SessionTimeout, cfg.PlannerTimeout)
	}
	if cfg.MaxTaskBudgetTokens != 20_000_000 || cfg.DefaultTaskBudgetTokens != 4_000_000 ||
		cfg.MaxTaskBudgetTurns != 5_000 || cfg.DefaultTaskBudgetTurns != 1_000 || cfg.MaxPlannerRounds != 200 {
		t.Fatalf("budget defaults = tokens=%d/%d turns=%d/%d rounds=%d",
			cfg.MaxTaskBudgetTokens, cfg.DefaultTaskBudgetTokens,
			cfg.MaxTaskBudgetTurns, cfg.DefaultTaskBudgetTurns, cfg.MaxPlannerRounds)
	}
	if cfg.FindingThreshold != "high" || cfg.NotifyMinSeverity != "high" || cfg.NotifyApprovalAge != 10*time.Minute {
		t.Fatalf("thresholds = %q %q %v", cfg.FindingThreshold, cfg.NotifyMinSeverity, cfg.NotifyApprovalAge)
	}
	if len(cfg.CORSOrigins) != 2 || cfg.CORSOrigins[0] != "http://localhost:3000" {
		t.Fatalf("cors = %v", cfg.CORSOrigins)
	}
	if len(cfg.JWTSecret) != 40 || len(cfg.EncryptionKey) != 32 {
		t.Fatalf("secrets len = %d %d", len(cfg.JWTSecret), len(cfg.EncryptionKey))
	}
	if len(cfg.Warnings) != 0 || cfg.DevMode || cfg.DatabaseAutoCreate {
		t.Fatalf("unexpected warnings/devmode/autocreate: %v %v %v", cfg.Warnings, cfg.DevMode, cfg.DatabaseAutoCreate)
	}
}

func TestLoadAutoCreateDatabaseFlag(t *testing.T) {
	baseEnv(t)
	t.Setenv("VALARI_DATABASE_AUTO_CREATE", "true")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.DatabaseAutoCreate {
		t.Fatal("VALARI_DATABASE_AUTO_CREATE=true was not parsed")
	}
	baseEnv(t)
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DatabaseAutoCreate {
		t.Fatal("database auto-create should default to false")
	}
}

func TestLoadDerivesAPIURL(t *testing.T) {
	baseEnv(t)
	t.Setenv("VALARI_ADDR", "0.0.0.0:9090")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.APIURL != "http://127.0.0.1:9090" {
		t.Fatalf("derived APIURL = %q", cfg.APIURL)
	}
	baseEnv(t)
	t.Setenv("VALARI_API_URL", "https://valari.example.com/")
	cfg, err = Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.APIURL != "https://valari.example.com" {
		t.Fatalf("explicit APIURL = %q", cfg.APIURL)
	}
}

func TestLoadRequiredValues(t *testing.T) {
	t.Run("database url", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("VALARI_DATABASE_URL", "")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "VALARI_DATABASE_URL") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("username defaults when empty", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("VALARI_AUTH_USERNAME", "")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("err = %v", err)
		}
		if cfg.AuthUsername != "admin" {
			t.Fatalf("default username = %q, want admin", cfg.AuthUsername)
		}
	})
	t.Run("password or hash", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("VALARI_AUTH_PASSWORD", "")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "VALARI_AUTH_PASSWORD") {
			t.Fatalf("err = %v", err)
		}
		// A hash is accepted instead of a plaintext password.
		t.Setenv("VALARI_AUTH_PASSWORD_HASH", "$2a$10$examplehash")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("hash config rejected: %v", err)
		}
		if cfg.AuthPasswordHash == "" {
			t.Fatal("password hash not retained")
		}
	})
}

func TestLoadSecretModes(t *testing.T) {
	t.Run("production requires jwt secret", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("VALARI_JWT_SECRET", "too-short")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "VALARI_JWT_SECRET") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("dev mode generates ephemeral secrets", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("VALARI_DEV_MODE", "true")
		t.Setenv("VALARI_JWT_SECRET", "")
		t.Setenv("VALARI_ENCRYPTION_KEY", "")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.JWTSecret) != 48 || len(cfg.EncryptionKey) != 32 {
			t.Fatalf("ephemeral lengths = %d %d", len(cfg.JWTSecret), len(cfg.EncryptionKey))
		}
		if len(cfg.Warnings) != 2 {
			t.Fatalf("warnings = %v", cfg.Warnings)
		}
		cfg2, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(cfg.JWTSecret, cfg2.JWTSecret) || bytes.Equal(cfg.EncryptionKey, cfg2.EncryptionKey) {
			t.Fatal("dev secrets were reused across loads")
		}
	})
	t.Run("invalid encryption key rejected", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("VALARI_ENCRYPTION_KEY", "not-base64-or-hex")
		if _, err := Load(); err == nil || !strings.Contains(err.Error(), "VALARI_ENCRYPTION_KEY") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("hex encryption key accepted", func(t *testing.T) {
		baseEnv(t)
		t.Setenv("VALARI_ENCRYPTION_KEY", hex.EncodeToString(bytes.Repeat([]byte{0x7f}, 32)))
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(cfg.EncryptionKey, bytes.Repeat([]byte{0x7f}, 32)) {
			t.Fatal("hex key decoded incorrectly")
		}
	})
}

func TestLoadInvalidOptions(t *testing.T) {
	cases := []struct {
		name, key, value, want string
	}{
		{"jwt ttl parse", "VALARI_JWT_TTL", "nonsense", "VALARI_JWT_TTL"},
		{"jwt ttl too short", "VALARI_JWT_TTL", "30s", "at least 1m"},
		{"approval timeout", "VALARI_APPROVAL_TIMEOUT", "bad", "VALARI_APPROVAL_TIMEOUT"},
		{"session timeout", "VALARI_SESSION_TIMEOUT", "bad", "VALARI_SESSION_TIMEOUT"},
		{"planner timeout", "VALARI_PLANNER_TIMEOUT", "bad", "VALARI_PLANNER_TIMEOUT"},
		{"service token ttl", "VALARI_SERVICE_TOKEN_TTL", "bad", "VALARI_SERVICE_TOKEN_TTL"},
		{"notify severity", "VALARI_NOTIFY_MIN_SEVERITY", "urgent", "VALARI_NOTIFY_MIN_SEVERITY"},
		{"notify age", "VALARI_NOTIFY_APPROVAL_AGE", "bad", "VALARI_NOTIFY_APPROVAL_AGE"},
		{"finding threshold", "VALARI_FINDING_EVIDENCE_THRESHOLD", "none", "VALARI_FINDING_EVIDENCE_THRESHOLD"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			baseEnv(t)
			t.Setenv(tc.key, tc.value)
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load() err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestConfigHelpers(t *testing.T) {
	if got := splitCSV(" a/ , ,b,, c "); len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Fatalf("splitCSV = %v", got)
	}
	if splitCSV("") != nil {
		t.Fatal("splitCSV empty should be nil")
	}
	if !oneOf("high", []string{"low", "high"}) || oneOf("x", []string{"low"}) {
		t.Fatal("oneOf mismatch")
	}
	raw := bytes.Repeat([]byte{9}, 32)
	for _, enc := range []string{
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
	} {
		got, err := parseKey(enc)
		if err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("parseKey(%q) = %x, %v", enc, got, err)
		}
	}
	if _, err := parseKey(base64.StdEncoding.EncodeToString(make([]byte, 16))); err == nil {
		t.Fatal("16-byte key accepted")
	}
	t.Setenv("TEST_BOOL", "true")
	if !envBool("TEST_BOOL", false) || envBool("TEST_BOOL", false) != true {
		t.Fatal("envBool true failed")
	}
	t.Setenv("TEST_BOOL", "garbage")
	if envBool("TEST_BOOL", true) != true || envBool("TEST_BOOL", false) != false {
		t.Fatal("envBool invalid should use default")
	}
	t.Setenv("TEST_INT", "42")
	if envInt("TEST_INT", 1) != 42 {
		t.Fatal("envInt valid failed")
	}
	t.Setenv("TEST_INT", "-3")
	if envInt("TEST_INT", 7) != 7 {
		t.Fatal("envInt negative should use default")
	}
}
