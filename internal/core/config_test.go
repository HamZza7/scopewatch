package core

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

func envGetter(env map[string]string) func(string) string {
	return func(key string) string { return env[key] }
}

func TestConfigFromEnvDefaults(t *testing.T) {
	cfg, err := ConfigFromEnv(envGetter(nil))
	if err != nil {
		t.Fatalf("ConfigFromEnv: %v", err)
	}
	if cfg.Addr != DefaultAddr {
		t.Fatalf("Addr = %q, want %q", cfg.Addr, DefaultAddr)
	}
	if cfg.Workers != DefaultWorkers || cfg.MaxScanAttempts != DefaultMaxScanAttempts {
		t.Fatalf("unexpected worker/attempt defaults: %+v", cfg)
	}
	if cfg.EventStream != "asm:events" || cfg.DLQStream != "asm:events:dlq" || cfg.ConsumerGroup != "asm-core" {
		t.Fatalf("unexpected stream defaults: %+v", cfg)
	}
	if cfg.AgentTimeout != 15*time.Second || cfg.ScanPollInterval != 500*time.Millisecond {
		t.Fatalf("unexpected timeout defaults: %+v", cfg)
	}
	if cfg.RetentionInterval != time.Hour || cfg.RetentionMaxAge != 30*24*time.Hour || cfg.RetentionKeepLast != 10 {
		t.Fatalf("unexpected retention defaults: %+v", cfg)
	}
	if cfg.LogLevel != "info" || cfg.ShutdownGracePeriod != 15*time.Second {
		t.Fatalf("unexpected log/shutdown defaults: %+v", cfg)
	}
}

func TestConfigFromEnvParsesAllValues(t *testing.T) {
	env := map[string]string{
		"ASM_HTTP_ADDR":           "0.0.0.0:9090",
		"ASM_PG_DSN":              "postgres://u:p@db/asm",
		"ASM_REDIS_ADDR":          "redis:6379",
		"ASM_REDIS_PASSWORD":      "redis-secret",
		"ASM_REDIS_DB":            "3",
		"ASM_EVENT_STREAM":        "custom:events",
		"ASM_DLQ_STREAM":          "custom:dlq",
		"ASM_CONSUMER_GROUP":      "custom-core",
		"ASM_API_TOKEN":           "0123456789abcdef-token",
		"ASM_PUBKEYS_DIR":         "/etc/asm/keys",
		"ASM_MANIFESTS_DIR":       "/etc/asm/manifests",
		"ASM_MANIFESTS":           " /a.json , ,/b.json ",
		"ASM_LEDGER_PATH":         "/var/lib/asm/ledger.jsonl",
		"ASM_LEDGER_CHECKPOINT":   "/var/lib/asm/ledger.ckpt",
		"ASM_AST_SOCKET":          "/run/asm/ast.sock",
		"ASM_ANNOTATOR_SOCKET":    "/run/asm/annotator.sock",
		"ASM_AGENT_TIMEOUT":       "7s",
		"ASM_WORKERS":             "6",
		"ASM_SCAN_POLL_INTERVAL":  "250ms",
		"ASM_MAX_SCAN_ATTEMPTS":   "9",
		"ASM_RETENTION_INTERVAL":  "15m",
		"ASM_RETENTION_MAX_AGE":   "72h",
		"ASM_RETENTION_KEEP_LAST": "4",
		"ASM_LOG_LEVEL":           "DEBUG",
		"ASM_TRACE_STDOUT":        "true",
		"ASM_INSECURE_NO_AUTH":    "1",
		"ASM_SHUTDOWN_GRACE":      "20s",
	}
	cfg, err := ConfigFromEnv(envGetter(env))
	if err != nil {
		t.Fatalf("ConfigFromEnv: %v", err)
	}
	if cfg.Addr != "0.0.0.0:9090" || cfg.PGDSN != "postgres://u:p@db/asm" || cfg.RedisAddr != "redis:6379" {
		t.Fatalf("address fields not parsed: %+v", cfg)
	}
	if cfg.RedisPassword != "redis-secret" || cfg.RedisDB != 3 {
		t.Fatalf("redis fields not parsed: %+v", cfg)
	}
	if cfg.EventStream != "custom:events" || cfg.DLQStream != "custom:dlq" || cfg.ConsumerGroup != "custom-core" {
		t.Fatalf("stream fields not parsed: %+v", cfg)
	}
	if cfg.APIToken != "0123456789abcdef-token" || cfg.PubKeysDir != "/etc/asm/keys" || cfg.ManifestsDir != "/etc/asm/manifests" {
		t.Fatalf("auth/keys fields not parsed: %+v", cfg)
	}
	if len(cfg.ManifestFiles) != 2 || cfg.ManifestFiles[0] != "/a.json" || cfg.ManifestFiles[1] != "/b.json" {
		t.Fatalf("ManifestFiles = %v", cfg.ManifestFiles)
	}
	if cfg.ASTSocket != "/run/asm/ast.sock" || cfg.AnnotatorSocket != "/run/asm/annotator.sock" {
		t.Fatalf("socket fields not parsed: %+v", cfg)
	}
	if cfg.AgentTimeout != 7*time.Second || cfg.Workers != 6 || cfg.ScanPollInterval != 250*time.Millisecond || cfg.MaxScanAttempts != 9 {
		t.Fatalf("numeric fields not parsed: %+v", cfg)
	}
	if cfg.RetentionInterval != 15*time.Minute || cfg.RetentionMaxAge != 72*time.Hour || cfg.RetentionKeepLast != 4 {
		t.Fatalf("retention fields not parsed: %+v", cfg)
	}
	if cfg.LogLevel != "DEBUG" || !cfg.TraceStdout || !cfg.InsecureNoAuth || cfg.ShutdownGracePeriod != 20*time.Second {
		t.Fatalf("log/trace fields not parsed: %+v", cfg)
	}
}

func TestConfigFromEnvRejectsInvalidValues(t *testing.T) {
	cases := map[string]string{
		"ASM_WORKERS":           "many",
		"ASM_REDIS_DB":          "1.5",
		"ASM_AGENT_TIMEOUT":     "soon",
		"ASM_SHUTDOWN_GRACE":    "later",
		"ASM_INSECURE_NO_AUTH":  "maybe",
		"ASM_TRACE_STDOUT":      "yes-please",
		"ASM_MAX_SCAN_ATTEMPTS": "",
	}
	for key, val := range cases {
		if val == "" {
			continue
		}
		if _, err := ConfigFromEnv(envGetter(map[string]string{key: val})); err == nil {
			t.Errorf("%s=%q: expected error", key, val)
		}
	}
}

func TestConfigNormalize(t *testing.T) {
	cfg := DefaultConfig()
	cfg.APIToken = "  token-with-spaces  "
	cfg.LogLevel = "  WARN "
	cfg.LedgerPath = " /tmp/ledger.jsonl "
	cfg.ManifestFiles = []string{" /b.json", "", "/a.json ", "/b.json"}
	cfg.Normalize()
	if cfg.APIToken != "token-with-spaces" {
		t.Fatalf("APIToken = %q", cfg.APIToken)
	}
	if cfg.LogLevel != "warn" {
		t.Fatalf("LogLevel = %q", cfg.LogLevel)
	}
	if cfg.LedgerPath != "/tmp/ledger.jsonl" || cfg.LedgerCheckpoint != "/tmp/ledger.jsonl.checkpoint" {
		t.Fatalf("ledger paths = %q / %q", cfg.LedgerPath, cfg.LedgerCheckpoint)
	}
	if len(cfg.ManifestFiles) != 2 || cfg.ManifestFiles[0] != "/b.json" || cfg.ManifestFiles[1] != "/a.json" {
		t.Fatalf("ManifestFiles = %v", cfg.ManifestFiles)
	}
	// An explicit checkpoint is preserved.
	cfg.LedgerCheckpoint = "/tmp/custom.ckpt"
	cfg.LedgerPath = "/tmp/other.jsonl"
	cfg.Normalize()
	if cfg.LedgerCheckpoint != "/tmp/custom.ckpt" {
		t.Fatalf("explicit checkpoint overwritten: %q", cfg.LedgerCheckpoint)
	}
	// A blank log level falls back to info.
	cfg.LogLevel = "   "
	cfg.Normalize()
	if cfg.LogLevel != "info" {
		t.Fatalf("blank LogLevel = %q, want info", cfg.LogLevel)
	}
}

func validTestConfig() Config {
	cfg := DefaultConfig()
	cfg.PGDSN = "postgres://postgres:pw@127.0.0.1:5432/asm?sslmode=disable"
	cfg.APIToken = "0123456789abcdef"
	cfg.PubKeysDir = "/etc/asm/keys"
	cfg.ManifestsDir = "/etc/asm/manifests"
	cfg.LedgerPath = "/var/lib/asm/ledger.jsonl"
	cfg.Normalize()
	return cfg
}

func TestConfigValidate(t *testing.T) {
	if err := validTestConfig().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"missing dsn", func(c *Config) { c.PGDSN = "" }, "PostgreSQL DSN is required"},
		{"missing token", func(c *Config) { c.APIToken = "" }, "API token is required"},
		{"short token", func(c *Config) { c.APIToken = "short" }, "at least 16 characters"},
		{"missing pubkeys", func(c *Config) { c.PubKeysDir = "" }, "public keys directory is required"},
		{"missing manifests", func(c *Config) { c.ManifestsDir = "" }, "at least one signed manifest is required"},
		{"missing ledger", func(c *Config) { c.LedgerPath = "" }, "audit ledger path is required"},
		{"zero workers", func(c *Config) { c.Workers = 0 }, "workers must be between 1 and 64"},
		{"too many workers", func(c *Config) { c.Workers = 65 }, "workers must be between 1 and 64"},
		{"zero poll", func(c *Config) { c.ScanPollInterval = 0 }, "scan poll interval"},
		{"long poll", func(c *Config) { c.ScanPollInterval = 6 * time.Minute }, "scan poll interval"},
		{"zero attempts", func(c *Config) { c.MaxScanAttempts = 0 }, "max scan attempts"},
		{"too many attempts", func(c *Config) { c.MaxScanAttempts = 21 }, "max scan attempts"},
		{"negative retention interval", func(c *Config) { c.RetentionInterval = -time.Second }, "retention interval"},
		{"zero retention age", func(c *Config) { c.RetentionMaxAge = 0 }, "retention max age"},
		{"negative keep last", func(c *Config) { c.RetentionKeepLast = -1 }, "retention keep-last"},
		{"zero grace", func(c *Config) { c.ShutdownGracePeriod = 0 }, "shutdown grace period"},
		{"zero agent timeout", func(c *Config) { c.AgentTimeout = 0 }, "agent timeout"},
		{"bad log level", func(c *Config) { c.LogLevel = "verbose" }, "invalid log level"},
		{"redis db high", func(c *Config) { c.RedisDB = 16 }, "redis DB"},
		{"redis db negative", func(c *Config) { c.RedisDB = -1 }, "redis DB"},
		{"redis without stream", func(c *Config) { c.RedisAddr = "redis:6379"; c.EventStream = "" }, "event stream, DLQ stream and consumer group"},
		{"redis same streams", func(c *Config) { c.RedisAddr = "redis:6379"; c.DLQStream = c.EventStream }, "must be different"},
		{"empty addr", func(c *Config) { c.Addr = "" }, "http listen address is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("expected validation error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestConfigValidateRelaxations(t *testing.T) {
	cfg := validTestConfig()
	cfg.InsecureNoAuth = true
	cfg.APIToken = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("insecure no-auth config rejected: %v", err)
	}
	cfg = validTestConfig()
	cfg.MigrateOnly = true
	cfg.APIToken = ""
	if err := cfg.Validate(); err != nil {
		t.Fatalf("migrate-only config rejected: %v", err)
	}
	cfg = validTestConfig()
	cfg.ManifestsDir = ""
	cfg.ManifestFiles = []string{"/etc/asm/manifests/one.json"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("explicit manifest files rejected: %v", err)
	}
	cfg = validTestConfig()
	cfg.RedisAddr = "redis:6379"
	cfg.RetentionInterval = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("redis-enabled config with disabled retention rejected: %v", err)
	}
}

func TestConfigSlogLevel(t *testing.T) {
	cases := map[string]slog.Level{
		"":        slog.LevelInfo,
		"info":    slog.LevelInfo,
		"DEBUG":   slog.LevelDebug,
		"warn":    slog.LevelWarn,
		"warning": slog.LevelWarn,
		"error":   slog.LevelError,
		" info ":  slog.LevelInfo,
	}
	for raw, want := range cases {
		got, err := (Config{LogLevel: raw}).SlogLevel()
		if err != nil {
			t.Errorf("SlogLevel(%q): %v", raw, err)
			continue
		}
		if got != want {
			t.Errorf("SlogLevel(%q) = %v, want %v", raw, got, want)
		}
	}
	if _, err := (Config{LogLevel: "trace"}).SlogLevel(); err == nil {
		t.Error("SlogLevel(trace): expected error")
	}
}

func TestSplitList(t *testing.T) {
	got := SplitList(" a , b,, c ")
	want := []string{"a", "b", "c"}
	if len(got) != len(want) {
		t.Fatalf("SplitList = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("SplitList = %v, want %v", got, want)
		}
	}
	if out := SplitList(" , "); len(out) != 0 {
		t.Fatalf("SplitList blank = %v", out)
	}
}
