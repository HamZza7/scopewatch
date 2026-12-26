package core

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// Version is the ASM core service version reported by /v1/info and logs.
	Version = "0.8.0"

	DefaultAddr              = "127.0.0.1:8080"
	DefaultConsumerGroup     = "asm-core"
	DefaultEventStream       = "asm:events"
	DefaultDLQStream         = "asm:events:dlq"
	DefaultAgentTimeout      = 15 * time.Second
	DefaultWorkers           = 2
	DefaultScanPollInterval  = 500 * time.Millisecond
	DefaultMaxScanAttempts   = 4
	DefaultRetentionInterval = time.Hour
	DefaultRetentionMaxAge   = 30 * 24 * time.Hour
	DefaultRetentionKeepLast = 10
	DefaultScheduleInterval  = 15 * time.Second
	DefaultScheduleBatch     = 20

	// MinAPITokenLength is the minimum bearer token length accepted unless
	// the server is explicitly started with InsecureNoAuth.
	MinAPITokenLength = 16
	maxScanPoll       = 5 * time.Minute
)

// Config controls the asm-core service. Secrets (PGDSN, RedisPassword,
// APIToken) come from the environment or flags and are never logged.
type Config struct {
	Addr                string
	PGDSN               string
	RedisAddr           string
	RedisPassword       string
	RedisDB             int
	EventStream         string
	DLQStream           string
	ConsumerGroup       string
	APIToken            string
	InsecureNoAuth      bool
	PubKeysDir          string
	ManifestsDir        string
	ManifestFiles       []string
	LedgerPath          string
	LedgerCheckpoint    string
	ASTSocket           string
	AnnotatorSocket     string
	AgentTimeout        time.Duration
	Workers             int
	ScanPollInterval    time.Duration
	MaxScanAttempts     int
	RetentionInterval   time.Duration
	RetentionMaxAge     time.Duration
	RetentionKeepLast   int
	ScheduleInterval    time.Duration
	ScheduleBatch       int
	LogLevel            string
	TraceStdout         bool
	MigrateOnly         bool
	ShutdownGracePeriod time.Duration
}

// DefaultConfig returns a Config populated with safe defaults. Connection
// strings, tokens and directories are intentionally empty.
func DefaultConfig() Config {
	return Config{
		Addr:                DefaultAddr,
		RedisDB:             0,
		EventStream:         DefaultEventStream,
		DLQStream:           DefaultDLQStream,
		ConsumerGroup:       DefaultConsumerGroup,
		AgentTimeout:        DefaultAgentTimeout,
		Workers:             DefaultWorkers,
		ScanPollInterval:    DefaultScanPollInterval,
		MaxScanAttempts:     DefaultMaxScanAttempts,
		RetentionInterval:   DefaultRetentionInterval,
		RetentionMaxAge:     DefaultRetentionMaxAge,
		RetentionKeepLast:   DefaultRetentionKeepLast,
		ScheduleInterval:    DefaultScheduleInterval,
		ScheduleBatch:       DefaultScheduleBatch,
		LogLevel:            "info",
		ShutdownGracePeriod: 15 * time.Second,
	}
}

// SplitList parses a comma-separated list, trimming spaces and dropping
// empty entries.
func SplitList(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func envOr(getenv func(string) string, key, def string) string {
	if v := strings.TrimSpace(getenv(key)); v != "" {
		return v
	}
	return def
}

func envDuration(getenv func(string) string, key string, def time.Duration) (time.Duration, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("config: %s=%q: %w", key, raw, err)
	}
	return d, nil
}

func envInt(getenv func(string) string, key string, def int) (int, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("config: %s=%q must be an integer", key, raw)
	}
	return n, nil
}

func envBool(getenv func(string) string, key string, def bool) (bool, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def, nil
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		return false, fmt.Errorf("config: %s=%q must be a boolean", key, raw)
	}
	return b, nil
}

// ConfigFromEnv builds a Config from environment variables on top of
// DefaultConfig. Invalid numeric, boolean or duration values are errors.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	cfg := DefaultConfig()
	cfg.Addr = envOr(getenv, "ASM_HTTP_ADDR", cfg.Addr)
	cfg.PGDSN = envOr(getenv, "ASM_PG_DSN", cfg.PGDSN)
	cfg.RedisAddr = envOr(getenv, "ASM_REDIS_ADDR", cfg.RedisAddr)
	cfg.RedisPassword = getenv("ASM_REDIS_PASSWORD")
	cfg.EventStream = envOr(getenv, "ASM_EVENT_STREAM", cfg.EventStream)
	cfg.DLQStream = envOr(getenv, "ASM_DLQ_STREAM", cfg.DLQStream)
	cfg.ConsumerGroup = envOr(getenv, "ASM_CONSUMER_GROUP", cfg.ConsumerGroup)
	cfg.APIToken = envOr(getenv, "ASM_API_TOKEN", cfg.APIToken)
	cfg.PubKeysDir = envOr(getenv, "ASM_PUBKEYS_DIR", cfg.PubKeysDir)
	cfg.ManifestsDir = envOr(getenv, "ASM_MANIFESTS_DIR", cfg.ManifestsDir)
	cfg.ManifestFiles = SplitList(getenv("ASM_MANIFESTS"))
	cfg.LedgerPath = envOr(getenv, "ASM_LEDGER_PATH", cfg.LedgerPath)
	cfg.LedgerCheckpoint = envOr(getenv, "ASM_LEDGER_CHECKPOINT", cfg.LedgerCheckpoint)
	cfg.ASTSocket = envOr(getenv, "ASM_AST_SOCKET", cfg.ASTSocket)
	cfg.AnnotatorSocket = envOr(getenv, "ASM_ANNOTATOR_SOCKET", cfg.AnnotatorSocket)
	cfg.LogLevel = envOr(getenv, "ASM_LOG_LEVEL", cfg.LogLevel)

	var err error
	if cfg.RedisDB, err = envInt(getenv, "ASM_REDIS_DB", cfg.RedisDB); err != nil {
		return Config{}, err
	}
	if cfg.Workers, err = envInt(getenv, "ASM_WORKERS", cfg.Workers); err != nil {
		return Config{}, err
	}
	if cfg.MaxScanAttempts, err = envInt(getenv, "ASM_MAX_SCAN_ATTEMPTS", cfg.MaxScanAttempts); err != nil {
		return Config{}, err
	}
	if cfg.RetentionKeepLast, err = envInt(getenv, "ASM_RETENTION_KEEP_LAST", cfg.RetentionKeepLast); err != nil {
		return Config{}, err
	}
	if cfg.ScheduleInterval, err = envDuration(getenv, "ASM_SCHEDULE_INTERVAL", cfg.ScheduleInterval); err != nil {
		return Config{}, err
	}
	if cfg.ScheduleBatch, err = envInt(getenv, "ASM_SCHEDULE_BATCH", cfg.ScheduleBatch); err != nil {
		return Config{}, err
	}
	if cfg.AgentTimeout, err = envDuration(getenv, "ASM_AGENT_TIMEOUT", cfg.AgentTimeout); err != nil {
		return Config{}, err
	}
	if cfg.ScanPollInterval, err = envDuration(getenv, "ASM_SCAN_POLL_INTERVAL", cfg.ScanPollInterval); err != nil {
		return Config{}, err
	}
	if cfg.RetentionInterval, err = envDuration(getenv, "ASM_RETENTION_INTERVAL", cfg.RetentionInterval); err != nil {
		return Config{}, err
	}
	if cfg.RetentionMaxAge, err = envDuration(getenv, "ASM_RETENTION_MAX_AGE", cfg.RetentionMaxAge); err != nil {
		return Config{}, err
	}
	if cfg.ShutdownGracePeriod, err = envDuration(getenv, "ASM_SHUTDOWN_GRACE", cfg.ShutdownGracePeriod); err != nil {
		return Config{}, err
	}
	if cfg.InsecureNoAuth, err = envBool(getenv, "ASM_INSECURE_NO_AUTH", cfg.InsecureNoAuth); err != nil {
		return Config{}, err
	}
	if cfg.TraceStdout, err = envBool(getenv, "ASM_TRACE_STDOUT", cfg.TraceStdout); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Normalize trims whitespace, deduplicates manifest files and fills derived
// defaults. It never masks invalid numeric settings.
func (c *Config) Normalize() {
	c.Addr = strings.TrimSpace(c.Addr)
	c.PGDSN = strings.TrimSpace(c.PGDSN)
	c.RedisAddr = strings.TrimSpace(c.RedisAddr)
	c.EventStream = strings.TrimSpace(c.EventStream)
	c.DLQStream = strings.TrimSpace(c.DLQStream)
	c.ConsumerGroup = strings.TrimSpace(c.ConsumerGroup)
	c.APIToken = strings.TrimSpace(c.APIToken)
	c.PubKeysDir = strings.TrimSpace(c.PubKeysDir)
	c.ManifestsDir = strings.TrimSpace(c.ManifestsDir)
	c.LedgerPath = strings.TrimSpace(c.LedgerPath)
	c.LedgerCheckpoint = strings.TrimSpace(c.LedgerCheckpoint)
	c.ASTSocket = strings.TrimSpace(c.ASTSocket)
	c.AnnotatorSocket = strings.TrimSpace(c.AnnotatorSocket)
	c.LogLevel = strings.ToLower(strings.TrimSpace(c.LogLevel))
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if c.LedgerCheckpoint == "" && c.LedgerPath != "" {
		c.LedgerCheckpoint = c.LedgerPath + ".checkpoint"
	}
	if len(c.ManifestFiles) > 0 {
		seen := make(map[string]struct{}, len(c.ManifestFiles))
		files := make([]string, 0, len(c.ManifestFiles))
		for _, f := range c.ManifestFiles {
			f = strings.TrimSpace(f)
			if f == "" {
				continue
			}
			if _, ok := seen[f]; ok {
				continue
			}
			seen[f] = struct{}{}
			files = append(files, f)
		}
		c.ManifestFiles = files
	}
}

// SlogLevel converts LogLevel to a slog.Level.
func (c Config) SlogLevel() (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(c.LogLevel)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("config: invalid log level %q (want debug, info, warn or error)", c.LogLevel)
	}
}

// Validate rejects unsafe or incomplete configurations. Call Normalize first.
func (c Config) Validate() error {
	var problems []string
	if c.Addr == "" {
		problems = append(problems, "http listen address is required")
	}
	if c.PGDSN == "" {
		problems = append(problems, "PostgreSQL DSN is required (ASM_PG_DSN / --pg-dsn)")
	}
	if !c.InsecureNoAuth && !c.MigrateOnly {
		if c.APIToken == "" {
			problems = append(problems, "API token is required (ASM_API_TOKEN / --api-token) unless --insecure-no-auth is set")
		} else if len(c.APIToken) < MinAPITokenLength {
			problems = append(problems, fmt.Sprintf("API token must be at least %d characters", MinAPITokenLength))
		}
	}
	if c.PubKeysDir == "" {
		problems = append(problems, "public keys directory is required (ASM_PUBKEYS_DIR / --pubkeys)")
	}
	if c.ManifestsDir == "" && len(c.ManifestFiles) == 0 {
		problems = append(problems, "at least one signed manifest is required (ASM_MANIFESTS_DIR or ASM_MANIFESTS)")
	}
	if c.LedgerPath == "" {
		problems = append(problems, "audit ledger path is required (ASM_LEDGER_PATH / --ledger)")
	}
	if c.AgentTimeout <= 0 {
		problems = append(problems, "agent timeout must be positive")
	}
	if c.Workers < 1 || c.Workers > 64 {
		problems = append(problems, "workers must be between 1 and 64")
	}
	if c.ScanPollInterval <= 0 || c.ScanPollInterval > maxScanPoll {
		problems = append(problems, "scan poll interval must be in (0, 5m]")
	}
	if c.MaxScanAttempts < 1 || c.MaxScanAttempts > 20 {
		problems = append(problems, "max scan attempts must be between 1 and 20")
	}
	if c.RetentionInterval < 0 {
		problems = append(problems, "retention interval must be >= 0 (0 disables retention)")
	}
	if c.RetentionMaxAge <= 0 {
		problems = append(problems, "retention max age must be positive")
	}
	if c.RetentionKeepLast < 0 {
		problems = append(problems, "retention keep-last must be >= 0")
	}
	if c.ScheduleInterval < 0 {
		problems = append(problems, "schedule interval must be >= 0 (0 disables the scheduler)")
	}
	if c.ScheduleBatch < 1 || c.ScheduleBatch > 1000 {
		problems = append(problems, "schedule batch must be between 1 and 1000")
	}
	if c.ShutdownGracePeriod <= 0 {
		problems = append(problems, "shutdown grace period must be positive")
	}
	if c.RedisAddr != "" {
		if c.EventStream == "" || c.DLQStream == "" || c.ConsumerGroup == "" {
			problems = append(problems, "event stream, DLQ stream and consumer group are required when Redis is enabled")
		}
		if c.EventStream == c.DLQStream {
			problems = append(problems, "event stream and DLQ stream must be different")
		}
	}
	if c.RedisDB < 0 || c.RedisDB > 15 {
		problems = append(problems, "redis DB must be between 0 and 15")
	}
	if _, err := c.SlogLevel(); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) == 0 {
		return nil
	}
	return errors.New("config: " + strings.Join(problems, "; "))
}
