// Command asm-core runs the unified ASM & Reconnaissance Framework service:
// HTTP API, durable scan workers, Scope Gate, snapshot diff engine, audit
// ledger, outbox relay and Redis Streams consumer.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hamzza7/scopewatch/internal/core"
	"github.com/hamzza7/scopewatch/internal/observability"
	"github.com/hamzza7/scopewatch/internal/pgstore"
)

func main() {
	if err := run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "asm-core:", err)
		os.Exit(1)
	}
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	cfg, err := core.ConfigFromEnv(getenv)
	if err != nil {
		return err
	}
	if getenv == nil {
		getenv = os.Getenv
	}

	fs := flag.NewFlagSet("asm-core", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var showVersion, migrateOnly bool
	fs.StringVar(&cfg.Addr, "addr", cfg.Addr, "HTTP listen address (ASM_HTTP_ADDR)")
	fs.StringVar(&cfg.PGDSN, "pg-dsn", cfg.PGDSN, "PostgreSQL DSN (ASM_PG_DSN)")
	fs.StringVar(&cfg.RedisAddr, "redis-addr", cfg.RedisAddr, "Redis address; empty disables the event pipeline (ASM_REDIS_ADDR)")
	fs.StringVar(&cfg.APIToken, "api-token", cfg.APIToken, "bearer token for /v1/* (ASM_API_TOKEN); prefer the environment")
	fs.StringVar(&cfg.PubKeysDir, "pubkeys", cfg.PubKeysDir, "directory with Ed25519 <key_id>.pub files (ASM_PUBKEYS_DIR)")
	fs.StringVar(&cfg.ManifestsDir, "manifests-dir", cfg.ManifestsDir, "directory with signed *.json manifests (ASM_MANIFESTS_DIR)")
	fs.Func("manifests", "comma-separated signed manifest files (ASM_MANIFESTS)", func(v string) error {
		cfg.ManifestFiles = core.SplitList(v)
		return nil
	})
	fs.StringVar(&cfg.LedgerPath, "ledger", cfg.LedgerPath, "audit ledger JSONL path (ASM_LEDGER_PATH)")
	fs.StringVar(&cfg.LedgerCheckpoint, "ledger-checkpoint", cfg.LedgerCheckpoint, "audit ledger checkpoint path (ASM_LEDGER_CHECKPOINT)")
	fs.StringVar(&cfg.ASTSocket, "ast-socket", cfg.ASTSocket, "AF_UNIX socket of the AST analyzer (ASM_AST_SOCKET)")
	fs.StringVar(&cfg.AnnotatorSocket, "annotator-socket", cfg.AnnotatorSocket, "AF_UNIX socket of the LLM annotator (ASM_ANNOTATOR_SOCKET)")
	fs.IntVar(&cfg.Workers, "workers", cfg.Workers, "number of scan workers, 1-64 (ASM_WORKERS)")
	fs.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "log level: debug, info, warn, error (ASM_LOG_LEVEL)")
	fs.BoolVar(&cfg.InsecureNoAuth, "insecure-no-auth", cfg.InsecureNoAuth, "disable bearer auth on /v1/* (development only; ASM_INSECURE_NO_AUTH)")
	fs.BoolVar(&cfg.TraceStdout, "trace-stdout", cfg.TraceStdout, "export OpenTelemetry spans to stdout (ASM_TRACE_STDOUT)")
	fs.BoolVar(&migrateOnly, "migrate-only", false, "apply embedded PostgreSQL migrations and exit")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if showVersion {
		fmt.Fprintf(stdout, "asm-core %s\n", core.Version)
		return nil
	}

	cfg.Normalize()
	if migrateOnly {
		cfg.MigrateOnly = true
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	if migrateOnly {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		store, err := pgstore.Open(ctx, cfg.PGDSN)
		if err != nil {
			return err
		}
		defer store.Close()
		if err := store.ApplyMigrations(ctx); err != nil {
			return fmt.Errorf("apply migrations: %w", err)
		}
		fmt.Fprintln(stdout, "migrations applied")
		return nil
	}

	level, err := cfg.SlogLevel()
	if err != nil {
		return err
	}
	logger := observability.NewLogger(stderr, observability.LoggerOptions{Level: level})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	srv, err := core.New(ctx, cfg, logger)
	if err != nil {
		logger.Error("asm-core failed to start", slog.String("error", err.Error()))
		return err
	}
	if err := srv.Run(ctx); err != nil {
		logger.Error("asm-core stopped with error", slog.String("error", err.Error()))
		return err
	}
	return nil
}
