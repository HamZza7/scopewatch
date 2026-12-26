// Package core wires together the ASM & Reconnaissance Framework: signed
// manifest loading, the Scope Gate, the HTTP prober, snapshot diffing,
// PostgreSQL persistence, the transactional outbox, Redis Streams consumption,
// evidence-gated annotation, the audit ledger and the HTTP API.
package core

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"

	"github.com/hamzza7/scopewatch/internal/agentclient"
	"github.com/hamzza7/scopewatch/internal/diff"
	"github.com/hamzza7/scopewatch/internal/ledger"
	"github.com/hamzza7/scopewatch/internal/observability"
	"github.com/hamzza7/scopewatch/internal/outbox"
	"github.com/hamzza7/scopewatch/internal/pgstore"
	"github.com/hamzza7/scopewatch/internal/prober"
	"github.com/hamzza7/scopewatch/internal/scopegate"
)

// Server is the long-running asm-core service. Construct it with New, then
// call Start (non-blocking) or Run (blocking until ctx is cancelled).
type Server struct {
	cfg     Config
	log     *slog.Logger
	metrics *observability.Metrics
	store   *pgstore.Store
	ledger  *ledger.Writer

	manifests *manifestManager
	ast       *agentclient.Client
	annotator *agentclient.Client

	redis       redis.UniversalClient
	relay       *outbox.Relay
	consumer    *outbox.Consumer
	concurrency *scopegate.ConcurrencyLimiter

	diff       *diff.Engine
	diffLoaded sync.Map // diffID -> struct{}
	assetLocks sync.Map // diffID -> *sync.Mutex

	now       func() time.Time
	startedAt time.Time

	tracerProvider *sdktrace.TracerProvider
	httpServer     *http.Server
	httpListener   net.Listener
	handler        http.Handler

	bgCtx    context.Context
	bgCancel context.CancelFunc
	wg       sync.WaitGroup

	startMu      sync.Mutex
	started      bool
	shutdownOnce sync.Once
	shutdownErr  error
}

// New validates cfg and opens every dependency: PostgreSQL (migrations are
// applied idempotently), the audit ledger, signed manifests, optional Redis,
// the outbox relay/consumer and optional AF_UNIX clients for the Python
// services. No goroutines or listeners are started until Start/Run.
func New(ctx context.Context, cfg Config, logger *slog.Logger) (*Server, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg.Normalize()
	if cfg.MigrateOnly {
		return nil, errors.New("core: migrate-only mode does not construct a server")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	level, err := cfg.SlogLevel()
	if err != nil {
		return nil, err
	}
	if logger == nil {
		logger = observability.NewLogger(os.Stderr, observability.LoggerOptions{Level: level})
	}
	nowFn := time.Now
	metrics := observability.NewMetrics()

	var tp *sdktrace.TracerProvider
	var tracer trace.Tracer
	if cfg.TraceStdout {
		tp, err = observability.NewTracerProvider(ctx, observability.TracingOptions{
			ServiceName:    "asm-core",
			ServiceVersion: Version,
		})
		if err != nil {
			return nil, fmt.Errorf("core: tracer provider: %w", err)
		}
		otel.SetTracerProvider(tp)
		tracer = tp.Tracer("scopewatch/core")
	}

	s := &Server{
		cfg:            cfg,
		log:            logger,
		metrics:        metrics,
		now:            nowFn,
		startedAt:      nowFn().UTC(),
		concurrency:    scopegate.NewConcurrencyLimiter(),
		tracerProvider: tp,
	}

	cleanup := func() {
		cctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.closeResources(cctx)
	}

	store, err := pgstore.Open(ctx, cfg.PGDSN)
	if err != nil {
		cleanup()
		return nil, err
	}
	s.store = store
	s.store.SetMetrics(metrics)
	if err := store.ApplyMigrations(ctx); err != nil {
		cleanup()
		return nil, fmt.Errorf("core: apply migrations: %w", err)
	}

	lw, err := ledger.Open(ledger.Options{
		Path:           cfg.LedgerPath,
		CheckpointPath: cfg.LedgerCheckpoint,
		LedgerID:       "asm-core",
		Now:            nowFn,
	})
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("core: open audit ledger: %w", err)
	}
	s.ledger = lw
	auditSink, err := scopegate.NewLedgerSink(lw, "asm-core")
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("core: audit ledger sink: %w", err)
	}

	if cfg.ASTSocket != "" {
		c, err := agentclient.New(cfg.ASTSocket, cfg.AgentTimeout)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("core: ast analyzer client: %w", err)
		}
		s.ast = c
	}
	if cfg.AnnotatorSocket != "" {
		c, err := agentclient.New(cfg.AnnotatorSocket, cfg.AgentTimeout)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("core: annotator client: %w", err)
		}
		s.annotator = c
	}

	mgr, err := newManifestManager(manifestSource{
		pubKeysDir:    cfg.PubKeysDir,
		manifestsDir:  cfg.ManifestsDir,
		manifestFiles: cfg.ManifestFiles,
		limiter:       scopegate.NewLimiter(),
		audit:         auditSink,
		metrics:       metrics,
		tracer:        tracer,
		proberCfg: prober.Config{
			UserAgent:    "scopewatch-core/" + Version,
			TotalTimeout: 30 * time.Second,
		},
		now: nowFn,
		log: logger,
	})
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("core: load manifests: %w", err)
	}
	s.manifests = mgr

	engine, err := diff.NewEngine(diff.Options{})
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("core: diff engine: %w", err)
	}
	s.diff = engine

	if cfg.RedisAddr != "" {
		rdb := redis.NewUniversalClient(&redis.UniversalOptions{
			Addrs:        []string{cfg.RedisAddr},
			Password:     cfg.RedisPassword,
			DB:           cfg.RedisDB,
			DialTimeout:  5 * time.Second,
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
		})
		s.redis = rdb
		pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := rdb.Ping(pingCtx).Err()
		cancel()
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("core: redis ping %s: %w", cfg.RedisAddr, err)
		}
		relay, err := outbox.NewRelay(store.DB(), rdb, outbox.RelayOptions{
			Stream:  cfg.EventStream,
			Metrics: metrics,
		})
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("core: outbox relay: %w", err)
		}
		consumer, err := outbox.NewConsumer(store.DB(), rdb, outbox.ConsumerOptions{
			Group:     cfg.ConsumerGroup,
			Stream:    cfg.EventStream,
			DLQStream: cfg.DLQStream,
			Handler:   s.handleEvent,
			Metrics:   metrics,
		})
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("core: outbox consumer: %w", err)
		}
		s.relay = relay
		s.consumer = consumer
	}

	s.httpServer = &http.Server{
		Addr:              cfg.Addr,
		Handler:           s.buildHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	s.handler = s.httpServer.Handler
	return s, nil
}

// Handler returns the HTTP handler (useful with httptest in tests).
func (s *Server) Handler() http.Handler { return s.handler }

// Addr returns the bound listener address once Start has succeeded.
func (s *Server) Addr() string {
	if s.httpListener != nil {
		return s.httpListener.Addr().String()
	}
	return s.cfg.Addr
}

// Start binds the HTTP listener, requeues stale scans left by a previous
// process and launches the worker, retention, relay and consumer loops. It
// returns immediately; use Shutdown to stop.
func (s *Server) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.startMu.Lock()
	defer s.startMu.Unlock()
	if s.started {
		return errors.New("core: server already started")
	}
	s.bgCtx, s.bgCancel = context.WithCancel(context.Background())

	rctx, cancel := context.WithTimeout(s.bgCtx, 10*time.Second)
	requeued, err := s.recoverStaleScans(rctx)
	cancel()
	if err != nil {
		s.bgCancel()
		return fmt.Errorf("core: recover stale scans: %w", err)
	}
	if requeued > 0 {
		s.log.Warn("requeued scans interrupted by a previous shutdown", "count", requeued)
	}

	ln, err := net.Listen("tcp", s.cfg.Addr)
	if err != nil {
		s.bgCancel()
		return fmt.Errorf("core: listen on %s: %w", s.cfg.Addr, err)
	}
	s.httpListener = ln
	s.started = true

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := s.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Error("http server stopped", "error", err)
		}
	}()

	for i := 0; i < s.cfg.Workers; i++ {
		id := i + 1
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.workerLoop(s.bgCtx, id)
		}()
	}
	if s.cfg.RetentionInterval > 0 {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.retentionLoop(s.bgCtx)
		}()
	}
	if s.cfg.ScheduleInterval > 0 {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.scheduleLoop(s.bgCtx)
		}()
	}
	if s.relay != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.superviseLoop(s.bgCtx, "outbox relay", s.relay.Run)
		}()
	}
	if s.consumer != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.superviseLoop(s.bgCtx, "outbox consumer", s.consumer.Run)
		}()
	}
	s.log.Info("asm-core started",
		"version", Version,
		"addr", ln.Addr().String(),
		"workers", s.cfg.Workers,
		"manifests", s.manifests.snapshot().count(),
		"redis_enabled", s.redis != nil,
		"ast_enabled", s.ast != nil,
		"annotator_enabled", s.annotator != nil,
		"retention_interval", s.cfg.RetentionInterval.String(),
	)
	return nil
}

// Run starts the server and blocks until ctx is cancelled, then performs a
// graceful shutdown bounded by ShutdownGracePeriod.
func (s *Server) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := s.Start(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownGracePeriod)
	defer cancel()
	return s.Shutdown(sctx)
}

// Shutdown stops accepting HTTP requests, cancels background loops and waits
// for them (bounded by ctx), then closes the tracer, ledger, Redis and
// PostgreSQL in that order. It is idempotent.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.shutdownOnce.Do(func() {
		s.shutdownErr = s.shutdown(ctx)
	})
	return s.shutdownErr
}

func (s *Server) shutdown(ctx context.Context) error {
	var errs []error
	if s.httpServer != nil {
		if err := s.httpServer.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("core: http shutdown: %w", err))
			_ = s.httpServer.Close()
		}
	}
	if s.bgCancel != nil {
		s.bgCancel()
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		errs = append(errs, fmt.Errorf("core: background loops did not stop before deadline: %w", ctx.Err()))
		s.log.Warn("shutdown deadline reached before background loops exited")
	}
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.closeResources(closeCtx); err != nil {
		errs = append(errs, err)
	}
	s.log.Info("asm-core stopped")
	return errors.Join(errs...)
}

func (s *Server) closeResources(ctx context.Context) error {
	var errs []error
	if s.tracerProvider != nil {
		if err := s.tracerProvider.Shutdown(ctx); err != nil {
			errs = append(errs, fmt.Errorf("core: tracer shutdown: %w", err))
		}
		s.tracerProvider = nil
	}
	if s.ledger != nil {
		if err := s.ledger.Close(); err != nil {
			errs = append(errs, fmt.Errorf("core: ledger close: %w", err))
		}
		s.ledger = nil
	}
	if s.redis != nil {
		if err := s.redis.Close(); err != nil {
			errs = append(errs, fmt.Errorf("core: redis close: %w", err))
		}
		s.redis = nil
	}
	if s.store != nil {
		if err := s.store.Close(); err != nil {
			errs = append(errs, fmt.Errorf("core: store close: %w", err))
		}
		s.store = nil
	}
	return errors.Join(errs...)
}

// ReloadManifests re-reads the public keys and manifest files and atomically
// swaps the active set. On failure the previous set stays active.
func (s *Server) ReloadManifests(ctx context.Context) (ManifestSummary, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	type result struct {
		summary ManifestSummary
		err     error
	}
	ch := make(chan result, 1)
	go func() {
		sum, err := s.manifests.reload()
		ch <- result{summary: sum, err: err}
	}()
	select {
	case r := <-ch:
		return r.summary, r.err
	case <-ctx.Done():
		return ManifestSummary{}, ctx.Err()
	}
}

// superviseLoop restarts a blocking background loop with exponential backoff
// after unexpected failures and exits cleanly when ctx is cancelled.
func (s *Server) superviseLoop(ctx context.Context, name string, fn func(context.Context) error) {
	backoff := 200 * time.Millisecond
	const maxBackoff = 30 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		started := time.Now()
		err := fn(ctx)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = errors.New("loop exited unexpectedly")
		}
		if time.Since(started) > 30*time.Second {
			backoff = 200 * time.Millisecond
		}
		s.log.Error(name+" loop stopped; restarting", "error", err, "backoff", backoff.String())
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// retentionLoop applies the retention policy immediately at startup and then
// once per configured interval.
func (s *Server) retentionLoop(ctx context.Context) {
	s.runRetention(ctx)
	ticker := time.NewTicker(s.cfg.RetentionInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runRetention(ctx)
		}
	}
}

func (s *Server) runRetention(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	run, err := s.store.ApplyRetention(rctx, pgstore.RetentionPolicy{
		MaxAge:   s.cfg.RetentionMaxAge,
		KeepLast: s.cfg.RetentionKeepLast,
		Now:      s.now().UTC(),
	})
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("retention run failed", "error", err)
		}
		return
	}
	s.log.Info("retention run completed", "run_id", run.ID, "deleted_snapshots", run.DeletedSnapshots, "keep_last", run.KeepLast)
}

// scheduleLoop periodically dispatches due recurring scan schedules. It
// follows the same ticker pattern as retentionLoop: claimDueSchedules has
// already atomically advanced each claimed row's next_run_at, so a slow or
// even permanently failing schedule (expired manifest, target fallen out of
// scope) is retried once per interval rather than tight-looping or blocking
// other due schedules.
func (s *Server) scheduleLoop(ctx context.Context) {
	s.runSchedules(ctx)
	ticker := time.NewTicker(s.cfg.ScheduleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.runSchedules(ctx)
		}
	}
}

func (s *Server) runSchedules(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	due, err := s.claimDueSchedules(rctx, s.cfg.ScheduleBatch)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("claim due schedules failed", "error", err)
		}
		return
	}
	for i := range due {
		s.fireSchedule(ctx, &due[i])
	}
}

// fireSchedule validates one due schedule exactly as handleCreateScan
// validates an operator-submitted scan (manifest window, scope preflight)
// and, on success, creates the scan. Any failure is recorded on the
// schedule for operator visibility via GET /v1/schedules rather than
// surfaced as a crash: a schedule whose manifest has since expired, or whose
// target has fallen out of scope after a manifest reload, should keep
// retrying quietly rather than take down the scheduler loop.
func (s *Server) fireSchedule(ctx context.Context, sched *ScanSchedule) {
	sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	rt, err := s.manifests.snapshot().selectManifest(sched.ManifestID, sched.TenantID)
	if err != nil {
		s.recordScheduleRun(sctx, sched.ID, "", fmt.Sprintf("select manifest: %v", err))
		return
	}
	now := s.now().UTC()
	if err := preflightTarget(rt, sched.Target, now); err != nil {
		s.recordScheduleRun(sctx, sched.ID, "", fmt.Sprintf("preflight: %v", err))
		return
	}
	scan, err := s.createScan(sctx, rt.verified.Manifest.TenantID, rt.verified.Manifest.ManifestID, sched.Target, sched.Options)
	if err != nil {
		s.log.Error("scheduled scan creation failed", "schedule_id", sched.ID, "error", err)
		s.recordScheduleRun(sctx, sched.ID, "", fmt.Sprintf("create scan: %v", err))
		return
	}
	s.log.Info("scheduled scan created", "schedule_id", sched.ID, "scan_id", scan.ID)
	s.recordScheduleRun(sctx, sched.ID, scan.ID, "")
}
