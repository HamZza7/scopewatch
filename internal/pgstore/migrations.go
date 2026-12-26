package pgstore

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/hamzza7/scopewatch/migrations"
)

var (
	// ErrMigrationChecksum is returned when an applied migration no longer
	// matches the embedded SQL, or when the database has migrations the binary
	// does not know about.
	ErrMigrationChecksum = errors.New("pgstore: migration checksum mismatch")
)

const migrationLockKey int64 = 0x41736d4d69677261 // "AsmMigra"

var (
	upMigrationRE     = regexp.MustCompile(`^(\d+)_([a-z0-9_]+)\.up\.sql$`)
	explicitTxControl = regexp.MustCompile(`(?im)^[ \t]*(BEGIN|COMMIT)[ \t]*;`)
)

type migrationFile struct {
	version    int64
	name       string
	filename   string
	checksum   string
	sql        string
	explicitTx bool
}

func loadMigrationFiles() ([]migrationFile, error) {
	entries, err := fs.ReadDir(migrations.Files, ".")
	if err != nil {
		return nil, fmt.Errorf("pgstore: read embedded migrations: %w", err)
	}
	seen := map[int64]string{}
	var out []migrationFile
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		m := upMigrationRE.FindStringSubmatch(entry.Name())
		if m == nil {
			continue
		}
		version, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || version <= 0 {
			return nil, fmt.Errorf("pgstore: invalid migration version in %s", entry.Name())
		}
		if prev, ok := seen[version]; ok {
			return nil, fmt.Errorf("pgstore: duplicate migration version %d (%s and %s)", version, prev, entry.Name())
		}
		seen[version] = entry.Name()
		raw, err := migrations.Files.ReadFile(entry.Name())
		if err != nil {
			return nil, fmt.Errorf("pgstore: read %s: %w", entry.Name(), err)
		}
		sum := sha256.Sum256(raw)
		out = append(out, migrationFile{
			version:    version,
			name:       m[1] + "_" + m[2],
			filename:   entry.Name(),
			checksum:   hex.EncodeToString(sum[:]),
			sql:        string(raw),
			explicitTx: explicitTxControl.Match(raw),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	return out, nil
}

// ApplyMigrations applies all embedded *.up.sql migrations in version order.
// It is idempotent, serialized with a PostgreSQL advisory lock, and verifies
// that previously applied migrations still match their embedded checksums.
func (s *Store) ApplyMigrations(ctx context.Context) error {
	if s == nil || s.db == nil {
		return errors.New("pgstore: store is not open")
	}
	files, err := loadMigrationFiles()
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("pgstore: no embedded migrations found")
	}
	known := make(map[int64]migrationFile, len(files))
	for _, f := range files {
		known[f.version] = f
	}

	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("pgstore: migration connection: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, migrationLockKey); err != nil {
		return fmt.Errorf("pgstore: acquire migration lock: %w", err)
	}
	defer func() {
		_, _ = conn.ExecContext(context.Background(), `SET search_path TO public`)
		_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, migrationLockKey)
	}()
	// Migrations such as the AGE graph setup change search_path for their
	// session. Always normalize the pinned migration connection first so every
	// object is resolved/created in the public schema.
	if _, err := conn.ExecContext(ctx, `SET search_path TO public`); err != nil {
		return fmt.Errorf("pgstore: normalize search_path: %w", err)
	}

	if _, err := conn.ExecContext(ctx, `
CREATE TABLE IF NOT EXISTS public.schema_migrations (
    version     BIGINT PRIMARY KEY,
    name        TEXT NOT NULL,
    checksum    CHAR(64) NOT NULL,
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
)`); err != nil {
		return fmt.Errorf("pgstore: create schema_migrations: %w", err)
	}

	applied := map[int64]string{}
	rows, err := conn.QueryContext(ctx, `SELECT version, checksum FROM public.schema_migrations`)
	if err != nil {
		return fmt.Errorf("pgstore: read schema_migrations: %w", err)
	}
	for rows.Next() {
		var version int64
		var checksum string
		if err := rows.Scan(&version, &checksum); err != nil {
			_ = rows.Close()
			return fmt.Errorf("pgstore: scan schema_migrations: %w", err)
		}
		applied[version] = strings.TrimSpace(checksum)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("pgstore: iterate schema_migrations: %w", err)
	}
	_ = rows.Close()

	for version, checksum := range applied {
		f, ok := known[version]
		if !ok {
			return fmt.Errorf("%w: database has unknown migration %d", ErrMigrationChecksum, version)
		}
		if f.checksum != checksum {
			return fmt.Errorf("%w: migration %s changed after being applied", ErrMigrationChecksum, f.name)
		}
	}

	for _, f := range files {
		if _, ok := applied[f.version]; ok {
			continue
		}
		if err := applyOneMigration(ctx, conn, f); err != nil {
			return err
		}
	}
	return nil
}

func applyOneMigration(ctx context.Context, conn *sql.Conn, f migrationFile) error {
	const insert = `INSERT INTO public.schema_migrations (version, name, checksum) VALUES ($1, $2, $3)`
	if f.explicitTx {
		// Legacy migrations manage their own BEGIN/COMMIT. The mirror row is
		// written immediately afterwards; these migrations are idempotent so a
		// crash between the two statements is safe to retry.
		if _, err := conn.ExecContext(ctx, f.sql); err != nil {
			return fmt.Errorf("pgstore: apply migration %s: %w", f.filename, err)
		}
		if _, err := conn.ExecContext(ctx, insert, f.version, f.name, f.checksum); err != nil {
			return fmt.Errorf("pgstore: record migration %s: %w", f.filename, err)
		}
		if _, err := conn.ExecContext(ctx, `SET search_path TO public`); err != nil {
			return fmt.Errorf("pgstore: reset search_path after %s: %w", f.filename, err)
		}
		return nil
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("pgstore: begin migration %s: %w", f.filename, err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, f.sql); err != nil {
		return fmt.Errorf("pgstore: apply migration %s: %w", f.filename, err)
	}
	if _, err := tx.ExecContext(ctx, insert, f.version, f.name, f.checksum); err != nil {
		return fmt.Errorf("pgstore: record migration %s: %w", f.filename, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("pgstore: commit migration %s: %w", f.filename, err)
	}
	if _, err := conn.ExecContext(ctx, `SET search_path TO public`); err != nil {
		return fmt.Errorf("pgstore: reset search_path after %s: %w", f.filename, err)
	}
	return nil
}
