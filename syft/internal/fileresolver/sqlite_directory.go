package fileresolver

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"

	stereoscopeFile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/file"
)

var _ file.Resolver = (*SQLiteDirectory)(nil)

// SQLiteDirectory implements file.Resolver backed by a SQLite database.
type SQLiteDirectory struct {
	db     *sql.DB
	dir    string // resolved absolute scan root
	base   string // chroot base for resolving absolute symlinks
	dbPath string // path to temp SQLite file
}

// NewSQLiteDirectory creates a new SQLite-backed directory resolver.
func NewSQLiteDirectory(dir, base string, exclusions ...string) (*SQLiteDirectory, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("unable to resolve absolute path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(absDir); err == nil {
		absDir = resolved
	}

	absBase := base
	if absBase != "" {
		absBase, err = filepath.Abs(absBase)
		if err != nil {
			return nil, fmt.Errorf("unable to resolve absolute base: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(absBase); err == nil {
			absBase = resolved
		}
	}
	if absBase == "" {
		absBase = absDir
	}

	// create temp database file
	dbFile, err := os.CreateTemp("", "syft-resolver-*.db")
	if err != nil {
		return nil, fmt.Errorf("unable to create temp database: %w", err)
	}
	dbPath := dbFile.Name()
	dbFile.Close()

	db, err := createSQLiteDB(dbPath)
	if err != nil {
		os.Remove(dbPath)
		return nil, err
	}

	// walk and populate
	if err := indexDirectoryToSQLite(db, absDir, absBase, exclusions); err != nil {
		db.Close()
		os.Remove(dbPath)
		return nil, fmt.Errorf("unable to index directory: %w", err)
	}

	// create indexes after bulk insert (faster)
	if err := createSQLiteIndexes(db); err != nil {
		db.Close()
		os.Remove(dbPath)
		return nil, err
	}

	return &SQLiteDirectory{
		db:     db,
		dir:    absDir,
		base:   absBase,
		dbPath: dbPath,
	}, nil
}

func (r *SQLiteDirectory) Close() error {
	if r.db != nil {
		r.db.Close()
	}
	if r.dbPath != "" {
		os.Remove(r.dbPath)
	}
	return nil
}

func (r *SQLiteDirectory) HasPath(userPath string) bool {
	p := cleanPath(userPath)
	var exists int
	err := r.db.QueryRow("SELECT 1 FROM files WHERE real_path = ? LIMIT 1", p).Scan(&exists)
	if err == nil {
		return true
	}
	err = r.db.QueryRow("SELECT 1 FROM access_paths WHERE access_path = ? LIMIT 1", p).Scan(&exists)
	return err == nil
}

func (r *SQLiteDirectory) FilesByPath(userPaths ...string) ([]file.Location, error) {
	var out []file.Location
	seen := make(map[string]bool)

	for _, userPath := range userPaths {
		p := cleanPath(userPath)

		// try direct real_path match
		var fileType int
		err := r.db.QueryRow("SELECT file_type FROM files WHERE real_path = ?", p).Scan(&fileType)
		if err == nil {
			if fileType != int(stereoscopeFile.TypeDirectory) && !seen[p] {
				seen[p] = true
				out = append(out, file.NewLocation(p))
			}
			continue
		}

		// try as access path (symlink)
		var realPath string
		err = r.db.QueryRow("SELECT real_path FROM access_paths WHERE access_path = ?", p).Scan(&realPath)
		if err == nil && !seen[realPath] {
			seen[realPath] = true
			out = append(out, file.NewVirtualLocation(realPath, p))
		}
	}

	return out, nil
}

func (r *SQLiteDirectory) FilesByGlob(patterns ...string) ([]file.Location, error) {
	var out []file.Location
	seen := make(map[string]bool)

	for _, pattern := range patterns {
		gq := globToQuery(pattern)
		rows, err := r.db.Query(gq.sql, gq.args...)
		if err != nil {
			return nil, fmt.Errorf("glob query failed for pattern %q: %w", pattern, err)
		}

		for rows.Next() {
			var realPath string
			if err := rows.Scan(&realPath); err != nil {
				rows.Close()
				return nil, err
			}
			if !seen[realPath] && matchesGlob(gq.pattern, realPath) {
				seen[realPath] = true
				out = append(out, file.NewLocation(realPath))
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	return out, nil
}

func (r *SQLiteDirectory) FilesByMIMEType(_ ...string) ([]file.Location, error) {
	rows, err := r.db.Query("SELECT real_path FROM files WHERE is_executable = 1 AND file_type = ?",
		int(stereoscopeFile.TypeRegular))
	if err != nil {
		return nil, fmt.Errorf("mime type query failed: %w", err)
	}
	defer rows.Close()

	var out []file.Location
	for rows.Next() {
		var realPath string
		if err := rows.Scan(&realPath); err != nil {
			return nil, err
		}
		out = append(out, file.NewLocation(realPath))
	}
	return out, rows.Err()
}

func (r *SQLiteDirectory) RelativeFileByPath(_ file.Location, p string) *file.Location {
	locs, err := r.FilesByPath(p)
	if err != nil || len(locs) == 0 {
		return nil
	}
	return &locs[0]
}

func (r *SQLiteDirectory) FileContentsByLocation(location file.Location) (io.ReadCloser, error) {
	if location.RealPath == "" {
		return nil, fmt.Errorf("empty path given")
	}
	absPath := filepath.Join(r.dir, filepath.FromSlash(location.RealPath))
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if fi.IsDir() {
		f.Close()
		return nil, fmt.Errorf("cannot read contents of directory: %s", location.RealPath)
	}
	return f, nil
}

func (r *SQLiteDirectory) AllLocations(ctx context.Context) <-chan file.Location {
	out := make(chan file.Location)
	go func() {
		defer close(out)

		rows, err := r.db.Query("SELECT real_path FROM files ORDER BY real_path")
		if err != nil {
			log.Debugf("unable to query all locations: %v", err)
			return
		}
		defer rows.Close()

		for rows.Next() {
			var realPath string
			if err := rows.Scan(&realPath); err != nil {
				log.Debugf("unable to scan location: %v", err)
				return
			}
			select {
			case out <- file.NewLocation(realPath):
			case <-ctx.Done():
				return
			}
		}

		// also emit access paths (symlinks)
		accessRows, err := r.db.Query("SELECT access_path, real_path FROM access_paths ORDER BY access_path")
		if err != nil {
			log.Debugf("unable to query access paths: %v", err)
			return
		}
		defer accessRows.Close()

		for accessRows.Next() {
			var accessPath, realPath string
			if err := accessRows.Scan(&accessPath, &realPath); err != nil {
				log.Debugf("unable to scan access path: %v", err)
				return
			}
			select {
			case out <- file.NewVirtualLocation(realPath, accessPath):
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

func (r *SQLiteDirectory) FileMetadataByLocation(location file.Location) (file.Metadata, error) {
	p := cleanPath(location.RealPath)
	absPath := filepath.Join(r.dir, filepath.FromSlash(p))

	info, err := os.Stat(absPath)
	if err != nil {
		return file.Metadata{}, fmt.Errorf("unable to stat %q: %w", p, err)
	}

	return NewMetadataFromPath(absPath, info), nil
}

// cleanPath normalizes a user-provided path for database lookup.
func cleanPath(p string) string {
	if len(p) > 0 && p[0] == '/' {
		p = p[1:]
	}
	return filepath.ToSlash(filepath.Clean(p))
}
