//go:build !windows

package fileresolver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	bolt "go.etcd.io/bbolt"

	"github.com/anchore/syft/syft/file"
)

// fileTypeDirectory matches the value returned by fileTypeFromMode for directories.
const fileTypeDirectory = 2

var _ file.Resolver = (*BboltDirectory)(nil)

type BboltDirectory struct {
	db     *bolt.DB
	dir    string
	base   string
	dbPath string
}

func NewBboltDirectory(dir, base string, exclusions ...string) (*BboltDirectory, error) {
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

	dbFile, err := os.CreateTemp("", "syft-resolver-*.db")
	if err != nil {
		return nil, fmt.Errorf("unable to create temp database: %w", err)
	}
	dbPath := dbFile.Name()
	dbFile.Close()

	db, err := bolt.Open(dbPath, 0600, &bolt.Options{NoSync: true})
	if err != nil {
		os.Remove(dbPath)
		return nil, fmt.Errorf("unable to open bbolt: %w", err)
	}

	if err := indexDirectoryToBbolt(db, absDir, absBase, exclusions); err != nil {
		db.Close()
		os.Remove(dbPath)
		return nil, fmt.Errorf("unable to index directory: %w", err)
	}

	return &BboltDirectory{db: db, dir: absDir, base: absBase, dbPath: dbPath}, nil
}

func (r *BboltDirectory) Close() error {
	if r.db != nil {
		r.db.Close()
	}
	if r.dbPath != "" {
		os.Remove(r.dbPath)
	}
	return nil
}

func (r *BboltDirectory) HasPath(userPath string) bool {
	p := cleanPath(userPath)
	found := false
	r.db.View(func(tx *bolt.Tx) error {
		if tx.Bucket(bucketFiles).Get([]byte(p)) != nil {
			found = true
		} else if tx.Bucket(bucketAccessPaths).Get([]byte(p)) != nil {
			found = true
		}
		return nil
	})
	return found
}

func (r *BboltDirectory) FilesByPath(userPaths ...string) ([]file.Location, error) {
	var out []file.Location
	seen := make(map[string]bool)

	r.db.View(func(tx *bolt.Tx) error {
		filesBkt := tx.Bucket(bucketFiles)
		accessBkt := tx.Bucket(bucketAccessPaths)

		for _, userPath := range userPaths {
			p := cleanPath(userPath)

			if v := filesBkt.Get([]byte(p)); v != nil {
				var entry fileEntry
				if json.Unmarshal(v, &entry) == nil && entry.FileType != fileTypeDirectory && !seen[p] {
					seen[p] = true
					out = append(out, file.NewLocation(p))
				}
				continue
			}

			if v := accessBkt.Get([]byte(p)); v != nil {
				realPath := string(v)
				if !seen[realPath] {
					seen[realPath] = true
					out = append(out, file.NewVirtualLocation(realPath, p))
				}
			}
		}
		return nil
	})

	return out, nil
}

func (r *BboltDirectory) FilesByGlob(patterns ...string) ([]file.Location, error) {
	var out []file.Location
	seen := make(map[string]bool)

	r.db.View(func(tx *bolt.Tx) error {
		filesBkt := tx.Bucket(bucketFiles)
		basenameBkt := tx.Bucket(bucketBasenameIdx)
		extBkt := tx.Bucket(bucketExtIdx)

		for _, pattern := range patterns {
			gl := parseGlobPattern(pattern)
			var candidates []string

			switch gl.lookupType {
			case lookupBasename:
				if v := basenameBkt.Get([]byte(gl.key)); v != nil {
					candidates = strings.Split(string(v), "\n")
				}
			case lookupExtension:
				if v := extBkt.Get([]byte(gl.key)); v != nil {
					candidates = strings.Split(string(v), "\n")
				}
			case lookupFullScan:
				filesBkt.ForEach(func(k, v []byte) error {
					var entry fileEntry
					if json.Unmarshal(v, &entry) == nil && entry.FileType != fileTypeDirectory {
						candidates = append(candidates, string(k))
					}
					return nil
				})
			}

			for _, realPath := range candidates {
				if realPath == "" || seen[realPath] {
					continue
				}
				matched, _ := doublestar.Match(gl.pattern, realPath)
				if matched {
					seen[realPath] = true
					out = append(out, file.NewLocation(realPath))
				}
			}
		}
		return nil
	})

	return out, nil
}

func (r *BboltDirectory) FilesByMIMEType(_ ...string) ([]file.Location, error) {
	var out []file.Location

	r.db.View(func(tx *bolt.Tx) error {
		tx.Bucket(bucketExecIdx).ForEach(func(k, _ []byte) error {
			out = append(out, file.NewLocation(string(k)))
			return nil
		})
		return nil
	})

	return out, nil
}

func (r *BboltDirectory) RelativeFileByPath(_ file.Location, p string) *file.Location {
	locs, err := r.FilesByPath(p)
	if err != nil || len(locs) == 0 {
		return nil
	}
	return &locs[0]
}

func (r *BboltDirectory) FileContentsByLocation(location file.Location) (io.ReadCloser, error) {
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

func (r *BboltDirectory) AllLocations(ctx context.Context) <-chan file.Location {
	out := make(chan file.Location)
	go func() {
		defer close(out)
		r.db.View(func(tx *bolt.Tx) error {
			tx.Bucket(bucketFiles).ForEach(func(k, _ []byte) error {
				select {
				case out <- file.NewLocation(string(k)):
				case <-ctx.Done():
					return fmt.Errorf("canceled")
				}
				return nil
			})

			tx.Bucket(bucketAccessPaths).ForEach(func(k, v []byte) error {
				select {
				case out <- file.NewVirtualLocation(string(v), string(k)):
				case <-ctx.Done():
					return fmt.Errorf("canceled")
				}
				return nil
			})

			return nil
		})
	}()
	return out
}

func (r *BboltDirectory) FileMetadataByLocation(location file.Location) (file.Metadata, error) {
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
