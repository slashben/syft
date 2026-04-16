package fileresolver

import (
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/syft/internal/log"
)

// indexDirectoryToSQLite walks the filesystem rooted at dir and populates the SQLite database.
// base is the chroot root for resolving absolute symlinks.
// exclusions are doublestar glob patterns matched against paths relative to dir.
func indexDirectoryToSQLite(db *sql.DB, dir, base string, exclusions []string) error {
	// resolve symlinks in dir and base
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	if resolved, err := filepath.EvalSymlinks(base); err == nil {
		base = resolved
	}

	// begin a single transaction for all inserts (much faster)
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("unable to begin transaction: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	fileStmt, err := tx.Prepare(`INSERT INTO files
		(real_path, basename, extension, file_type, is_executable, size, mode, user_id, group_id, link_destination)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("unable to prepare file insert: %w", err)
	}
	defer fileStmt.Close()

	accessStmt, err := tx.Prepare(`INSERT INTO access_paths (access_path, real_path) VALUES (?, ?)`)
	if err != nil {
		return fmt.Errorf("unable to prepare access_path insert: %w", err)
	}
	defer accessStmt.Close()

	err = filepath.Walk(dir, func(absPath string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			log.Tracef("unable to access path=%q: %+v", absPath, walkErr)
			return nil
		}

		if info == nil {
			return nil
		}

		// compute relative path
		relPath, err := filepath.Rel(dir, absPath)
		if err != nil {
			return nil
		}
		if relPath == "." {
			return nil
		}
		relPath = filepath.ToSlash(relPath)

		// check exclusions
		if isExcludedPath(relPath, exclusions) {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		fileType := file.TypeFromMode(info.Mode())
		bn := filepath.Base(relPath)
		ext := filepath.Ext(relPath)
		isExec := isExecutableFile(info, absPath)
		uid, gid := getUIDGID(info)

		var linkDest string
		if fileType == file.TypeSymLink {
			linkDest, _ = os.Readlink(absPath)
		}

		_, err = fileStmt.Exec(
			relPath, bn, ext,
			int(fileType), isExec,
			info.Size(), int(info.Mode()),
			uid, gid,
			linkDest,
		)
		if err != nil {
			log.Warnf("unable to index path=%q: %+v", relPath, err)
			return nil
		}

		// for symlinks, resolve the chain and store the access path mapping
		if fileType == file.TypeSymLink && linkDest != "" {
			resolvedTarget := resolveSymlinkTarget(absPath, linkDest, base)
			if resolvedTarget != "" {
				targetRel, err := filepath.Rel(dir, resolvedTarget)
				if err == nil {
					targetRel = filepath.ToSlash(targetRel)
					if !strings.HasPrefix(targetRel, "..") {
						_, _ = accessStmt.Exec(relPath, targetRel)
					}
				}
			}
		}

		return nil
	})
	if err != nil {
		return fmt.Errorf("unable to walk directory: %w", err)
	}

	return tx.Commit()
}

// resolveSymlinkTarget resolves a symlink target to an absolute path within the chroot.
func resolveSymlinkTarget(symlinkPath, target, base string) string {
	if filepath.IsAbs(target) {
		// absolute symlink: resolve within chroot base
		return filepath.Join(base, filepath.Clean(target))
	}
	// relative symlink: resolve relative to symlink's directory
	return filepath.Clean(filepath.Join(filepath.Dir(symlinkPath), target))
}

// isExcludedPath checks if a relative path matches any exclusion glob.
func isExcludedPath(relPath string, exclusions []string) bool {
	for _, exclusion := range exclusions {
		matched, err := doublestar.Match(exclusion, relPath)
		if err == nil && matched {
			return true
		}
	}
	return false
}

// isExecutableFile checks if a file has executable permission bits or ELF/PE/Mach-O magic bytes.
// Only considers regular files — skips directories, symlinks, FIFOs, sockets, device files.
func isExecutableFile(info os.FileInfo, absPath string) bool {
	if !info.Mode().IsRegular() {
		return false
	}
	// check permission bits
	if info.Mode()&0111 != 0 {
		return true
	}
	// check magic bytes for files without exec bit (e.g., test fixtures)
	return hasExecutableMagicBytes(absPath)
}

func hasExecutableMagicBytes(absPath string) bool {
	f, err := os.Open(absPath)
	if err != nil {
		return false
	}
	defer f.Close()

	var magic [4]byte
	n, err := io.ReadFull(f, magic[:])
	if err != nil || n < 4 {
		return false
	}

	// ELF
	if magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F' {
		return true
	}
	// PE (Windows)
	if magic[0] == 'M' && magic[1] == 'Z' {
		return true
	}
	// Mach-O
	if (magic[0] == 0xfe && magic[1] == 0xed && magic[2] == 0xfa && (magic[3] == 0xce || magic[3] == 0xcf)) ||
		(magic[0] == 0xcf && magic[1] == 0xfa && magic[2] == 0xed && magic[3] == 0xfe) ||
		(magic[0] == 0xce && magic[1] == 0xfa && magic[2] == 0xed && magic[3] == 0xfe) {
		return true
	}
	return false
}

func getUIDGID(info os.FileInfo) (int, int) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(stat.Uid), int(stat.Gid)
	}
	return -1, -1
}
