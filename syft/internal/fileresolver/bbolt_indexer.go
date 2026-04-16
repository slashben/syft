//go:build !windows

package fileresolver

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/bmatcuk/doublestar/v4"
	bolt "go.etcd.io/bbolt"
)

var (
	bucketFiles       = []byte("files")
	bucketBasenameIdx = []byte("basename_idx")
	bucketExtIdx      = []byte("extension_idx")
	bucketExecIdx     = []byte("executable_idx")
	bucketAccessPaths = []byte("access_paths")
)

type fileEntry struct {
	FileType        int    `json:"t"`
	IsExecutable    bool   `json:"x,omitempty"`
	Size            int64  `json:"s"`
	Mode            int    `json:"m"`
	UserID          int    `json:"u"`
	GroupID         int    `json:"g"`
	LinkDestination string `json:"l,omitempty"`
}

// indexDirectoryToBbolt walks the directory tree rooted at dir and populates a bbolt database
// with file metadata and indexes. base is the chroot base for resolving symlinks.
func indexDirectoryToBbolt(db *bolt.DB, dir, base string, exclusions []string) error {
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return err
	}
	resolvedBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		return err
	}

	return db.Update(func(tx *bolt.Tx) error {
		filesBkt, err := tx.CreateBucketIfNotExists(bucketFiles)
		if err != nil {
			return err
		}
		basenameBkt, err := tx.CreateBucketIfNotExists(bucketBasenameIdx)
		if err != nil {
			return err
		}
		extBkt, err := tx.CreateBucketIfNotExists(bucketExtIdx)
		if err != nil {
			return err
		}
		execBkt, err := tx.CreateBucketIfNotExists(bucketExecIdx)
		if err != nil {
			return err
		}
		accessBkt, err := tx.CreateBucketIfNotExists(bucketAccessPaths)
		if err != nil {
			return err
		}

		return filepath.Walk(resolvedDir, func(absPath string, info os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return nil // skip files we can't stat
			}

			// compute relative path from resolved dir
			relPath, err := filepath.Rel(resolvedDir, absPath)
			if err != nil {
				return nil
			}
			if relPath == "." {
				return nil
			}

			// check exclusions
			if isExcludedPath(relPath, exclusions) {
				return nil
			}

			// determine file type
			ft := fileTypeFromMode(info.Mode())

			// check executable
			executable := false
			if info.Mode().IsRegular() {
				executable = isExecutableFile(info, absPath)
			}

			// get uid/gid
			uid, gid := getUIDGID(info)

			// check for symlink - need to Lstat since Walk follows symlinks
			var linkDest string
			linfo, lerr := os.Lstat(absPath)
			if lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
				ft = 1 // symlink type
				target, err := os.Readlink(absPath)
				if err == nil {
					linkDest = target
				}
			}

			entry := fileEntry{
				FileType:        ft,
				IsExecutable:    executable,
				Size:            info.Size(),
				Mode:            int(info.Mode()),
				UserID:          uid,
				GroupID:         gid,
				LinkDestination: linkDest,
			}

			data, err := json.Marshal(entry)
			if err != nil {
				return nil
			}

			// insert into files bucket
			key := []byte(relPath)
			if err := filesBkt.Put(key, data); err != nil {
				return err
			}

			// basename index
			bn := filepath.Base(relPath)
			bnKey := []byte(bn)
			existing := basenameBkt.Get(bnKey)
			if existing == nil {
				if err := basenameBkt.Put(bnKey, key); err != nil {
					return err
				}
			} else {
				if err := basenameBkt.Put(bnKey, append(existing, append([]byte("\n"), key...)...)); err != nil {
					return err
				}
			}

			// extension index
			ext := filepath.Ext(bn)
			if ext != "" {
				extKey := []byte(ext)
				existingExt := extBkt.Get(extKey)
				if existingExt == nil {
					if err := extBkt.Put(extKey, key); err != nil {
						return err
					}
				} else {
					if err := extBkt.Put(extKey, append(existingExt, append([]byte("\n"), key...)...)); err != nil {
						return err
					}
				}
			}

			// executable index
			if executable {
				if err := execBkt.Put(key, []byte{}); err != nil {
					return err
				}
			}

			// access paths for symlinks
			if linkDest != "" {
				resolved := resolveSymlinkTarget(absPath, linkDest, resolvedBase)
				if resolved != "" {
					resolvedRel, err := filepath.Rel(resolvedBase, resolved)
					if err == nil {
						if err := accessBkt.Put(key, []byte(resolvedRel)); err != nil {
							return err
						}
					}
				}
			}

			return nil
		})
	})
}

// resolveSymlinkTarget resolves a symlink target within the chroot base directory.
func resolveSymlinkTarget(symlinkPath, target, base string) string {
	var absTarget string
	if filepath.IsAbs(target) {
		absTarget = filepath.Join(base, target)
	} else {
		absTarget = filepath.Join(filepath.Dir(symlinkPath), target)
	}

	absTarget = filepath.Clean(absTarget)

	// ensure the resolved target is within the base
	if !strings.HasPrefix(absTarget, base) {
		return ""
	}

	return absTarget
}

// isExcludedPath checks if the given relative path matches any of the exclusion patterns.
func isExcludedPath(relPath string, exclusions []string) bool {
	for _, pattern := range exclusions {
		matched, err := doublestar.Match(pattern, relPath)
		if err == nil && matched {
			return true
		}
	}
	return false
}

// isExecutableFile checks if a regular file is executable by examining permission bits
// and magic bytes. Only call for regular files (not FIFOs, sockets, or devices) to prevent blocking.
func isExecutableFile(info os.FileInfo, absPath string) bool {
	// check permission bits first
	if info.Mode()&0111 != 0 {
		return true
	}
	return hasExecutableMagicBytes(absPath)
}

// hasExecutableMagicBytes checks for ELF, PE (MZ), or Mach-O magic bytes.
func hasExecutableMagicBytes(absPath string) bool {
	f, err := os.Open(absPath)
	if err != nil {
		return false
	}
	defer f.Close()

	buf := make([]byte, 4)
	n, err := f.Read(buf)
	if err != nil || n < 2 {
		return false
	}

	// ELF: \x7fELF
	if n >= 4 && buf[0] == 0x7f && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F' {
		return true
	}

	// PE: MZ
	if buf[0] == 'M' && buf[1] == 'Z' {
		return true
	}

	// Mach-O: various magic numbers
	if n >= 4 {
		// MH_MAGIC (32-bit)
		if buf[0] == 0xfe && buf[1] == 0xed && buf[2] == 0xfa && buf[3] == 0xce {
			return true
		}
		// MH_CIGAM (32-bit, reversed)
		if buf[0] == 0xce && buf[1] == 0xfa && buf[2] == 0xed && buf[3] == 0xfe {
			return true
		}
		// MH_MAGIC_64 (64-bit)
		if buf[0] == 0xfe && buf[1] == 0xed && buf[2] == 0xfa && buf[3] == 0xcf {
			return true
		}
		// MH_CIGAM_64 (64-bit, reversed)
		if buf[0] == 0xcf && buf[1] == 0xfa && buf[2] == 0xed && buf[3] == 0xfe {
			return true
		}
	}

	return false
}

// getUIDGID extracts the UID and GID from a file's stat info.
func getUIDGID(info os.FileInfo) (int, int) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return int(stat.Uid), int(stat.Gid)
	}
	return -1, -1
}

// fileTypeFromMode returns an integer file type code from the mode.
func fileTypeFromMode(mode os.FileMode) int {
	switch {
	case mode.IsRegular():
		return 0
	case mode&os.ModeSymlink != 0:
		return 1
	case mode.IsDir():
		return 2
	case mode&os.ModeNamedPipe != 0:
		return 3
	case mode&os.ModeSocket != 0:
		return 4
	case mode&os.ModeDevice != 0:
		return 5
	case mode&os.ModeCharDevice != 0:
		return 6
	default:
		return 0
	}
}
