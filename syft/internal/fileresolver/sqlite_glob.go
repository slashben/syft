package fileresolver

import (
	"path"
	"strings"

	stereoscopeFile "github.com/anchore/stereoscope/pkg/file"
)

// globToSQL translates a glob pattern into an optimized SQL query.
// Strategy:
//   - Extract the basename (last path segment after final /)
//   - If basename is a literal (no wildcards) → use indexed basename lookup
//   - If basename is *.ext → use indexed extension lookup
//   - Otherwise → fall back to full GLOB on real_path
//
// All queries exclude directories.
func globToSQL(pattern string) (query string, args []any) {
	dirType := int(stereoscopeFile.TypeDirectory)

	// split pattern into directory part and file part
	dir, base := path.Split(pattern)

	// check if basename is a simple literal (no wildcards)
	if !strings.ContainsAny(base, "*?[") && base != "" {
		if dir == "**/" || dir == "" {
			// pure basename match: **/name or just name
			return "SELECT real_path FROM files WHERE basename = ? AND file_type != ?",
				[]any{base, dirType}
		}
		// basename match + path constraint: **/lib/dpkg/status
		// normalize leading **/ to */ for the SQL GLOB arg when the rest of the dir is literal
		globPattern := pattern
		if strings.HasPrefix(globPattern, "**/") && !strings.ContainsAny(dir[3:], "*?[") {
			globPattern = "*/" + pattern[3:]
		}
		return "SELECT real_path FROM files WHERE basename = ? AND real_path GLOB ? AND file_type != ?",
			[]any{base, globPattern, dirType}
	}

	// check if basename is *.ext pattern
	if strings.HasPrefix(base, "*.") && !strings.ContainsAny(base[2:], "*?[") {
		ext := base[1:] // e.g., ".jar"
		if dir == "**/" || dir == "" {
			return "SELECT real_path FROM files WHERE extension = ? AND file_type != ?",
				[]any{ext, dirType}
		}
		return "SELECT real_path FROM files WHERE extension = ? AND real_path GLOB ? AND file_type != ?",
			[]any{ext, pattern, dirType}
	}

	// fall back to full GLOB
	// SQLite GLOB '*' does NOT match '/', so '**/' patterns need special handling.
	// We use a two-pronged approach: match the suffix (for root-level files) OR
	// match with '*/' prefix (for files in subdirectories).
	if strings.HasPrefix(pattern, "**/") {
		suffix := pattern[3:]
		return "SELECT real_path FROM files WHERE (real_path GLOB ? OR real_path GLOB ?) AND file_type != ?",
			[]any{suffix, "*/" + suffix, dirType}
	}

	return "SELECT real_path FROM files WHERE real_path GLOB ? AND file_type != ?",
		[]any{pattern, dirType}
}
