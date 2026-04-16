//go:build !windows
// +build !windows

package fileresolver

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stereoscopeFile "github.com/anchore/stereoscope/pkg/file"
	_ "modernc.org/sqlite"
)

func Test_SQLiteSchema_CreateAndQuery(t *testing.T) {
	dbPath := t.TempDir() + "/test.db"
	db, err := createSQLiteDB(dbPath)
	require.NoError(t, err)
	defer db.Close()

	// Insert a file
	_, err = db.Exec(`INSERT INTO files (real_path, basename, extension, file_type, is_executable, size, mode, user_id, group_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"usr/bin/hello", "hello", "", 0, true, 1024, 0755, 0, 0)
	require.NoError(t, err)

	// Query by basename
	var path string
	err = db.QueryRow(`SELECT real_path FROM files WHERE basename = ?`, "hello").Scan(&path)
	require.NoError(t, err)
	assert.Equal(t, "usr/bin/hello", path)

	// Insert an access path
	_, err = db.Exec(`INSERT INTO access_paths (access_path, real_path) VALUES (?, ?)`,
		"bin/hello", "usr/bin/hello")
	require.NoError(t, err)

	// Query access path
	var realPath string
	err = db.QueryRow(`SELECT real_path FROM access_paths WHERE access_path = ?`, "bin/hello").Scan(&realPath)
	require.NoError(t, err)
	assert.Equal(t, "usr/bin/hello", realPath)

	// Verify the file is on disk, not in memory
	info, err := os.Stat(dbPath)
	require.NoError(t, err)
	assert.True(t, info.Size() > 0, "database file should exist on disk")
}

func Test_SQLiteGlob_ParsePattern(t *testing.T) {
	tests := []struct {
		name          string
		pattern       string
		expectedQuery string
		expectedArgs  []any
	}{
		{
			name:          "simple basename: **/go.sum",
			pattern:       "**/go.sum",
			expectedQuery: "SELECT real_path FROM files WHERE basename = ? AND file_type != ?",
			expectedArgs:  []any{"go.sum", int(stereoscopeFile.TypeDirectory)},
		},
		{
			name:          "extension: **/*.jar",
			pattern:       "**/*.jar",
			expectedQuery: "SELECT real_path FROM files WHERE extension = ? AND file_type != ?",
			expectedArgs:  []any{".jar", int(stereoscopeFile.TypeDirectory)},
		},
		{
			name:          "path with basename: **/lib/dpkg/status",
			pattern:       "**/lib/dpkg/status",
			expectedQuery: "SELECT real_path FROM files WHERE basename = ? AND real_path GLOB ? AND file_type != ?",
			expectedArgs:  []any{"status", "*/lib/dpkg/status", int(stereoscopeFile.TypeDirectory)},
		},
		{
			name:          "complex glob: **/node_modules/**/package.json",
			pattern:       "**/node_modules/**/package.json",
			expectedQuery: "SELECT real_path FROM files WHERE basename = ? AND real_path GLOB ? AND file_type != ?",
			expectedArgs:  []any{"package.json", "**/node_modules/**/package.json", int(stereoscopeFile.TypeDirectory)},
		},
		{
			name:          "pure wildcard: **/*",
			pattern:       "**/*",
			expectedQuery: "SELECT real_path FROM files WHERE real_path GLOB ? AND file_type != ?",
			expectedArgs:  []any{"**/*", int(stereoscopeFile.TypeDirectory)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			query, args := globToSQL(tt.pattern)
			assert.Equal(t, tt.expectedQuery, query)
			assert.Equal(t, tt.expectedArgs, args)
		})
	}
}
