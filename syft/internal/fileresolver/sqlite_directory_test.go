//go:build !windows
// +build !windows

package fileresolver

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stereoscopeFile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/syft/syft/file"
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
		name            string
		pattern         string
		expectedSQL     string
		expectedArgs    []any
		expectedPattern string
	}{
		{
			name:            "simple basename: **/go.sum",
			pattern:         "**/go.sum",
			expectedSQL:     "SELECT real_path FROM files WHERE basename = ? AND file_type != ?",
			expectedArgs:    []any{"go.sum", int(stereoscopeFile.TypeDirectory)},
			expectedPattern: "**/go.sum",
		},
		{
			name:            "extension: **/*.jar",
			pattern:         "**/*.jar",
			expectedSQL:     "SELECT real_path FROM files WHERE extension = ? AND file_type != ?",
			expectedArgs:    []any{".jar", int(stereoscopeFile.TypeDirectory)},
			expectedPattern: "**/*.jar",
		},
		{
			name:            "path with basename: **/lib/dpkg/status",
			pattern:         "**/lib/dpkg/status",
			expectedSQL:     "SELECT real_path FROM files WHERE basename = ? AND file_type != ?",
			expectedArgs:    []any{"status", int(stereoscopeFile.TypeDirectory)},
			expectedPattern: "**/lib/dpkg/status",
		},
		{
			name:            "complex glob: **/node_modules/**/package.json",
			pattern:         "**/node_modules/**/package.json",
			expectedSQL:     "SELECT real_path FROM files WHERE basename = ? AND file_type != ?",
			expectedArgs:    []any{"package.json", int(stereoscopeFile.TypeDirectory)},
			expectedPattern: "**/node_modules/**/package.json",
		},
		{
			name:            "pure wildcard: **/*",
			pattern:         "**/*",
			expectedSQL:     "SELECT real_path FROM files WHERE file_type != ?",
			expectedArgs:    []any{int(stereoscopeFile.TypeDirectory)},
			expectedPattern: "**/*",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gq := globToQuery(tt.pattern)
			assert.Equal(t, tt.expectedSQL, gq.sql)
			assert.Equal(t, tt.expectedArgs, gq.args)
			assert.Equal(t, tt.expectedPattern, gq.pattern)
		})
	}
}

func Test_SQLiteIndexer_PopulatesDatabase(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	dbPath := t.TempDir() + "/test.db"
	db, err := createSQLiteDB(dbPath)
	require.NoError(t, err)
	defer db.Close()

	err = indexDirectoryToSQLite(db, root, root, nil)
	require.NoError(t, err)

	err = createSQLiteIndexes(db)
	require.NoError(t, err)

	// Check that files were indexed
	var count int
	err = db.QueryRow("SELECT COUNT(*) FROM files WHERE file_type = ?", int(stereoscopeFile.TypeRegular)).Scan(&count)
	require.NoError(t, err)
	assert.True(t, count > 0, "should have indexed regular files, got %d", count)

	// Check that file.txt exists by basename
	var realPath string
	err = db.QueryRow("SELECT real_path FROM files WHERE basename = ?", "file.txt").Scan(&realPath)
	require.NoError(t, err)
	assert.Equal(t, "path/to/the/file.txt", realPath)

	// Check symlinks are in access_paths
	var accessCount int
	err = db.QueryRow("SELECT COUNT(*) FROM access_paths").Scan(&accessCount)
	require.NoError(t, err)
	assert.True(t, accessCount > 0, "should have access paths for symlinks")
}

func Test_SQLiteIndexer_Exclusions(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	dbPath := t.TempDir() + "/test.db"
	db, err := createSQLiteDB(dbPath)
	require.NoError(t, err)
	defer db.Close()

	err = indexDirectoryToSQLite(db, root, root, []string{"**/outside.txt"})
	require.NoError(t, err)

	// outside.txt should be excluded
	var count int
	err = db.QueryRow("SELECT COUNT(*) FROM files WHERE basename = ?", "outside.txt").Scan(&count)
	require.NoError(t, err)
	assert.Equal(t, 0, count, "excluded file should not be in database")

	// file.txt should still be present
	err = db.QueryRow("SELECT COUNT(*) FROM files WHERE basename = ?", "file.txt").Scan(&count)
	require.NoError(t, err)
	assert.True(t, count > 0, "non-excluded files should be present")
}

func Test_SQLiteDirectory_FilesByPath(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	resolver, err := NewSQLiteDirectory(root, root)
	require.NoError(t, err)
	defer resolver.Close()

	locs, err := resolver.FilesByPath("path/to/the/file.txt")
	require.NoError(t, err)
	require.Len(t, locs, 1)
	assert.Equal(t, "path/to/the/file.txt", locs[0].RealPath)
}

func Test_SQLiteDirectory_FilesByGlob(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	resolver, err := NewSQLiteDirectory(root, root)
	require.NoError(t, err)
	defer resolver.Close()

	t.Run("basename glob", func(t *testing.T) {
		locs, err := resolver.FilesByGlob("**/file.txt")
		require.NoError(t, err)
		require.True(t, len(locs) > 0, "should find file.txt")
		found := false
		for _, l := range locs {
			if l.RealPath == "path/to/the/file.txt" {
				found = true
			}
		}
		assert.True(t, found, "should find path/to/the/file.txt")
	})

	t.Run("extension glob", func(t *testing.T) {
		locs, err := resolver.FilesByGlob("**/*.txt")
		require.NoError(t, err)
		assert.True(t, len(locs) >= 2, "should find multiple .txt files")
	})
}

func Test_SQLiteDirectory_FilesByMIMEType(t *testing.T) {
	tmp := t.TempDir()

	require.NoError(t, os.WriteFile(filepath.Join(tmp, "readme.txt"), []byte("hello"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "run.sh"), []byte("#!/bin/sh"), 0755))
	require.NoError(t, os.MkdirAll(filepath.Join(tmp, "bin"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "bin", "tool"), []byte{0x7f, 'E', 'L', 'F'}, 0755))

	resolver, err := NewSQLiteDirectory(tmp, tmp)
	require.NoError(t, err)
	defer resolver.Close()

	locs, err := resolver.FilesByMIMEType("application/x-executable")
	require.NoError(t, err)

	paths := make([]string, 0, len(locs))
	for _, l := range locs {
		paths = append(paths, l.RealPath)
	}
	assert.Contains(t, paths, "run.sh")
	assert.Contains(t, paths, "bin/tool")
	assert.NotContains(t, paths, "readme.txt")
}

func Test_SQLiteDirectory_HasPath(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	resolver, err := NewSQLiteDirectory(root, root)
	require.NoError(t, err)
	defer resolver.Close()

	assert.True(t, resolver.HasPath("path/to/the/file.txt"))
	assert.False(t, resolver.HasPath("nonexistent/file.txt"))
}

func Test_SQLiteDirectory_FileMetadataByLocation(t *testing.T) {
	tmp := t.TempDir()
	content := []byte("hello world")
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "test.txt"), content, 0644))

	resolver, err := NewSQLiteDirectory(tmp, tmp)
	require.NoError(t, err)
	defer resolver.Close()

	locs, err := resolver.FilesByPath("test.txt")
	require.NoError(t, err)
	require.Len(t, locs, 1)

	metadata, err := resolver.FileMetadataByLocation(locs[0])
	require.NoError(t, err)
	assert.Equal(t, int64(len(content)), metadata.Size())
	assert.False(t, metadata.IsDir())
}

func Test_SQLiteDirectory_AllLocations(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	resolver, err := NewSQLiteDirectory(root, root)
	require.NoError(t, err)
	defer resolver.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var paths []string
	for loc := range resolver.AllLocations(ctx) {
		paths = append(paths, loc.RealPath)
	}
	assert.True(t, len(paths) > 0, "should return locations")
}

func Test_SQLiteDirectory_RelativeFileByPath(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	resolver, err := NewSQLiteDirectory(root, root)
	require.NoError(t, err)
	defer resolver.Close()

	loc := resolver.RelativeFileByPath(file.Location{}, "path/to/the/file.txt")
	require.NotNil(t, loc)
	assert.Equal(t, "path/to/the/file.txt", loc.RealPath)
}
