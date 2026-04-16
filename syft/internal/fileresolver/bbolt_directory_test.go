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

	bolt "go.etcd.io/bbolt"

	"github.com/anchore/syft/syft/file"
)

func Test_BboltIndexer_PopulatesDatabase(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := bolt.Open(dbPath, 0600, nil)
	require.NoError(t, err)
	defer db.Close()

	err = indexDirectoryToBbolt(db, root, root, nil)
	require.NoError(t, err)

	db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("files"))
		require.NotNil(t, b)
		v := b.Get([]byte("path/to/the/file.txt"))
		assert.NotNil(t, v, "file.txt should be in files bucket")
		return nil
	})

	db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("basename_idx"))
		require.NotNil(t, b)
		v := b.Get([]byte("file.txt"))
		assert.NotNil(t, v, "file.txt should be in basename_idx")
		assert.Contains(t, string(v), "path/to/the/file.txt")
		return nil
	})

	db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("access_paths"))
		require.NotNil(t, b)
		count := 0
		b.ForEach(func(k, v []byte) error { count++; return nil })
		assert.True(t, count > 0, "should have access paths for symlinks")
		return nil
	})
}

func Test_BboltGlob_ParsePattern(t *testing.T) {
	tests := []struct {
		name     string
		pattern  string
		expected globLookup
	}{
		{
			name:     "simple basename: **/go.sum",
			pattern:  "**/go.sum",
			expected: globLookup{lookupType: lookupBasename, key: "go.sum", pattern: "**/go.sum"},
		},
		{
			name:     "extension: **/*.jar",
			pattern:  "**/*.jar",
			expected: globLookup{lookupType: lookupExtension, key: ".jar", pattern: "**/*.jar"},
		},
		{
			name:     "path with basename: **/lib/dpkg/status",
			pattern:  "**/lib/dpkg/status",
			expected: globLookup{lookupType: lookupBasename, key: "status", pattern: "**/lib/dpkg/status"},
		},
		{
			name:     "pure wildcard: **/*",
			pattern:  "**/*",
			expected: globLookup{lookupType: lookupFullScan, pattern: "**/*"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseGlobPattern(tt.pattern)
			assert.Equal(t, tt.expected.lookupType, result.lookupType)
			assert.Equal(t, tt.expected.key, result.key)
			assert.Equal(t, tt.expected.pattern, result.pattern)
		})
	}
}

func Test_BboltDirectory_FilesByPath(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	resolver, err := NewBboltDirectory(root, root)
	require.NoError(t, err)
	defer resolver.Close()

	locs, err := resolver.FilesByPath("path/to/the/file.txt")
	require.NoError(t, err)
	require.Len(t, locs, 1)
	assert.Equal(t, "path/to/the/file.txt", locs[0].RealPath)
}

func Test_BboltDirectory_FilesByGlob(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	resolver, err := NewBboltDirectory(root, root)
	require.NoError(t, err)
	defer resolver.Close()

	t.Run("basename glob", func(t *testing.T) {
		locs, err := resolver.FilesByGlob("**/file.txt")
		require.NoError(t, err)
		assert.True(t, len(locs) > 0)
		found := false
		for _, l := range locs {
			if l.RealPath == "path/to/the/file.txt" {
				found = true
			}
		}
		assert.True(t, found)
	})

	t.Run("extension glob", func(t *testing.T) {
		locs, err := resolver.FilesByGlob("**/*.txt")
		require.NoError(t, err)
		assert.True(t, len(locs) >= 2)
	})
}

func Test_BboltDirectory_FilesByMIMEType(t *testing.T) {
	tmp := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "readme.txt"), []byte("hello"), 0644))
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "run.sh"), []byte("#!/bin/sh"), 0755))
	require.NoError(t, os.MkdirAll(filepath.Join(tmp, "bin"), 0755))
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "bin", "tool"), []byte{0x7f, 'E', 'L', 'F'}, 0755))

	resolver, err := NewBboltDirectory(tmp, tmp)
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

func Test_BboltDirectory_HasPath(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	resolver, err := NewBboltDirectory(root, root)
	require.NoError(t, err)
	defer resolver.Close()

	assert.True(t, resolver.HasPath("path/to/the/file.txt"))
	assert.False(t, resolver.HasPath("nonexistent/file.txt"))
}

func Test_BboltDirectory_FileMetadataByLocation(t *testing.T) {
	tmp := t.TempDir()
	content := []byte("hello world")
	require.NoError(t, os.WriteFile(filepath.Join(tmp, "test.txt"), content, 0644))

	resolver, err := NewBboltDirectory(tmp, tmp)
	require.NoError(t, err)
	defer resolver.Close()

	locs, err := resolver.FilesByPath("test.txt")
	require.NoError(t, err)
	require.Len(t, locs, 1)

	metadata, err := resolver.FileMetadataByLocation(locs[0])
	require.NoError(t, err)
	assert.Equal(t, int64(len(content)), metadata.Size())
}

func Test_BboltDirectory_AllLocations(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	resolver, err := NewBboltDirectory(root, root)
	require.NoError(t, err)
	defer resolver.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var paths []string
	for loc := range resolver.AllLocations(ctx) {
		paths = append(paths, loc.RealPath)
	}
	assert.True(t, len(paths) > 0)
}

func Test_BboltDirectory_RelativeFileByPath(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	resolver, err := NewBboltDirectory(root, root)
	require.NoError(t, err)
	defer resolver.Close()

	loc := resolver.RelativeFileByPath(file.Location{}, "path/to/the/file.txt")
	require.NotNil(t, loc)
	assert.Equal(t, "path/to/the/file.txt", loc.RealPath)
}

func Test_BboltIndexer_Exclusions(t *testing.T) {
	testDir, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(testDir, "testdata", "req-resp")

	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := bolt.Open(dbPath, 0600, nil)
	require.NoError(t, err)
	defer db.Close()

	err = indexDirectoryToBbolt(db, root, root, []string{"**/outside.txt"})
	require.NoError(t, err)

	db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("files"))
		v := b.Get([]byte("somewhere/outside.txt"))
		assert.Nil(t, v, "excluded file should not be in database")
		v = b.Get([]byte("path/to/the/file.txt"))
		assert.NotNil(t, v, "non-excluded file should be present")
		return nil
	})
}
