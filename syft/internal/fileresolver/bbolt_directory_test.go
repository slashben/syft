//go:build !windows
// +build !windows

package fileresolver

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	bolt "go.etcd.io/bbolt"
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
