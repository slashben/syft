//go:build !windows
// +build !windows

package fileresolver

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
