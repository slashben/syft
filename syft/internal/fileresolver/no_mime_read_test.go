package fileresolver

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// After the switch to skip-MIME indexing, building the index must not classify
// a non-executable regular file as an executable (which it would if the
// indexer read the file and got a MIME type back for it).
func TestDirectoryIndexer_skipsMIMEReadForRegularFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "notes.txt")
	require.NoError(t, os.WriteFile(p, []byte("hello"), 0o644))

	past := time.Now().Add(-time.Hour)
	require.NoError(t, os.Chtimes(p, past, past))

	before, err := os.Stat(p)
	require.NoError(t, err)

	idx := newDirectoryIndexer(dir, "")
	_, _, err = idx.build()
	require.NoError(t, err)

	after, err := os.Stat(p)
	require.NoError(t, err)

	require.Equal(t, before.ModTime(), after.ModTime())
	for _, e := range idx.executables {
		require.NotEqual(t, p, e.path, "non-executable must not be classified as executable")
	}
}
