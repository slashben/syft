//go:build !windows
// +build !windows

package fileresolver

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_isUnallowableFileType(t *testing.T) {
	tests := []struct {
		name     string
		info     os.FileInfo
		expected error
	}{
		{
			name: "regular file",
			info: testFileInfo{
				mode: 0,
			},
		},
		{
			name: "dir",
			info: testFileInfo{
				mode: os.ModeDir,
			},
		},
		{
			name: "symlink",
			info: testFileInfo{
				mode: os.ModeSymlink,
			},
		},
		{
			name: "socket",
			info: testFileInfo{
				mode: os.ModeSocket,
			},
			expected: ErrSkipPath,
		},
		{
			name: "named pipe",
			info: testFileInfo{
				mode: os.ModeNamedPipe,
			},
			expected: ErrSkipPath,
		},
		{
			name: "char device",
			info: testFileInfo{
				mode: os.ModeCharDevice,
			},
			expected: ErrSkipPath,
		},
		{
			name: "block device",
			info: testFileInfo{
				mode: os.ModeDevice,
			},
			expected: ErrSkipPath,
		},
		{
			name: "irregular",
			info: testFileInfo{
				mode: os.ModeIrregular,
			},
			expected: ErrSkipPath,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, disallowByFileType("", "dont/care", test.info, nil))
		})
	}
}

func TestDirectory_FilesByMIMEType_executableFastPath(t *testing.T) {
	dir := t.TempDir()
	elf := filepath.Join(dir, "tool")
	require.NoError(t, os.WriteFile(elf, []byte{0x7f, 'E', 'L', 'F', 0, 0}, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644))

	r, err := NewFromDirectory(dir, "")
	require.NoError(t, err)

	locs, err := r.FilesByMIMEType("application/x-elf")
	require.NoError(t, err)
	require.Len(t, locs, 1)
	require.Contains(t, string(locs[0].RealPath), "tool")

	none, err := r.FilesByMIMEType("text/plain")
	require.NoError(t, err)
	require.Empty(t, none, "non-executable MIME types return empty by design")
}

func TestDirectory_FilesByGlob_basenameShortcut(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "a", "b"), 0o755))
	p := filepath.Join(dir, "a", "b", "libssl.so.1.1")
	require.NoError(t, os.WriteFile(p, []byte("x"), 0o644))

	r, err := NewFromDirectory(dir, "")
	require.NoError(t, err)

	locs, err := r.FilesByGlob("**/libssl.so.1.1")
	require.NoError(t, err)
	require.Len(t, locs, 1)
}

func TestDirectory_FilesByGlob_missingDirShortCircuits(t *testing.T) {
	dir := t.TempDir()
	r, err := NewFromDirectory(dir, "")
	require.NoError(t, err)

	locs, err := r.FilesByGlob("**/go/pkg/mod/example.com/foo@v1/*")
	require.NoError(t, err)
	require.Empty(t, locs, "missing directory must return empty without walking")
}

func TestDirectory_FilesByGlob_scopedReadDir(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "x", "y")
	require.NoError(t, os.MkdirAll(sub, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "hit.txt"), []byte("h"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "miss.md"), []byte("m"), 0o644))

	r, err := NewFromDirectory(dir, "")
	require.NoError(t, err)

	locs, err := r.FilesByGlob("**/x/y/*.txt")
	require.NoError(t, err)
	require.Len(t, locs, 1)
	require.Contains(t, string(locs[0].RealPath), "hit.txt")
}
