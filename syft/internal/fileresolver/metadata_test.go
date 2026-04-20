package fileresolver

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/stereoscope/pkg/file"
)

func TestFileMetadataFromPath(t *testing.T) {

	tests := []struct {
		path             string
		expectedType     file.Type
		expectedMIMEType string
	}{
		{
			path:             "testdata/symlinks-simple/readme",
			expectedType:     file.TypeRegular,
			expectedMIMEType: "text/plain",
		},
		{
			path:             "testdata/symlinks-simple/link_to_new_readme",
			expectedType:     file.TypeSymLink,
			expectedMIMEType: "",
		},
		{
			path:             "testdata/symlinks-simple/link_to_link_to_new_readme",
			expectedType:     file.TypeSymLink,
			expectedMIMEType: "",
		},
		{
			path:             "testdata/symlinks-simple",
			expectedType:     file.TypeDirectory,
			expectedMIMEType: "",
		},
	}
	for _, test := range tests {
		t.Run(test.path, func(t *testing.T) {
			info, err := os.Lstat(test.path)
			require.NoError(t, err)

			actual := NewMetadataFromPath(test.path, info)
			assert.Equal(t, test.expectedMIMEType, actual.MIMEType, "unexpected MIME type for %s", test.path)
			assert.Equal(t, test.expectedType, actual.Type, "unexpected type for %s", test.path)
		})
	}
}

func TestNewMetadataFromPathSkipMIME_noMIMERead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hello.txt")
	require.NoError(t, os.WriteFile(path, []byte("hello"), 0o644))

	info, err := os.Stat(path)
	require.NoError(t, err)

	md := NewMetadataFromPathSkipMIME(path, info)
	require.Equal(t, path, md.Path)
	require.Equal(t, "", md.MIMEType, "skip variant must not read file content")
}
