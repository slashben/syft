package fileresolver

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDetectExecutableMIMEType(t *testing.T) {
	dir := t.TempDir()

	elf := filepath.Join(dir, "elf")
	require.NoError(t, os.WriteFile(elf, []byte{0x7f, 'E', 'L', 'F', 0, 0}, 0o755))

	pe := filepath.Join(dir, "pe.exe")
	require.NoError(t, os.WriteFile(pe, []byte{'M', 'Z', 0, 0}, 0o755))

	macho := filepath.Join(dir, "macho")
	require.NoError(t, os.WriteFile(macho, []byte{0xfe, 0xed, 0xfa, 0xce}, 0o755))

	txt := filepath.Join(dir, "hello.txt")
	require.NoError(t, os.WriteFile(txt, []byte("hello"), 0o644))

	require.Equal(t, "application/x-elf", DetectExecutableMIMEType(elf))
	require.Equal(t, "application/vnd.microsoft.portable-executable", DetectExecutableMIMEType(pe))
	require.Equal(t, "application/x-mach-binary", DetectExecutableMIMEType(macho))
	require.Equal(t, "", DetectExecutableMIMEType(txt))
}

func TestIsExecutableMIMEType(t *testing.T) {
	require.True(t, IsExecutableMIMEType("application/x-elf"))
	require.True(t, IsExecutableMIMEType("application/x-executable"))
	require.True(t, IsExecutableMIMEType("application/vnd.microsoft.portable-executable"))
	require.True(t, IsExecutableMIMEType("application/x-mach-binary"))
	require.False(t, IsExecutableMIMEType("text/plain"))
}
