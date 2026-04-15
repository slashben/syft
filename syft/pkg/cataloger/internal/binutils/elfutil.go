package binutils

import (
	"debug/elf"
	"io"
)

// HasSection opens ELF headers and checks if a named section exists.
// Returns false for non-ELF files (no error).
// Cost: ~3 KB of I/O (headers + section header table only).
func HasSection(reader io.ReaderAt, sectionName string) bool {
	f, err := elf.NewFile(reader)
	if err != nil {
		return false
	}
	defer f.Close()

	return f.Section(sectionName) != nil
}
