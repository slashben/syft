package fileresolver

import "os"

var executableMIMETypes = map[string]struct{}{
	"application/x-executable":                      {},
	"application/x-elf":                             {},
	"application/x-sharedlib":                       {},
	"application/vnd.microsoft.portable-executable": {},
	"application/x-mach-binary":                     {},
}

// IsExecutableMIMEType reports whether t is a MIME type the slim resolver's
// executables fast-path can answer.
func IsExecutableMIMEType(t string) bool {
	_, ok := executableMIMETypes[t]
	return ok
}

// DetectExecutableMIMEType opens path and returns the executable MIME type
// determined from the first 4 bytes, or "" if the file is not a recognized
// executable.
func DetectExecutableMIMEType(path string) string {
	f, err := os.Open(path) //nolint:gosec
	if err != nil {
		return ""
	}
	defer f.Close()

	var magic [4]byte
	n, err := f.Read(magic[:])
	if err != nil || n < 2 {
		return ""
	}

	if n >= 4 && magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F' {
		return "application/x-elf"
	}
	if magic[0] == 'M' && magic[1] == 'Z' {
		return "application/vnd.microsoft.portable-executable"
	}
	if n >= 4 {
		switch {
		case magic[0] == 0xfe && magic[1] == 0xed && magic[2] == 0xfa && magic[3] == 0xce,
			magic[0] == 0xfe && magic[1] == 0xed && magic[2] == 0xfa && magic[3] == 0xcf,
			magic[0] == 0xcf && magic[1] == 0xfa && magic[2] == 0xed && magic[3] == 0xfe,
			magic[0] == 0xce && magic[1] == 0xfa && magic[2] == 0xed && magic[3] == 0xfe:
			return "application/x-mach-binary"
		}
	}
	return ""
}
