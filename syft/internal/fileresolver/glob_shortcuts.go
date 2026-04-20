package fileresolver

import "strings"

// ExtractSimpleBasename detects patterns of the form "**/basename" where the
// basename part may contain wildcards but no path separators. Returns the
// basename and true when the pattern matches this shape.
func ExtractSimpleBasename(pattern string) (string, bool) {
	if !strings.HasPrefix(pattern, "**/") {
		return "", false
	}
	rest := pattern[3:]
	if strings.Contains(rest, "/") {
		return "", false
	}
	return rest, true
}
