package fileresolver

import "testing"

func TestExtractSimpleBasename(t *testing.T) {
	cases := []struct {
		pattern string
		out     string
		ok      bool
	}{
		{"**/libssl.so.1.1", "libssl.so.1.1", true},
		{"**/python*", "python*", true},
		{"**/foo/bar", "", false},
		{"foo/bar", "", false},
	}
	for _, c := range cases {
		got, ok := ExtractSimpleBasename(c.pattern)
		if got != c.out || ok != c.ok {
			t.Fatalf("ExtractSimpleBasename(%q)=%q,%v; want %q,%v", c.pattern, got, ok, c.out, c.ok)
		}
	}
}
