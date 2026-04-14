package profiler

import (
	"testing"
)

func TestListCatalogerNames(t *testing.T) {
	names, err := ListCatalogerNames()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(names) < 10 {
		t.Fatalf("expected at least 10 catalogers, got %d: %v", len(names), names)
	}

	// Just verify we got a reasonable list — don't hardcode exact names
	// since they may vary by version
	t.Logf("Found %d catalogers: %v", len(names), names)
}
