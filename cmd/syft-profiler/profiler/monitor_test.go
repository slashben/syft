package profiler

import (
	"testing"
	"time"
)

func TestMonitor_CollectsSamples(t *testing.T) {
	m := NewMonitor(10 * time.Millisecond)
	m.Start()
	time.Sleep(55 * time.Millisecond)
	m.Stop()

	samples := m.Samples()
	if len(samples) < 3 {
		t.Fatalf("expected at least 3 samples, got %d", len(samples))
	}

	// HeapInuse should be non-zero (we're a running Go program)
	for _, s := range samples {
		if s.HeapInuse == 0 {
			t.Error("HeapInuse should be non-zero")
		}
	}
}

func TestMonitor_PeakCallback(t *testing.T) {
	m := NewMonitor(10 * time.Millisecond)
	called := false
	m.PeakCallback = func(s MemSample) {
		called = true
	}
	m.Start()
	time.Sleep(25 * time.Millisecond)
	m.Stop()

	if !called {
		t.Error("PeakCallback should have been called at least once")
	}
}
