package profiler

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MemSample holds one point-in-time memory measurement.
type MemSample struct {
	Timestamp   time.Duration // elapsed since monitor start
	HeapAlloc   uint64        // bytes allocated and still in use
	HeapInuse   uint64        // bytes in in-use spans
	Sys         uint64        // bytes obtained from OS
	TotalAlloc  uint64        // cumulative bytes allocated
	NumGC       uint32        // number of completed GC cycles
	VmRSS       uint64        // resident set size from /proc/self/status (bytes)
}

// Monitor samples memory metrics at a fixed interval in a background goroutine.
type Monitor struct {
	interval time.Duration
	start    time.Time
	mu       sync.Mutex
	samples  []MemSample
	peak     MemSample
	stopCh   chan struct{}
	done     chan struct{}

	// PeakCallback is called (from the monitor goroutine) whenever a new
	// HeapInuse high-water mark is observed. The caller can use this to
	// trigger a pprof snapshot.
	PeakCallback func(sample MemSample)
}

// NewMonitor creates a monitor that samples every interval.
func NewMonitor(interval time.Duration) *Monitor {
	return &Monitor{
		interval: interval,
		stopCh:   make(chan struct{}),
		done:     make(chan struct{}),
	}
}

// Start begins background sampling. Call Stop() to end.
func (m *Monitor) Start() {
	m.start = time.Now()
	go func() {
		defer close(m.done)
		ticker := time.NewTicker(m.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				m.sample()
			case <-m.stopCh:
				m.sample() // final sample
				return
			}
		}
	}()
}

// Stop ends background sampling and waits for the goroutine to finish.
func (m *Monitor) Stop() {
	close(m.stopCh)
	<-m.done
}

// Samples returns a copy of all collected samples.
func (m *Monitor) Samples() []MemSample {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]MemSample, len(m.samples))
	copy(out, m.samples)
	return out
}

// Peak returns the sample with the highest HeapInuse.
func (m *Monitor) Peak() MemSample {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.peak
}

func (m *Monitor) sample() {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	s := MemSample{
		Timestamp:  time.Since(m.start),
		HeapAlloc:  ms.HeapAlloc,
		HeapInuse:  ms.HeapInuse,
		Sys:        ms.Sys,
		TotalAlloc: ms.TotalAlloc,
		NumGC:      ms.NumGC,
		VmRSS:      readVmRSS(),
	}

	m.mu.Lock()
	m.samples = append(m.samples, s)
	newPeak := s.HeapInuse > m.peak.HeapInuse
	if newPeak {
		m.peak = s
	}
	cb := m.PeakCallback
	m.mu.Unlock()

	if newPeak && cb != nil {
		cb(s)
	}
}

// readVmRSS reads VmRSS from /proc/self/status. Returns 0 on error.
func readVmRSS() uint64 {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				kb, err := strconv.ParseUint(fields[1], 10, 64)
				if err != nil {
					return 0
				}
				return kb * 1024 // convert kB to bytes
			}
		}
	}
	return 0
}

// FormatMB converts bytes to megabytes string.
func FormatMB(b uint64) string {
	return fmt.Sprintf("%.1f", float64(b)/(1024*1024))
}
