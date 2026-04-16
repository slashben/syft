package fileresolver

import (
	"path"
	"strings"
)

type lookupType int

const (
	lookupBasename  lookupType = iota // key = basename, lookup in basename_idx bucket
	lookupExtension                   // key = extension, lookup in extension_idx bucket
	lookupFullScan                    // iterate all files, filter with doublestar
)

type globLookup struct {
	lookupType lookupType
	key        string // basename or extension to look up
	pattern    string // original pattern for post-filtering with doublestar
}

// parseGlobPattern analyzes a glob pattern and determines the optimal lookup strategy.
func parseGlobPattern(pattern string) globLookup {
	_, base := path.Split(pattern)

	// literal basename (no wildcards) → basename index
	if !strings.ContainsAny(base, "*?[") && base != "" {
		return globLookup{lookupType: lookupBasename, key: base, pattern: pattern}
	}

	// *.ext pattern → extension index
	if strings.HasPrefix(base, "*.") && !strings.ContainsAny(base[2:], "*?[") {
		return globLookup{lookupType: lookupExtension, key: base[1:], pattern: pattern}
	}

	// fallback — full scan
	return globLookup{lookupType: lookupFullScan, pattern: pattern}
}
