package fileresolver

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/bmatcuk/doublestar/v4"

	stereoscopeFile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/filetree"
	"github.com/anchore/syft/syft/file"
)

var ErrSkipPath = errors.New("skip path")

var _ file.Resolver = (*Directory)(nil)

// Directory implements path and content access for the directory data source.
type Directory struct {
	FiletreeResolver
	path    string
	indexer *directoryIndexer
}

func NewFromDirectory(root, base string, pathFilters ...PathIndexVisitor) (*Directory, error) {
	resolver, err := newFromDirectoryWithoutIndex(root, base, pathFilters...)
	if err != nil {
		return nil, err
	}

	return resolver, resolver.buildIndex()
}

func newFromDirectoryWithoutIndex(root, base string, pathFilters ...PathIndexVisitor) (*Directory, error) {
	chroot, err := NewChrootContextFromCWD(root, base)
	if err != nil {
		return nil, fmt.Errorf("unable to interpret chroot context: %w", err)
	}

	cleanRoot := chroot.Root()
	cleanBase := chroot.Base()

	return &Directory{
		path: cleanRoot,
		FiletreeResolver: FiletreeResolver{
			Chroot: *chroot,
			Tree:   filetree.New(),
			Index:  filetree.NewIndex(),
			Opener: nativeOSFileOpener,
		},
		indexer: newDirectoryIndexer(cleanRoot, cleanBase, pathFilters...),
	}, nil
}

func (r *Directory) buildIndex() error {
	if r.indexer == nil {
		return fmt.Errorf("no directory indexer configured")
	}
	tree, index, err := r.indexer.build()
	if err != nil {
		return err
	}

	r.Tree = tree
	r.Index = index
	r.SearchContext = filetree.NewSearchContext(tree, index)

	return nil
}

// Stringer to represent a directory path data source
func (r *Directory) String() string {
	return fmt.Sprintf("dir:%s", r.path)
}

// FilesByMIMEType serves executable MIME types from the indexer's pre-built
// executables slice. Non-executable MIME types return an empty result — no
// enabled cataloger in node-agent's syft usage queries non-executable MIME
// types, and avoiding that scan is the key memory optimization.
func (r *Directory) FilesByMIMEType(types ...string) ([]file.Location, error) {
	if r.indexer == nil {
		return nil, nil
	}

	want := make(map[string]struct{}, len(types))
	anyExec := false
	for _, t := range types {
		want[t] = struct{}{}
		if IsExecutableMIMEType(t) {
			anyExec = true
		}
	}
	if !anyExec {
		return []file.Location{}, nil
	}

	_, genericExec := want["application/x-executable"]

	out := make([]file.Location, 0)
	for _, e := range r.indexer.executables {
		if _, ok := want[e.mimeType]; !ok && !genericExec {
			continue
		}
		loc, ok := r.locationFromNativePath(e.path)
		if !ok {
			continue
		}
		out = append(out, loc)
	}
	return out, nil
}

// locationFromNativePath resolves a native filesystem path to a file.Location
// whose Reference is the one stored in the stereoscope Index. Using the
// Searcher (with symlink resolution) ensures the Reference matches what
// FileContentsByLocation will later look up in the Index, and that the
// RealPath/AccessPath pair reflects symlink semantics consistently with the
// baseline FiletreeResolver.FilesByGlob behaviour.
func (r *Directory) locationFromNativePath(nativePath string) (file.Location, bool) {
	refVia, err := r.SearchContext.SearchByPath(nativePath, filetree.FollowBasenameLinks)
	if err != nil || !refVia.HasReference() {
		return file.Location{}, false
	}
	requestPath := string(refVia.RequestPath)
	if requestPath == "" {
		requestPath = nativePath
	}
	return file.NewVirtualLocationFromDirectory(
		r.responsePath(string(refVia.RealPath)),
		r.responsePath(requestPath),
		*refVia.Reference,
	), true
}

// FilesByGlob routes known pattern shapes to fast paths backed by the slim
// index before falling back to the stereoscope tree search. Prevents
// pathological N-walk regressions from catalogers that issue thousands of
// distinct glob patterns per scan.
func (r *Directory) FilesByGlob(patterns ...string) ([]file.Location, error) {
	if r.indexer == nil {
		return r.FiletreeResolver.FilesByGlob(patterns...)
	}

	// seenNative deduplicates by native access path.
	seenNative := make(map[string]struct{})
	// seenFileID deduplicates resolved locations by underlying file reference,
	// matching the deduplication behaviour of FiletreeResolver.FilesByGlob.
	seenFileID := stereoscopeFile.NewFileReferenceSet()

	var out []file.Location

	// addNative handles a candidate native path from the fast-path index. Regular
	// files are appended directly (no tree lookup needed). Symlinks are queued
	// for a subsequent FilesByPath call so they get correct symlink resolution.
	addNative := func(nativePath string) {
		if _, ok := seenNative[nativePath]; ok {
			return
		}
		seenNative[nativePath] = struct{}{}

		loc, ok := r.locationFromNativePath(nativePath)
		if !ok {
			return
		}
		ref := loc.Reference()
		if seenFileID.Contains(ref) {
			return
		}
		seenFileID.Add(ref)
		out = append(out, loc)
	}

	for _, pattern := range patterns {
		if base, ok := ExtractSimpleBasename(pattern); ok {
			r.globByBasename(base, addNative)
			continue
		}
		if handled := r.globByBasenameSuffix(pattern, addNative); handled {
			continue
		}

		// Fallback: delegate to the embedded stereoscope-backed resolver.
		locs, err := r.FiletreeResolver.FilesByGlob(pattern)
		if err != nil {
			return nil, err
		}
		for _, loc := range locs {
			ref := loc.Reference()
			if seenFileID.Contains(ref) {
				continue
			}
			seenFileID.Add(ref)
			out = append(out, loc)
		}
	}
	return out, nil
}

// globByBasenameSuffix handles `**/literal/.../file` patterns where the final
// segment is a literal filename. It looks up the basename in the slim index
// and filters candidates whose native path ends with the literal suffix. This
// is correct regardless of where `**` matches in the tree (unlike a fixed-
// prefix scoped directory walk, which wrongly assumes `lib/dpkg` lives at the
// filesystem root when the actual path is `/var/lib/dpkg`). Returns true when
// the pattern shape matched and the caller should skip the fallback.
func (r *Directory) globByBasenameSuffix(pattern string, collect func(string)) bool {
	if !strings.HasPrefix(pattern, "**/") {
		return false
	}
	rest := pattern[3:]
	lastSlash := strings.LastIndex(rest, "/")
	if lastSlash < 0 {
		return false
	}
	dirPart := rest[:lastSlash]
	filePart := rest[lastSlash+1:]

	// Both the directory path and the file name must be literal — any wildcard
	// forces us to the general tree search.
	if strings.ContainsAny(dirPart, "*?[{") || strings.ContainsAny(filePart, "*?[{") {
		return false
	}

	suffix := "/" + dirPart + "/" + filePart
	for _, p := range r.indexer.basenames[filePart] {
		if strings.HasSuffix(p, suffix) || p == suffix[1:] {
			collect(p)
		}
	}
	return true
}

func (r *Directory) globByBasename(basenamePattern string, collect func(string)) {
	hasWildcard := strings.ContainsAny(basenamePattern, "*?[{")
	if !hasWildcard {
		for _, p := range r.indexer.basenames[basenamePattern] {
			collect(p)
		}
		return
	}
	// Sort matched basenames to produce deterministic ordering. This matters
	// when multiple symlinks share the same target Reference: the first name
	// iterated wins the access-path slot, and callers rely on stable output.
	var matchedBases []string
	for base := range r.indexer.basenames {
		matched, err := doublestar.Match(basenamePattern, base)
		if err != nil || !matched {
			continue
		}
		matchedBases = append(matchedBases, base)
	}
	sort.Strings(matchedBases)
	for _, base := range matchedBases {
		for _, p := range r.indexer.basenames[base] {
			collect(p)
		}
	}
}

