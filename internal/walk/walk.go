// Package walk discovers the files a scan should read.
package walk

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// DefaultSkipDirs are directory names that hold dependencies, build output
// or VCS metadata rather than first-party code.
var DefaultSkipDirs = []string{
	".git", ".hg", ".svn",
	"node_modules", "vendor", "third_party",
	".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
	"dist", "build", "target", "out", ".gradle", ".idea", ".terraform",
}

// Options controls file discovery.
type Options struct {
	// Exclude holds glob patterns (path.Match syntax). A pattern matches a
	// file or directory if it matches either the base name or the path
	// relative to the scan root. Matching directories are not descended into.
	Exclude []string
	// SkipDirs replaces DefaultSkipDirs when non-nil.
	SkipDirs []string
	// MaxFileSize skips files larger than this many bytes. Zero means no limit.
	MaxFileSize int64
}

// File is one file selected for scanning.
type File struct {
	// Path is the filesystem path used to open the file.
	Path string
	// Display is the path shown in reports: relative to the scan root when the
	// root is a directory, always with forward slashes.
	Display string
	Size    int64
}

// Files walks each root and returns the selected files sorted by display
// path. Symbolic links are not followed, which keeps a scan inside the tree
// it was pointed at.
func Files(roots []string, opts Options) ([]File, error) {
	skip := opts.SkipDirs
	if skip == nil {
		skip = DefaultSkipDirs
	}
	skipSet := make(map[string]bool, len(skip))
	for _, d := range skip {
		skipSet[d] = true
	}
	for _, p := range opts.Exclude {
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("invalid exclude pattern %q: %w", p, err)
		}
	}

	var files []File
	seen := map[string]bool{}
	add := func(f File) {
		if !seen[f.Path] {
			seen[f.Path] = true
			files = append(files, f)
		}
	}

	for _, root := range roots {
		info, err := os.Lstat(root)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			if info.Mode().IsRegular() && !tooLarge(info.Size(), opts.MaxFileSize) {
				add(File{Path: root, Display: filepath.ToSlash(filepath.Clean(root)), Size: info.Size()})
			}
			continue
		}
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrPermission) {
					if d != nil && d.IsDir() {
						return fs.SkipDir
					}
					return nil
				}
				return err
			}
			rel, relErr := filepath.Rel(root, p)
			if relErr != nil {
				return relErr
			}
			rel = filepath.ToSlash(rel)
			if d.IsDir() {
				if p != root && (skipSet[d.Name()] || excluded(opts.Exclude, rel, d.Name())) {
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || excluded(opts.Exclude, rel, d.Name()) {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				// The file vanished between listing and stat; skip it.
				return nil
			}
			if tooLarge(info.Size(), opts.MaxFileSize) {
				return nil
			}
			add(File{Path: p, Display: rel, Size: info.Size()})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	sort.Slice(files, func(i, j int) bool { return files[i].Display < files[j].Display })
	return files, nil
}

func tooLarge(size, limit int64) bool {
	return limit > 0 && size > limit
}

func excluded(patterns []string, rel, base string) bool {
	for _, p := range patterns {
		p = strings.TrimSuffix(p, "/")
		if ok, _ := path.Match(p, base); ok {
			return true
		}
		if ok, _ := path.Match(p, rel); ok {
			return true
		}
	}
	return false
}
