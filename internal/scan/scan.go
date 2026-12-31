// Package scan runs every detector over a set of files and collects the
// findings.
package scan

import (
	"bytes"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/roei10101/pqscan/internal/cloudformation"
	"github.com/roei10101/pqscan/internal/config"
	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/keys"
	"github.com/roei10101/pqscan/internal/kubernetes"
	"github.com/roei10101/pqscan/internal/source"
	"github.com/roei10101/pqscan/internal/terraform"
	"github.com/roei10101/pqscan/internal/textpos"
	"github.com/roei10101/pqscan/internal/walk"
)

// Detector finds issues in one kind of file.
type Detector interface {
	// Name identifies the detector in diagnostics.
	Name() string
	// Match reports whether the detector understands the file at path.
	Match(path string) bool
	// Scan returns findings for one file. display is the path to report.
	Scan(display string, content []byte) []finding.Finding
}

// BinaryDetector is implemented by detectors that also understand binary
// files, such as DER certificates. Other detectors never see a file that
// looks binary.
type BinaryDetector interface {
	Detector
	// ScansBinary reports whether binary content should be passed to Scan.
	ScansBinary() bool
}

func scansBinary(d Detector) bool {
	b, ok := d.(BinaryDetector)
	return ok && b.ScansBinary()
}

// DefaultDetectors returns the built-in detectors.
func DefaultDetectors() []Detector {
	return []Detector{source.Detector{}, config.Detector{}, terraform.Detector{}, kubernetes.Detector{}, cloudformation.Detector{}, keys.Detector{}}
}

// Options configures a scan.
type Options struct {
	Walk walk.Options
	// Detectors defaults to DefaultDetectors.
	Detectors []Detector
	// MinSeverity drops findings below this severity.
	MinSeverity finding.Severity
	// Workers is the number of files read in parallel; 0 means GOMAXPROCS.
	Workers int
}

// Result is the outcome of a scan.
type Result struct {
	Findings []finding.Finding
	// FilesScanned counts files that at least one detector inspected.
	FilesScanned int
	// EndpointsProbed counts live TLS and SSH endpoints whose findings were
	// added to this result (pqscan -tls and -ssh).
	EndpointsProbed int
	// Baselined counts findings left out because a baseline lists them
	// (pqscan -baseline).
	Baselined int
	// Warnings lists files that could not be read. They do not fail the scan.
	Warnings []string
}

// Run scans the given roots.
func Run(roots []string, opts Options) (Result, error) {
	files, err := walk.Files(roots, opts.Walk)
	if err != nil {
		return Result{}, err
	}
	detectors := opts.Detectors
	if detectors == nil {
		detectors = DefaultDetectors()
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}

	type outcome struct {
		findings []finding.Finding
		scanned  bool
		warning  string
	}
	jobs := make(chan walk.File)
	results := make(chan outcome)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				fs, scanned, err := scanFile(f, detectors, opts.MinSeverity)
				o := outcome{findings: fs, scanned: scanned}
				if err != nil {
					o.warning = fmt.Sprintf("%s: %v", f.Display, err)
				}
				results <- o
			}
		}()
	}
	go func() {
		for _, f := range files {
			jobs <- f
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	var res Result
	for o := range results {
		res.Findings = append(res.Findings, o.findings...)
		if o.scanned {
			res.FilesScanned++
		}
		if o.warning != "" {
			res.Warnings = append(res.Warnings, o.warning)
		}
	}
	sortFindings(res.Findings)
	sort.Strings(res.Warnings)
	return res, nil
}

// binarySniffLen is how much of a file is checked for NUL bytes.
const binarySniffLen = 8000

func scanFile(f walk.File, detectors []Detector, minSeverity finding.Severity) ([]finding.Finding, bool, error) {
	var matched []Detector
	for _, d := range detectors {
		if d.Match(f.Display) {
			matched = append(matched, d)
		}
	}
	if len(matched) == 0 {
		return nil, false, nil
	}
	content, err := os.ReadFile(f.Path)
	if err != nil {
		return nil, false, err
	}
	binary := bytes.IndexByte(content[:min(len(content), binarySniffLen)], 0) >= 0
	if binary {
		matched = slices.DeleteFunc(matched, func(d Detector) bool { return !scansBinary(d) })
		if len(matched) == 0 {
			return nil, false, nil
		}
	}

	var out []finding.Finding
	var idx *textpos.Index
	for _, d := range matched {
		for _, fd := range d.Scan(f.Display, content) {
			if fd.Severity < minSeverity {
				continue
			}
			// A binary file has no lines to carry an ignore comment.
			if !binary {
				if idx == nil {
					idx = textpos.New(content)
				}
				if suppressed(idx, fd) {
					continue
				}
			}
			out = append(out, fd)
		}
	}
	return out, true, nil
}

// ignoreMarker matches an inline suppression such as "pqscan:ignore" or
// "pqscan:ignore PQC002,PQC005".
var ignoreMarker = regexp.MustCompile(`pqscan:ignore\b((?:[\s,]+PQC\d{3})*)`)

// suppressed reports whether an ignore marker covers the finding's rule,
// either on the finding's own line or on a comment-only line directly above.
func suppressed(idx *textpos.Index, f finding.Finding) bool {
	for _, n := range []int{f.Line, f.Line - 1} {
		line := idx.Line(n)
		if n != f.Line && !commentOnly(line) {
			continue
		}
		m := ignoreMarker.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		ids := strings.Fields(strings.ReplaceAll(m[1], ",", " "))
		if len(ids) == 0 {
			return true
		}
		for _, id := range ids {
			if id == f.RuleID {
				return true
			}
		}
	}
	return false
}

// commentOnly reports whether a line holds nothing but a comment in one of
// the comment styles used by the supported languages and config formats.
func commentOnly(line string) bool {
	t := strings.TrimSpace(line)
	for _, p := range []string{"//", "#", "/*", "*", ";", "--"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

func sortFindings(fs []finding.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Column != b.Column {
			return a.Column < b.Column
		}
		return a.RuleID < b.RuleID
	})
}
