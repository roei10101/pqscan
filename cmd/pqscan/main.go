// Command pqscan finds quantum-vulnerable and weak cryptography in source
// code, TLS configuration, certificates and keys, and recommends NIST
// post-quantum replacements.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/report"
	"github.com/roei10101/pqscan/internal/scan"
	"github.com/roei10101/pqscan/internal/walk"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// Exit codes.
const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// listFlag collects a repeatable, comma-separated flag.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

const usage = `Usage: pqscan [flags] [path ...]

Scans source code, TLS configuration files, certificates and keys for
quantum-vulnerable and weak cryptography. Paths default to the current
directory.

Exit status: 0 when no finding reaches -fail-on, 1 when one does, 2 on error.

Flags:
`

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqscan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		_, _ = fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	var (
		format      = fs.String("format", "text", "output format: text, json or sarif")
		output      = fs.String("o", "", "write the report to `file` instead of stdout")
		failOn      = fs.String("fail-on", "none", "exit 1 if any finding is at or above `severity` (info, low, medium, high, critical, none)")
		minSeverity = fs.String("min-severity", "info", "omit findings below `severity`")
		maxSize     = fs.Int64("max-file-size", 2<<20, "skip files larger than `bytes` (0 for no limit)")
		listRules   = fs.Bool("list-rules", false, "print the rule catalog and exit")
		showVersion = fs.Bool("version", false, "print the version and exit")
		exclude     listFlag
	)
	fs.Var(&exclude, "exclude", "skip files or directories matching `glob` (repeatable, comma-separated)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}

	if *showVersion {
		if _, err := fmt.Fprintln(stdout, "pqscan", version); err != nil {
			return exitError
		}
		return exitOK
	}
	if *listRules {
		if err := printRules(stdout); err != nil {
			return fail(stderr, "%v", err)
		}
		return exitOK
	}

	minSev, err := finding.ParseSeverity(*minSeverity)
	if err != nil {
		return fail(stderr, "-min-severity: %v", err)
	}
	failSev, gate := finding.Severity(0), false
	if !strings.EqualFold(*failOn, "none") {
		if failSev, err = finding.ParseSeverity(*failOn); err != nil {
			return fail(stderr, "-fail-on: %v", err)
		}
		gate = true
	}
	switch f := report.Format(*format); f {
	case report.FormatText, report.FormatJSON, report.FormatSARIF:
	default:
		return fail(stderr, "-format: unknown format %q (want text, json or sarif)", f)
	}

	roots := fs.Args()
	if len(roots) == 0 {
		roots = []string{"."}
	}
	res, err := scan.Run(roots, scan.Options{
		Walk:        walk.Options{Exclude: exclude, MaxFileSize: *maxSize},
		MinSeverity: minSev,
	})
	if err != nil {
		return fail(stderr, "%v", err)
	}

	if err := writeReport(*output, stdout, report.Format(*format), res); err != nil {
		return fail(stderr, "%v", err)
	}
	if gate {
		for _, f := range res.Findings {
			if f.Severity >= failSev {
				return exitFindings
			}
		}
	}
	return exitOK
}

func writeReport(path string, stdout io.Writer, format report.Format, res scan.Result) (err error) {
	meta := report.Meta{Version: version}
	if path == "" {
		return report.Write(stdout, format, res, meta)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() {
		// A failed close can mean the report was not fully written.
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	return report.Write(f, format, res, meta)
}

func printRules(w io.Writer) error {
	for _, r := range finding.Rules() {
		if _, err := fmt.Fprintf(w, "%s  %-8s  %-21s  %s\n", r.ID, r.Severity, r.Name, r.Summary); err != nil {
			return err
		}
	}
	return nil
}

func fail(stderr io.Writer, format string, args ...any) int {
	_, _ = fmt.Fprintf(stderr, "pqscan: "+format+"\n", args...)
	return exitError
}
