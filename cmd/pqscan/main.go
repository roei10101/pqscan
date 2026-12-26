// Command pqscan finds quantum-vulnerable and weak cryptography in source
// code, TLS and SSH configuration, certificates and keys, and recommends NIST
// post-quantum replacements.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/roei10101/pqscan/internal/baseline"
	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/report"
	"github.com/roei10101/pqscan/internal/scan"
	"github.com/roei10101/pqscan/internal/sshprobe"
	"github.com/roei10101/pqscan/internal/tlsprobe"
	"github.com/roei10101/pqscan/internal/walk"
)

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
       pqscan [flags] [-tls host:port ...] [-ssh host[:port] ...] [path ...]

Scans source code, TLS and SSH configuration files, certificates and keys
for quantum-vulnerable and weak cryptography. Paths default to the current
directory, unless -tls or -ssh is given without paths: then only the
endpoints are probed.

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
		format      = fs.String("format", "text", "output format: "+report.Formats())
		output      = fs.String("o", "", "write the report to `file` instead of stdout")
		failOn      = fs.String("fail-on", "none", "exit 1 if any finding is at or above `severity` (info, low, medium, high, critical, none)")
		minSeverity = fs.String("min-severity", "info", "omit findings below `severity`")
		maxSize     = fs.Int64("max-file-size", 2<<20, "skip files larger than `bytes` (0 for no limit)")
		listRules   = fs.Bool("list-rules", false, "print the rule catalog and exit")
		showVersion = fs.Bool("version", false, "print the version and exit")
		baseFile    = fs.String("baseline", "", "leave out findings that the JSON report in `file` already lists")
		timeout     = fs.Duration("timeout", 10*time.Second, "per-connection `timeout` for -tls and -ssh")
		exclude     listFlag
		tlsAddrs    listFlag
		sshAddrs    listFlag
	)
	fs.Var(&exclude, "exclude", "skip files or directories matching `glob` (repeatable, comma-separated)")
	fs.Var(&tlsAddrs, "tls", "probe the live TLS endpoint at `host:port` (repeatable, comma-separated)")
	fs.Var(&sshAddrs, "ssh", "probe the live SSH server at `host[:port]` (repeatable, comma-separated)")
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
	outFormat, err := report.ParseFormat(*format)
	if err != nil {
		return fail(stderr, "-format: %v", err)
	}
	if *timeout <= 0 {
		return fail(stderr, "-timeout: must be positive, got %s", *timeout)
	}

	// Read the baseline before scanning: a wrong file should fail at once,
	// and -o may be about to replace it.
	known, err := readBaseline(*baseFile)
	if err != nil {
		return fail(stderr, "-baseline: %v", err)
	}

	var res scan.Result
	roots := fs.Args()
	if len(roots) == 0 && len(tlsAddrs)+len(sshAddrs) == 0 {
		roots = []string{"."}
	}
	if len(roots) > 0 {
		if res, err = scan.Run(roots, scan.Options{
			Walk:        walk.Options{Exclude: exclude, MaxFileSize: *maxSize},
			MinSeverity: minSev,
		}); err != nil {
			return fail(stderr, "%v", err)
		}
	}
	for _, group := range []struct {
		flag  string
		addrs []string
		probe func(context.Context, string, time.Duration) ([]finding.Finding, error)
	}{
		{"-tls", tlsAddrs, tlsprobe.Probe},
		{"-ssh", sshAddrs, sshprobe.Probe},
	} {
		for _, addr := range group.addrs {
			found, err := group.probe(context.Background(), addr, *timeout)
			if err != nil {
				return fail(stderr, "%s %v", group.flag, err)
			}
			for _, f := range found {
				if f.Severity >= minSev {
					res.Findings = append(res.Findings, f)
				}
			}
			res.EndpointsProbed++
		}
	}

	res.Findings, res.Baselined = known.Filter(res.Findings)

	if err := writeReport(*output, stdout, outFormat, res); err != nil {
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

// readBaseline loads the report at path. Without a path the baseline is empty
// and filters nothing.
func readBaseline(path string) (baseline.Baseline, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := baseline.Read(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return b, nil
}

func writeReport(path string, stdout io.Writer, format report.Format, res scan.Result) (err error) {
	meta := report.Meta{Version: version, Time: time.Now()}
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
