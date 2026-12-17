package tlsprobe

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/roei10101/pqscan/internal/finding"
)

// server starts a local TLS server (httptest's RSA-2048 certificate) with
// the given key-exchange groups and maximum version.
func server(t *testing.T, groups []tls.CurveID, maxVersion uint16) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{CurvePreferences: groups, MaxVersion: maxVersion}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "https://")
}

func rules(fs []finding.Finding) string {
	var ids []string
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	return strings.Join(ids, " ")
}

func TestHybridServerOnlyReportsCertificate(t *testing.T) {
	addr := server(t, []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, 0)
	fs, err := Probe(context.Background(), addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := rules(fs); got != finding.RuleRSAKey {
		t.Fatalf("rules = %q, want only the RSA certificate key", got)
	}
	f := fs[0]
	if f.File != addr || f.Line != 1 || !strings.Contains(f.Message, "certificate") {
		t.Errorf("finding = %+v", f)
	}
}

func TestClassicalServerIsFlagged(t *testing.T) {
	addr := server(t, []tls.CurveID{tls.X25519, tls.CurveP256}, 0)
	fs, err := Probe(context.Background(), addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rules(fs), finding.RuleTLSClassicalGroups) {
		t.Fatalf("rules = %q, want %s", rules(fs), finding.RuleTLSClassicalGroups)
	}
	if !strings.Contains(fs[0].Message, "X25519MLKEM768") {
		t.Errorf("message = %q", fs[0].Message)
	}
}

func TestTLS12ServerIsFlagged(t *testing.T) {
	addr := server(t, nil, tls.VersionTLS12)
	fs, err := Probe(context.Background(), addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) == 0 || fs[0].RuleID != finding.RuleTLSClassicalGroups || !strings.Contains(fs[0].Message, "TLS 1.2") {
		t.Fatalf("findings = %+v", fs)
	}
}

func TestProbeErrors(t *testing.T) {
	if _, err := Probe(context.Background(), "no-port", time.Second); err == nil {
		t.Error("missing port: want error")
	}

	// A listener that accepts and never speaks TLS must time out.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	start := time.Now()
	if _, err := Probe(context.Background(), ln.Addr().String(), 200*time.Millisecond); err == nil {
		t.Error("silent server: want error")
	}
	if time.Since(start) > 3*time.Second {
		t.Error("timeout was not honoured")
	}
}
