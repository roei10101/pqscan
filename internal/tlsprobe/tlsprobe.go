// Package tlsprobe connects to a live TLS endpoint and reports what a
// configuration file cannot show: whether the deployed server (or the load
// balancer in front of it) accepts a post-quantum hybrid key exchange, and
// which certificates it presents.
package tlsprobe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/roei10101/pqscan/internal/finding"
	"github.com/roei10101/pqscan/internal/keys"
)

// hybridGroups are the post-quantum hybrid key exchanges offered in the
// second handshake.
var hybridGroups = []tls.CurveID{tls.X25519MLKEM768}

// Probe inspects the TLS endpoint at addr (host:port). It makes two
// handshakes: one with Go's default settings to read the version and the
// certificate chain, and one offering only hybrid groups, which succeeds
// only if the server accepts ML-KEM. Findings are reported against addr.
//
// Certificates are not verified: the probe inventories what is deployed,
// and an untrusted or expired chain is still worth classifying.
func Probe(ctx context.Context, addr string, timeout time.Duration) ([]finding.Finding, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%s: want host:port: %w", addr, err)
	}

	base := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, //nolint:gosec // inventory, not trust: see the doc comment
		MinVersion:         tls.VersionTLS10,
	}
	state, err := handshake(ctx, addr, base, timeout)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", addr, err)
	}

	var out []finding.Finding
	if state.Version != tls.VersionTLS13 {
		out = append(out, finding.New(finding.RuleTLSClassicalGroups, tls.VersionName(state.Version),
			fmt.Sprintf("endpoint negotiates %s, which has no post-quantum key exchange", tls.VersionName(state.Version))))
	} else {
		hybrid := base.Clone()
		hybrid.MinVersion = tls.VersionTLS13
		hybrid.CurvePreferences = hybridGroups
		_, herr := handshake(ctx, addr, hybrid, timeout)
		var netErr net.Error
		switch {
		case herr == nil:
		case errors.As(herr, &netErr) && netErr.Timeout(), ctx.Err() != nil:
			return nil, fmt.Errorf("%s: %w", addr, herr)
		default:
			out = append(out, finding.New(finding.RuleTLSClassicalGroups, "TLS 1.3",
				"endpoint does not accept the X25519MLKEM768 hybrid key exchange"))
		}
	}

	for i, cert := range state.PeerCertificates {
		for _, f := range keys.InspectCertificate(cert) {
			if i > 0 {
				f.Message = fmt.Sprintf("chain[%d]: %s", i, f.Message)
			}
			out = append(out, f)
		}
	}
	for i := range out {
		out[i].File, out[i].Line, out[i].Column = addr, 1, 1
	}
	return out, nil
}

func handshake(ctx context.Context, addr string, cfg *tls.Config, timeout time.Duration) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := tls.Dialer{Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	state := conn.(*tls.Conn).ConnectionState()
	// The handshake is all we need; a failed close changes nothing.
	_ = conn.Close()
	return state, nil
}
