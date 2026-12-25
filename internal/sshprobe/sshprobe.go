// Package sshprobe reads the algorithms a live SSH server offers. Both
// sides send them in the clear before any key exchange (RFC 4253, section
// 7.1), so the probe needs neither credentials nor an SSH implementation.
package sshprobe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/roei10101/pqscan/internal/config"
	"github.com/roei10101/pqscan/internal/finding"
)

const (
	defaultPort = "22"
	// msgKexInit is the message number of SSH_MSG_KEXINIT.
	msgKexInit = 20
	// maxBannerLines bounds the text a server may send before its version.
	maxBannerLines = 50
	// maxLine is the longest line accepted there. The RFC limits the
	// version line to 255 bytes and leaves the others open.
	maxLine = 1024
	// maxPacket is the packet size every implementation must support.
	maxPacket = 35000
)

// offer is what a server lists in its KEXINIT message.
type offer struct {
	kex, hostKeys, ciphers, macs []string
}

// Probe reports the classical-only key exchange and the weak algorithms
// offered by the SSH server at addr, which is host:port or just a host for
// port 22. Findings are reported against host:port. It disconnects before
// the key exchange, so the server's host keys are not seen.
func Probe(ctx context.Context, addr string, timeout time.Duration) ([]finding.Finding, error) {
	addr = withPort(addr)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", addr, err)
	}
	defer func() { _ = conn.Close() }()
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("%s: %w", addr, err)
		}
	}
	o, err := readOffer(conn)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", addr, err)
	}

	const who = "endpoint"
	out := config.CheckSSHKex(who, strings.Join(o.kex, ","))
	out = append(out, config.CheckSSHSignatures(who, strings.Join(o.hostKeys, ","))...)
	out = append(out, config.CheckSSHCiphers(who, strings.Join(o.ciphers, ","))...)
	out = append(out, config.CheckSSHMACs(who, strings.Join(o.macs, ","))...)
	for i := range out {
		out[i].File, out[i].Line, out[i].Column = addr, 1, 1
	}
	return out, nil
}

// withPort adds the SSH port to an address that has none.
func withPort(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), defaultPort)
}

// readOffer exchanges version lines and reads the server's KEXINIT.
func readOffer(rw io.ReadWriter) (offer, error) {
	if _, err := io.WriteString(rw, "SSH-2.0-pqscan\r\n"); err != nil {
		return offer{}, err
	}
	r := bufio.NewReaderSize(rw, maxLine)
	if err := readVersion(r); err != nil {
		return offer{}, err
	}
	payload, err := readPacket(r)
	if err != nil {
		return offer{}, fmt.Errorf("read key exchange offer: %w", err)
	}
	return parseKexInit(payload)
}

// readVersion skips the lines a server may send first and checks that it
// speaks SSH 2. "1.99" is a server that also supports SSH 1.
func readVersion(r *bufio.Reader) error {
	for range maxBannerLines {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return fmt.Errorf("not an SSH server: read version: %w", err)
		}
		version, ok := strings.CutPrefix(string(line), "SSH-")
		if !ok {
			continue
		}
		if strings.HasPrefix(version, "2.0-") || strings.HasPrefix(version, "1.99-") {
			return nil
		}
		return fmt.Errorf("unsupported protocol version %q", strings.TrimSpace(string(line)))
	}
	return errors.New("not an SSH server: no version line")
}

// readPacket reads one unencrypted binary packet and returns its payload.
func readPacket(r io.Reader) ([]byte, error) {
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	length, padding := binary.BigEndian.Uint32(header[:4]), uint32(header[4])
	if length > maxPacket || length < padding+1 {
		return nil, fmt.Errorf("invalid packet length %d", length)
	}
	body := make([]byte, length-1)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	return body[:length-1-padding], nil
}

// parseKexInit decodes the name lists of a KEXINIT payload. Lists for the
// two directions of traffic are merged.
func parseKexInit(p []byte) (offer, error) {
	const cookie = 16
	if len(p) < 1+cookie || p[0] != msgKexInit {
		return offer{}, errors.New("server did not start with a key exchange offer")
	}
	p = p[1+cookie:]
	var lists [6][]string
	for i := range lists {
		if len(p) < 4 {
			return offer{}, errors.New("truncated key exchange offer")
		}
		n := uint64(binary.BigEndian.Uint32(p))
		p = p[4:]
		if n > uint64(len(p)) {
			return offer{}, errors.New("truncated key exchange offer")
		}
		if n > 0 {
			lists[i] = strings.Split(string(p[:n]), ",")
		}
		p = p[n:]
	}
	return offer{
		kex:      slices.DeleteFunc(lists[0], isExtension),
		hostKeys: lists[1],
		ciphers:  union(lists[2], lists[3]),
		macs:     union(lists[4], lists[5]),
	}, nil
}

// isExtension reports whether a name in the key exchange list only signals
// support for a protocol extension.
func isExtension(name string) bool {
	return strings.HasPrefix(name, "ext-info-") || strings.HasPrefix(name, "kex-strict-")
}

func union(a, b []string) []string {
	for _, name := range b {
		if !slices.Contains(a, name) {
			a = append(a, name)
		}
	}
	return a
}
