package sshprobe

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// kexInit builds an unencrypted KEXINIT packet with the given lists, in
// protocol order: key exchange, host keys, then ciphers and MACs for each
// direction.
func kexInit(lists ...string) string {
	payload := append([]byte{msgKexInit}, make([]byte, 16)...)
	for _, l := range lists {
		payload = binary.BigEndian.AppendUint32(payload, uint32(len(l)))
		payload = append(payload, l...)
	}
	const padding = 4
	packet := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding))
	packet = append(packet, padding)
	packet = append(packet, payload...)
	return string(append(packet, make([]byte, padding)...))
}

// serve answers one connection with reply after the client's version line.
func serve(t *testing.T, reply string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		if _, err := io.ReadFull(conn, make([]byte, len("SSH-2.0-pqscan\r\n"))); err != nil {
			return
		}
		_, _ = io.WriteString(conn, reply)
		_, _ = io.Copy(io.Discard, conn) // wait for the client to leave
	}()
	return ln.Addr().String()
}

func probe(t *testing.T, reply string) (string, error) {
	t.Helper()
	addr := serve(t, reply)
	fs, err := Probe(context.Background(), addr, 5*time.Second)
	var b strings.Builder
	for _, f := range fs {
		if f.File != addr || f.Line != 1 {
			t.Errorf("finding at %s, want %s:1:1", f.Location(), addr)
		}
		b.WriteString(f.RuleID + ":" + f.Algorithm + "\n")
	}
	return b.String(), err
}

func TestProbe(t *testing.T) {
	const (
		version = "SSH-2.0-test\r\n"
		aes     = "aes256-gcm@openssh.com"
		sha2    = "hmac-sha2-256"
	)
	for _, tc := range []struct{ name, reply, want string }{
		{"hybrid", version + kexInit("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", aes, aes, sha2, sha2), ""},
		{"classical, extension names left out",
			version + kexInit("curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com", "ssh-ed25519", aes, aes, sha2, sha2),
			"PQC014:curve25519-sha256\n"},
		{"weak in one direction only, after a banner",
			"Welcome\r\n\r\n" + version + kexInit("sntrup761x25519-sha512@openssh.com", "ssh-rsa", aes, aes+",3des-cbc", sha2, "hmac-sha1"),
			"PQC011:ssh-rsa\nPQC012:3des-cbc\nPQC011:hmac-sha1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := probe(t, tc.reply)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}

func TestProbeErrors(t *testing.T) {
	const version = "SSH-2.0-test\r\n"
	cut := kexInit("curve25519-sha256")
	for _, tc := range []struct{ name, reply, want string }{
		{"another protocol", strings.Repeat("220 mail.example.com ESMTP\r\n", maxBannerLines), "not an SSH server"},
		{"endless line", strings.Repeat("x", 2*maxLine), "not an SSH server"},
		{"SSH 1", "SSH-1.5-old\r\n", "unsupported protocol version"},
		{"oversized packet", version + "\xff\xff\xff\xff\x04", "invalid packet length"},
		{"padding longer than the packet", version + "\x00\x00\x00\x04\x04", "invalid packet length"},
		{"another message", version + "\x00\x00\x00\x03\x01\x02\x00", "did not start with"},
		{"missing lists", version + cut, "truncated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := probe(t, tc.reply)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestProbeTimesOut(t *testing.T) {
	addr := serve(t, "")
	start := time.Now()
	if _, err := Probe(context.Background(), addr, 100*time.Millisecond); err == nil {
		t.Error("want an error from a silent server")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestWithPort(t *testing.T) {
	for in, want := range map[string]string{
		"host":           "host:22",
		"host:2222":      "host:2222",
		"2001:db8::1":    "[2001:db8::1]:22",
		"[2001:db8::1]":  "[2001:db8::1]:22",
		"[::1]:2222":     "[::1]:2222",
		"192.0.2.1:2200": "192.0.2.1:2200",
	} {
		if got := withPort(in); got != want {
			t.Errorf("withPort(%q) = %q, want %q", in, got, want)
		}
	}
}
