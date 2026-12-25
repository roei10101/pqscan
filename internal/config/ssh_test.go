package config

import "testing"

func TestMatchSSH(t *testing.T) {
	d := Detector{}
	for path, want := range map[string]bool{
		"etc/ssh/sshd_config":                  true,
		"ssh_config":                           true,
		"etc/ssh/sshd_config.d/10-harden.conf": true,
		"home/dev/.ssh/config":                 true,
		".ssh/known_hosts":                     false,
		"etc/ssh/sshd_config.d/README":         false,
		"app/config":                           false,
	} {
		if got := d.Match(path); got != want {
			t.Errorf("Match(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestSSHKex(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{"classical list", "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n",
			"1:PQC014:curve25519-sha256, ecdh-sha2-nistp256\n"},
		{"ML-KEM hybrid", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n", ""},
		{"sntrup hybrid", "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n", ""},
		{"append keeps the defaults", "KexAlgorithms +diffie-hellman-group14-sha1\n",
			"1:PQC011:diffie-hellman-group14-sha1\n"},
		{"prepend keeps the defaults", "KexAlgorithms ^curve25519-sha256\n", ""},
		{"remove some", "KexAlgorithms -diffie-hellman-group1-sha1,mlkem768*\n", ""},
		{"remove every hybrid", "KexAlgorithms -sntrup761*,mlkem768*\n", "1:PQC014:-sntrup761*, mlkem768*\n"},
		{"1024-bit group", "KexAlgorithms diffie-hellman-group1-sha1\n",
			"1:PQC014:diffie-hellman-group1-sha1\n1:PQC010:diffie-hellman-group1-sha1\n1:PQC011:diffie-hellman-group1-sha1\n"},
		{"any case, equals sign, quotes", "Host old\n  kexalgorithms = \"curve25519-sha256\" # legacy\n",
			"2:PQC014:curve25519-sha256\n"},
		{"comment", "#KexAlgorithms curve25519-sha256\n", ""},
		{"value on no line", "KexAlgorithms\nPort 22\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) { check(t, "sshd_config", tc.src, tc.want) })
	}
}

func TestSSHCiphersMACsAndSignatures(t *testing.T) {
	check(t, "etc/ssh/ssh_config", `Host *
    Ciphers aes256-gcm@openssh.com,3des-cbc,arcfour256
    MACs hmac-sha2-256-etm@openssh.com,hmac-sha1,hmac-md5-96
    HostKeyAlgorithms +ssh-rsa,ssh-dss
    PubkeyAcceptedKeyTypes +ssh-rsa-cert-v01@openssh.com
    PubkeyAcceptedAlgorithms rsa-sha2-512,ssh-ed25519
Host strict
    ciphers -3des-cbc
    MACs -hmac-sha1*
    CASignatureAlgorithms -ssh-rsa
`, `2:PQC012:3des-cbc, arcfour256
3:PQC011:hmac-sha1, hmac-md5-96
4:PQC007:ssh-dss
4:PQC011:ssh-rsa
5:PQC011:ssh-rsa-cert-v01@openssh.com
`)
}
