package source

import (
	"regexp"
	"strings"

	"github.com/roei10101/pqscan/internal/config"
	"github.com/roei10101/pqscan/internal/finding"
)

// Covers direct use of the OpenSSL API from C and C++, which is how most
// TLS stacks, embedded services and language bindings reach crypto.

// cArg returns the literal integer in the n-th (0-based) argument of a call's
// argument list, or 0 when it is missing or not a literal.
func cArg(args string, n int) int {
	parts := strings.Split(args, ",")
	if n >= len(parts) {
		return 0
	}
	return literalInt(parts[n])
}

// opensslKeyType maps an OpenSSL key type, as an EVP_PKEY_* constant suffix
// or a provider algorithm name, to a rule. It returns ok=false for types
// that are not quantum-vulnerable, such as ML-KEM.
func opensslKeyType(name string) (id, algo string, ok bool) {
	switch strings.ToUpper(strings.ReplaceAll(name, "_", "-")) {
	case "RSA", "RSA-PSS":
		return finding.RuleRSAKey, "RSA", true
	case "EC", "SM2":
		return finding.RuleECKey, "EC", true
	case "X25519", "X448":
		return finding.RuleECDH, "ECDH " + strings.ToUpper(name), true
	case "ED25519", "ED448":
		return finding.RuleEdDSA, "Ed" + name[2:], true
	case "DH", "DHX":
		return finding.RuleFFDH, "DH", true
	case "DSA":
		return finding.RuleDSA, "DSA", true
	}
	return "", "", false
}

func opensslKeyRule(pattern string) rule {
	return rule{
		re: regexp.MustCompile(pattern),
		build: func(m []string) []finding.Finding {
			id, algo, ok := opensslKeyType(m[1])
			if !ok {
				return nil
			}
			return []finding.Finding{finding.New(id, algo, algo+" key context ("+m[1]+")")}
		},
	}
}

func init() {
	register(C, []string{".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"},
		rule{
			// RSA_generate_key_ex(rsa, bits, e, cb) and the deprecated
			// RSA_generate_key(bits, e, cb, arg).
			re: regexp.MustCompile(`\bRSA_generate_key(_ex)?\(([^)]*)\)`),
			build: func(m []string) []finding.Finding {
				pos := 0
				if m[1] != "" {
					pos = 1
				}
				return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", cArg(m[2], pos), "RSA key generation")}
			},
		},
		rule{
			// OpenSSL 3 one-shot helper: EVP_RSA_gen(bits).
			re: regexp.MustCompile(`\bEVP_RSA_gen\(([^)]*)\)`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", cArg(m[1], 0), "RSA key generation")}
			},
		},
		rule{
			// The key type is already reported where the EVP_PKEY_CTX is
			// created, so the size setter only adds a finding when the
			// modulus is too small.
			re: regexp.MustCompile(`\bEVP_PKEY_CTX_set_(rsa_keygen|dh_paramgen_prime)_bits\(([^)]*)\)`),
			build: func(m []string) []finding.Finding {
				bits := cArg(m[2], 1)
				if bits == 0 || bits >= minModulus {
					return nil
				}
				if m[1] == "rsa_keygen" {
					return []finding.Finding{modulusFinding(finding.RuleRSAKey, "RSA", bits, "RSA key generation")}
				}
				return []finding.Finding{modulusFinding(finding.RuleFFDH, "DH", bits, "finite-field Diffie-Hellman parameters")}
			},
		},
		rule{
			// DH_generate_parameters_ex(dh, prime_len, generator, cb).
			re: regexp.MustCompile(`\bDH_generate_parameters_ex\(([^)]*)\)`),
			build: func(m []string) []finding.Finding {
				return []finding.Finding{modulusFinding(finding.RuleFFDH, "DH", cArg(m[1], 1), "finite-field Diffie-Hellman parameters")}
			},
		},
		opensslKeyRule(`\bEVP_PKEY_CTX_new_id\(\s*EVP_PKEY_(RSA_PSS|RSA|EC|SM2|X25519|X448|ED25519|ED448|DHX|DH|DSA)\b`),
		opensslKeyRule(`\bEVP_PKEY_CTX_new_from_name\([^,]*,\s*"([\w-]+)"`),
		opensslKeyRule(`\bEVP_PKEY_Q_keygen\([^,]*,[^,]*,\s*"([\w-]+)"`),
		rule{
			// SSL_CTX_set1_groups_list(ctx, "X25519:P-256") and the older
			// *_curves_list spelling take the same list as the OpenSSL
			// Groups directive, so they are judged by the same check.
			re: regexp.MustCompile(`\b(SSL(?:_CTX)?_set1_(?:groups|curves)_list)\(\s*[^,]+,\s*"([^"]*)"`),
			build: func(m []string) []finding.Finding {
				return config.CheckGroups(m[1], m[2])
			},
		},
		rule{
			// SSL_CTX_set_cipher_list sets TLS 1.2 and earlier suites.
			re: regexp.MustCompile(`\b(SSL(?:_CTX)?_set_cipher_list)\(\s*[^,]+,\s*"([^"]*)"`),
			build: func(m []string) []finding.Finding {
				return config.CheckCiphers(m[1], m[2])
			},
		},
		rule{
			// EVP_md5() etc. The trailing \( keeps wrappers such as
			// EVP_md5_wrapper out, and \b keeps my_EVP_md5 out.
			re: regexp.MustCompile(`\bEVP_(md5|md5_sha1|sha1|des_\w+|rc4\w*)\(`),
			build: func(m []string) []finding.Finding {
				name := strings.ToLower(m[1])
				switch {
				case name == "sha1":
					return []finding.Finding{weakHash("sha1")}
				case strings.HasPrefix(name, "md5"):
					return []finding.Finding{weakHash("md5")}
				case strings.HasPrefix(name, "des_ede"):
					return []finding.Finding{weakCipher("des3")}
				case strings.HasPrefix(name, "rc4"):
					return []finding.Finding{weakCipher("rc4")}
				}
				return []finding.Finding{weakCipher("des")}
			},
		},
		simple(`\bEC_KEY_new_by_curve_name\(`, finding.RuleECKey, "EC", "elliptic-curve key (legacy EC_KEY API)"),
		simple(`\bRSA_public_encrypt\(`, finding.RuleRSAKeyTransport, "RSA", "RSA encryption"),
		simple(`\bECDSA_(?:do_)?sign\(`, finding.RuleECDSA, "ECDSA", "ECDSA signature"),
	)
}
