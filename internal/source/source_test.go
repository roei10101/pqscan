package source

import (
	"fmt"
	"strings"
	"testing"

	"github.com/roei10101/pqscan/internal/finding"
)

// summary renders findings as "line:rule:algorithm" so tests read as a list
// of expectations.
func summary(fs []finding.Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = fmt.Sprintf("%d:%s:%s", f.Line, f.RuleID, f.Algorithm)
	}
	return out
}

func assertFindings(t *testing.T, file, src string, want ...string) {
	t.Helper()
	got := summary(Detector{}.Scan(file, []byte(src)))
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s findings:\n got: %q\nwant: %q", file, got, want)
	}
}

func TestMatch(t *testing.T) {
	d := Detector{}
	for path, want := range map[string]bool{
		"main.go": true, "pkg/Tls.GO": true, "app.PY": true, "Svc.java": true,
		"build.gradle.kts": true, "web/app.tsx": true, "lib.mjs": true,
		"ssl/t1_lib.c": true, "include/tls.h": true, "src/Session.CPP": true, "core.hpp": true,
		"src/handshake.rs": true, "Crypto/Signer.CS": true,
		"lib/token.rb": true, "tasks/certs.rake": true, "src/Token.php": true, "views/login.phtml": true,
		"Sources/App/Keys.swift": true, "nginx.conf": false, "README.md": false, "Makefile": false,
	} {
		if got := d.Match(path); got != want {
			t.Errorf("Match(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestGo(t *testing.T) {
	src := `package main

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	dyn, _ := rsa.GenerateKey(rand.Reader, bits)
	ct, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, msg, nil)
	sig, _ := rsa.SignPSS(rand.Reader, k, crypto.SHA256, digest, nil)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub, priv, _ := ed25519.GenerateKey(nil)
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	p, _ := ecdh.P384().GenerateKey(rand.Reader)
	h := md5.Sum(data)
	s := sha1.New()
	c, _ := des.NewTripleDESCipher(key)
	r, _ := rc4.NewCipher(key)
	cfg := &tls.Config{
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256},
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
	}
	pq := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
	safe := sha256.Sum256(data)
}
`
	assertFindings(t, "main.go", src,
		"4:PQC008:RSA-2048",
		"5:PQC010:RSA-1024",
		"6:PQC008:RSA",
		"7:PQC001:RSA",
		"8:PQC004:RSA",
		"9:PQC005:ECDSA",
		"10:PQC006:Ed25519",
		"11:PQC002:ECDH X25519",
		"12:PQC002:ECDH P384",
		"13:PQC011:MD5",
		"14:PQC011:SHA-1",
		"15:PQC012:3DES",
		"16:PQC012:RC4",
		"18:PQC001:TLS RSA key exchange",
		"19:PQC013:TLS classical groups",
	)
}

func TestScanFillsLocation(t *testing.T) {
	fs := Detector{}.Scan("pkg/x.go", []byte("package x\n\n\tvar h = md5.New()\n"))
	if len(fs) != 1 {
		t.Fatalf("got %d findings", len(fs))
	}
	f := fs[0]
	if f.File != "pkg/x.go" || f.Line != 3 || f.Column != 10 || f.Snippet != "var h = md5.New()" {
		t.Errorf("unexpected location %+v", f)
	}
}

func TestCleanFileHasNoFindings(t *testing.T) {
	src := "package x\n\nimport \"crypto/mlkem\"\n\nfunc f() { k, _ := mlkem.GenerateKey768(); _ = k }\n"
	assertFindings(t, "x.go", src)
}

func TestPython(t *testing.T) {
	src := `from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding, dh
import hashlib

key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
old = rsa.generate_private_key(65537, 1024)
k2 = RSA.generate(2048)
ct = pub.encrypt(msg, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
sig = key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())
shared = priv.exchange(ec.ECDH(), peer)
eck = ec.generate_private_key(ec.SECP384R1())
xk = X25519PrivateKey.generate()
ed = Ed25519PrivateKey.generate()
params = dh.generate_parameters(generator=2, key_size=2048)
d = hashlib.md5(data).hexdigest()
etag = hashlib.md5(body, usedforsecurity=False).hexdigest()
h = hashlib.new("sha1")
c = Cipher(algorithms.TripleDES(key), modes.CBC(iv))
a = ARC4.new(key)
fine = hashlib.sha256(data)
`
	assertFindings(t, "crypto_utils.py", src,
		"4:PQC008:RSA-3072",
		"5:PQC010:RSA-1024",
		"6:PQC008:RSA-2048",
		"7:PQC001:RSA-OAEP",
		"8:PQC004:RSA-PSS",
		"9:PQC002:ECDH",
		"10:PQC009:EC",
		"11:PQC002:ECDH X25519",
		"12:PQC006:Ed25519",
		"13:PQC003:DH-2048",
		"14:PQC011:MD5",
		"16:PQC011:SHA-1",
		"17:PQC012:3DES",
		"18:PQC012:RC4",
	)
}

func TestJVM(t *testing.T) {
	src := `class Crypto {
    void run() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        KeyAgreement xdh = KeyAgreement.getInstance("X25519");
        KeyAgreement dh = KeyAgreement.getInstance("DiffieHellman");
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        Cipher legacy = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        Signature s = Signature.getInstance("SHA256withECDSA");
        Signature old = Signature.getInstance("SHA1withRSA");
        Signature ed = Signature.getInstance("Ed25519");
        MessageDigest md = MessageDigest.getInstance("SHA");
        KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-KEM");
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
    }
}
`
	assertFindings(t, "Crypto.java", src,
		"3:PQC008:RSA",
		"4:PQC009:EC",
		"5:PQC002:ECDH",
		"6:PQC002:ECDH X25519",
		"7:PQC003:DH",
		"8:PQC001:RSA",
		"9:PQC012:3DES",
		"10:PQC005:ECDSA",
		"11:PQC004:RSA",
		"11:PQC011:SHA-1",
		"12:PQC006:Ed25519",
		"13:PQC011:SHA-1",
	)
}

func TestKotlinUsesJVMRules(t *testing.T) {
	assertFindings(t, "Keys.kt", `val kpg = KeyPairGenerator.getInstance("DSA")`, "1:PQC007:DSA")
}

func TestJavaScript(t *testing.T) {
	src := `import { generateKeyPairSync, createECDH, createHash, publicEncrypt } from "node:crypto";

const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 4096 });
const weak = generateKeyPairSync("rsa", { modulusLength: 1024 });
const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
const x = generateKeyPairSync("x25519");
const ecdh = createECDH("prime256v1");
const ct = publicEncrypt(publicKey, Buffer.from("secret"));
const etag = createHash("md5").update(body).digest("hex");
const c = createCipheriv("des-ede3-cbc", key, iv);
const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, true, ["sign"]);
const w = await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pub, data);
const ok = createHash("sha256");
`
	assertFindings(t, "keys.ts", src,
		"3:PQC008:RSA",
		"4:PQC008:RSA",
		"4:PQC010:RSA-1024",
		"5:PQC009:EC",
		"6:PQC002:ECDH X25519",
		"7:PQC002:ECDH",
		"8:PQC001:RSA",
		"9:PQC011:MD5",
		"10:PQC012:3DES",
		"11:PQC005:ECDSA",
		"12:PQC001:RSA-OAEP",
	)
}

func TestCOpenSSLKeys(t *testing.T) {
	src := `#include <openssl/evp.h>

int make_keys(void) {
    RSA_generate_key_ex(rsa, 3072, e, NULL);
    RSA_generate_key_ex(rsa, 1024, e, NULL);
    RSA *old = RSA_generate_key(bits, RSA_F4, NULL, NULL);
    EVP_PKEY *k = EVP_RSA_gen(2048);
    EVP_PKEY_CTX *rctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    EVP_PKEY_CTX_set_rsa_keygen_bits(rctx, 4096);
    EVP_PKEY_CTX_set_rsa_keygen_bits(rctx, 512);
    EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY_CTX *xctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_id(EVP_PKEY_DH, NULL);
    EVP_PKEY_CTX *nctx = EVP_PKEY_CTX_new_from_name(libctx, "ED25519", NULL);
    EVP_PKEY *dsa = EVP_PKEY_Q_keygen(libctx, NULL, "DSA");
    DH_generate_parameters_ex(dh, 1536, DH_GENERATOR_2, NULL);
    EC_KEY *eck = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EVP_PKEY_CTX *pq = EVP_PKEY_CTX_new_from_name(libctx, "ML-KEM-768", NULL);
    RSA_public_encrypt(len, in, out, rsa, RSA_PKCS1_OAEP_PADDING);
    ECDSA_do_sign(digest, 32, eck);
    return 0;
}
`
	assertFindings(t, "keys.c", src,
		"4:PQC008:RSA-3072",
		"5:PQC010:RSA-1024",
		"6:PQC008:RSA",
		"7:PQC008:RSA-2048",
		"8:PQC008:RSA",
		"10:PQC010:RSA-512",
		"11:PQC009:EC",
		"12:PQC002:ECDH X25519",
		"13:PQC003:DH",
		"14:PQC006:Ed25519",
		"15:PQC007:DSA",
		"16:PQC010:DH-1536",
		"17:PQC009:EC",
		"19:PQC001:RSA",
		"20:PQC005:ECDSA",
	)
}

func TestCOpenSSLTLSLists(t *testing.T) {
	src := `void configure(SSL_CTX *ctx, SSL *ssl) {
    SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384");
    SSL_set1_curves_list(ssl, "prime256v1");
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
    SSL_CTX_set1_groups_list(ctx, groups_from_config);
    SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA:DES-CBC3-SHA");
    SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES256-GCM-SHA384:!aNULL");
}
`
	assertFindings(t, "tls.cc", src,
		"2:PQC013:X25519:P-256:P-384",
		"3:PQC013:prime256v1",
		"6:PQC001:AES256-SHA",
		"6:PQC012:DES-CBC3-SHA",
	)
}

func TestCOpenSSLLegacyAlgorithms(t *testing.T) {
	src := `const EVP_MD *a = EVP_md5();
const EVP_MD *b = EVP_sha1();
const EVP_MD *c = EVP_md5_sha1();
const EVP_CIPHER *d = EVP_des_ede3_cbc();
const EVP_CIPHER *e = EVP_des_cbc();
const EVP_CIPHER *f = EVP_rc4();
const EVP_CIPHER *g = EVP_rc4_hmac_md5();
/* EVP_md5() is only used for the legacy cache key */
const EVP_MD *h = my_EVP_md5_wrapper();
const EVP_MD *i = EVP_md5_wrapper();
const EVP_MD *j = EVP_sha256();
const EVP_CIPHER *k = EVP_aes_256_gcm();
`
	assertFindings(t, "digest.c", src,
		"1:PQC011:MD5",
		"2:PQC011:SHA-1",
		"3:PQC011:MD5",
		"4:PQC012:3DES",
		"5:PQC012:DES",
		"6:PQC012:RC4",
		"7:PQC012:RC4",
		"8:PQC011:MD5",
	)
}

func TestRust(t *testing.T) {
	src := `use rsa::{Oaep, RsaPrivateKey, Pkcs1v15Encrypt};
use rsa::pss::BlindedSigningKey;
use p256::ecdsa::{SigningKey, Signature};
use x25519_dalek::{EphemeralSecret, PublicKey};
use ed25519_dalek::Signer;
use ring::{agreement, signature};
use openssl::{hash::MessageDigest, rsa::Rsa, symm::Cipher};

fn main() {
    let key = RsaPrivateKey::new(&mut rng, 3072).unwrap();
    let weak = RsaPrivateKey::new(&mut rng, 1024).unwrap();
    let dyn_key = RsaPrivateKey::new(&mut rng, bits).unwrap();
    let ct = pub_key.encrypt(&mut rng, Oaep::new::<Sha256>(), msg).unwrap();
    let ss = p384::ecdh::EphemeralSecret::random(&mut rng);
    let kx = agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rng)?;
    let rk = signature::RsaKeyPair::from_pkcs8(&der)?;
    let ok = Rsa::generate(2048).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let d = md5::compute(data);
    let h = Sha1::new();
    let m = MessageDigest::sha1();
    let c = Cipher::des_ede3_cbc();
    let r = Cipher::rc4();
    let fine = Sha256::new();
}
`
	assertFindings(t, "src/crypto.rs", src,
		"1:PQC001:RSA",
		"2:PQC004:RSA-PSS",
		"3:PQC005:ECDSA",
		"4:PQC002:ECDH X25519",
		"5:PQC006:Ed25519",
		"10:PQC008:RSA-3072",
		"11:PQC010:RSA-1024",
		"12:PQC008:RSA",
		"13:PQC001:RSA-OAEP",
		"14:PQC002:ECDH P-384",
		"15:PQC002:ECDH X25519",
		"16:PQC004:RSA",
		"17:PQC008:RSA-2048",
		"18:PQC009:EC",
		"19:PQC011:MD5",
		"20:PQC011:SHA-1",
		"21:PQC011:SHA-1",
		"22:PQC012:3DES",
		"23:PQC012:RC4",
	)
}

func TestRustMLKEMIsClean(t *testing.T) {
	src := "use ml_kem::{KemCore, MlKem768};\n\nfn main() { let (dk, ek) = MlKem768::generate(&mut rng); }\n"
	assertFindings(t, "kem.rs", src)
}

func TestCSharp(t *testing.T) {
	src := `using System.Security.Cryptography;

class Keys {
    void Run() {
        using var rsa = RSA.Create(3072);
        var legacy = new RSACryptoServiceProvider(1024);
        var dflt = RSA.Create();
        var ct = rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);
        var sig = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        var dsa = DSA.Create();
        var md5 = MD5.HashData(data);
        var sha1 = new SHA1Managed();
        var kdf = Rfc2898DeriveBytes.Pbkdf2(pw, salt, 100000, HashAlgorithmName.SHA1, 32);
        var des = TripleDES.Create();
        var single = DES.Create();
        var fine = SHA256.HashData(data);
        var aes = Aes.Create();
    }
}
`
	assertFindings(t, "src/Keys.cs", src,
		"5:PQC008:RSA-3072",
		"6:PQC010:RSA-1024",
		"7:PQC008:RSA",
		"8:PQC001:RSA-OAEP",
		"9:PQC004:RSA-PSS",
		"10:PQC005:ECDSA",
		"11:PQC002:ECDH P-384",
		"12:PQC007:DSA",
		"13:PQC011:MD5",
		"14:PQC011:SHA-1",
		"15:PQC011:SHA-1",
		"16:PQC012:3DES",
		"17:PQC012:DES",
	)
}

func TestCSharpMLKEMIsClean(t *testing.T) {
	src := "using System.Security.Cryptography;\n\nusing MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);\n"
	assertFindings(t, "Kem.cs", src)
}

func TestRubyKeys(t *testing.T) {
	src := `require "openssl"

key = OpenSSL::PKey::RSA.new(3072)
weak = OpenSSL::PKey::RSA.generate 1024
loaded = OpenSSL::PKey::RSA.new(File.read("app.pem"))
generic = OpenSSL::PKey.generate_key("RSA", {
  "rsa_keygen_bits" => 1024,
})
x = OpenSSL::PKey.generate_key("X25519")
ed = OpenSSL::PKey.generate_key("ED25519")
ec = OpenSSL::PKey::EC.generate("prime256v1")
other = OpenSSL::PKey::EC.new(curve)
dh = OpenSSL::PKey::DH.new(1024)
dsa = OpenSSL::PKey::DSA.new(2048)
shared = ec.dh_compute_key(peer)
sig = ec.dsa_sign_asn1(digest)
pss = key.sign_pss("SHA256", data, salt_length: :max, mgf1_hash: "SHA256")
ct = key.public_encrypt(data, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)
old = key.public_encrypt(data, OpenSSL::PKey::RSA::PKCS1_PADDING)
`
	assertFindings(t, "lib/keys.rb", src,
		"3:PQC008:RSA-3072",
		"4:PQC010:RSA-1024",
		"5:PQC008:RSA",
		"6:PQC010:RSA-1024",
		"9:PQC002:ECDH X25519",
		"10:PQC006:Ed25519",
		"11:PQC009:EC P-256",
		"12:PQC009:EC",
		"13:PQC010:DH-1024",
		"14:PQC007:DSA",
		"15:PQC002:ECDH",
		"16:PQC005:ECDSA",
		"17:PQC004:RSA-PSS",
		"18:PQC001:RSA-OAEP",
		"19:PQC001:RSA",
	)
}

func TestRubyLegacyAlgorithms(t *testing.T) {
	src := `a = Digest::MD5.hexdigest(body)
b = OpenSSL::Digest::SHA1.new
c = OpenSSL::Digest.new("sha1")
d = OpenSSL::HMAC.hexdigest("SHA1", secret, body)
e = OpenSSL::Cipher.new("des-ede3-cbc")
f = OpenSSL::Cipher.new "RC4"
g = OpenSSL::Cipher.new('DES-CBC')
`
	assertFindings(t, "legacy.rb", src,
		"1:PQC011:MD5",
		"2:PQC011:SHA-1",
		"3:PQC011:SHA-1",
		"4:PQC011:SHA-1",
		"5:PQC012:3DES",
		"6:PQC012:RC4",
		"7:PQC012:DES",
	)
}

func TestRubyModernAlgorithmsAreClean(t *testing.T) {
	src := `kem = OpenSSL::PKey.generate_key("ML-KEM-768")
h = OpenSSL::Digest.new("SHA256")
i = Digest::SHA256.hexdigest(body)
j = OpenSSL::Cipher.new("aes-256-gcm")
k = MyApp::Cipher.new("description")
`
	assertFindings(t, "modern.rb", src)
}

func TestPHPKeys(t *testing.T) {
	src := `<?php
$rsa = openssl_pkey_new(['private_key_bits' => 3072, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$config = array(
    "digest_alg" => "sha512",
    "private_key_type" => OPENSSL_KEYTYPE_RSA,
    "private_key_bits" => 1024,
);
$default = openssl_pkey_new(['private_key_bits' => 2048]);
$ec = openssl_pkey_new(['curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC]);
$x = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_X25519]);
$dh = openssl_pkey_new(['private_key_type' => \OPENSSL_KEYTYPE_DH, 'private_key_bits' => 1024]);
$dsa = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_DSA]);
openssl_public_encrypt($secret, $out, $pub, OPENSSL_PKCS1_OAEP_PADDING);
openssl_private_decrypt($in, $secret, $key);
openssl_seal($data, $sealed, $envelopeKeys, [$pub], 'aes-256-cbc', $iv);
openssl_private_encrypt($digest, $sig, $key);
$shared = openssl_dh_compute_key($peer, $key);
$pair = sodium_crypto_box_keypair();
$sig = sodium_crypto_sign_detached($message, $secretKey);
$a = RSA::createKey(1024);
$b = EC::createKey('Ed25519');
$c = EC::createKey('nistp384');
$d = EC::createKey($curve);
`
	assertFindings(t, "src/Keys.php", src,
		"2:PQC008:RSA-3072",
		"5:PQC010:RSA-1024",
		"8:PQC008:RSA-2048",
		"9:PQC009:EC P-256",
		"10:PQC002:ECDH X25519",
		"11:PQC010:DH-1024",
		"12:PQC007:DSA",
		"13:PQC001:RSA-OAEP",
		"14:PQC001:RSA",
		"15:PQC001:RSA",
		"16:PQC004:RSA",
		"17:PQC003:DH",
		"18:PQC002:ECDH X25519",
		"19:PQC006:Ed25519",
		"20:PQC010:RSA-1024",
		"21:PQC006:Ed25519",
		"22:PQC009:EC P-384",
		"23:PQC009:EC",
	)
}

func TestPHPLegacyAlgorithms(t *testing.T) {
	src := `<?php
$a = md5($body);
$b = \sha1_file($path);
$c = hash('sha1', $body);
$d = hash_hmac("md5", $body, $secret);
openssl_sign($data, $sig, $key, OPENSSL_ALGO_SHA1);
$e = openssl_encrypt($data, 'des-ede3-cbc', $key, OPENSSL_RAW_DATA, $iv);
$f = openssl_decrypt($data, "RC4", $key);
$g = mcrypt_encrypt(MCRYPT_3DES, $key, $data, MCRYPT_MODE_CBC, $iv);
`
	assertFindings(t, "legacy.php", src,
		"2:PQC011:MD5",
		"3:PQC011:SHA-1",
		"4:PQC011:SHA-1",
		"5:PQC011:MD5",
		"6:PQC011:SHA-1",
		"7:PQC012:3DES",
		"8:PQC012:RC4",
		"9:PQC012:3DES",
	)
}

func TestPHPLookalikesAreClean(t *testing.T) {
	src := `<?php
$a = hash('sha256', $body);
$b = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);
$c = $file->md5();
$d = Checksum::sha1($path);
class Hasher { function md5($x) { return $x; } }
$e = Legacy\md5($x);
$f = new Sha1();
$g = $md5($x);
$h = openssl_pkey_new(['private_key_type' => $type, 'private_key_bits' => 1024]);
$i = sodium_crypto_secretbox($message, $nonce, $key);
$j = $request->hash('md5');
// HMAC-SHA1 (digest length 20)
`
	assertFindings(t, "clean.php", src)
}

func TestSwiftCryptoKit(t *testing.T) {
	src := `import CryptoKit

let signer = P256.Signing.PrivateKey()
let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
let peer = try P384.KeyAgreement.PublicKey(x963Representation: bytes)
let ed = Curve25519.Signing.PrivateKey()
let x = Curve25519.KeyAgreement.PrivateKey()
let suite = HPKE.Ciphersuite.Curve25519_SHA256_ChachaPoly
let rsa = try _RSA.Signing.PrivateKey(keySize: .bits3072)
let wrap = try _RSA.Encryption.PublicKey(pemRepresentation: pem)
let etag = Insecure.MD5.hash(data: body)
let totp = HMAC<Insecure.SHA1>.authenticationCode(for: counter, using: key)
`
	assertFindings(t, "Sources/App/Keys.swift", src,
		"3:PQC005:ECDSA P-256",
		"4:PQC002:ECDH P-256",
		"5:PQC002:ECDH P-384",
		"6:PQC006:Ed25519",
		"7:PQC002:ECDH X25519",
		"8:PQC002:ECDH X25519",
		"9:PQC004:RSA-3072",
		"10:PQC001:RSA",
		"11:PQC011:MD5",
		"12:PQC011:SHA-1",
	)
}

func TestSwiftSecurityFramework(t *testing.T) {
	src := `import Security

let weak: [String: Any] = [
    kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
    kSecAttrKeySizeInBits as String: 1024,
]
let sizeFirst: [String: Any] = [
    String(kSecAttrKeySizeInBits): 2048,
    String(kSecAttrKeyType): kSecAttrKeyTypeRSA,
]
params[String(kSecAttrKeyType)] = kSecAttrKeyTypeRSA
let ec: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeySizeInBits: 256]
let ct = SecKeyCreateEncryptedData(pub, .rsaEncryptionOAEPSHA256AESGCM, data, &error)
let old = SecKeyCreateEncryptedData(pub, .rsaEncryptionPKCS1, data, &error)
let s1 = SecKeyCreateSignature(key, .rsaSignatureMessagePSSSHA256, data, &error)
let s2 = SecKeyCreateSignature(key, .rsaSignatureDigestPKCS1v15SHA1, data, &error)
let s3 = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, data, &error)
let z = SecKeyCopyKeyExchangeResult(key, .ecdhKeyExchangeStandard, peer, params, &error)
`
	assertFindings(t, "Keychain.swift", src,
		"4:PQC010:RSA-1024",
		"8:PQC008:RSA-2048",
		"11:PQC008:RSA",
		"12:PQC009:EC",
		"13:PQC001:RSA-OAEP",
		"14:PQC001:RSA",
		"15:PQC004:RSA-PSS",
		"16:PQC004:RSA",
		"16:PQC011:SHA-1",
		"17:PQC005:ECDSA",
		"18:PQC002:ECDH",
	)
}

func TestSwiftLegacyAlgorithms(t *testing.T) {
	src := `import CommonCrypto

CC_MD5(bytes, CC_LONG(count), &digest)
let hash = CC_SHA1
CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1), key, key.count, msg, msg.count, &mac)
CCCrypt(op, CCAlgorithm(kCCAlgorithm3DES), options, key, size, iv, data, n, out, m, &moved)
CCCrypt(op, CCAlgorithm(kCCAlgorithmDES), options, key, size, iv, data, n, out, m, &moved)
let name = "avatar".md5()
let key = try RSA(keySize: 1024)
`
	assertFindings(t, "Legacy.swift", src,
		"3:PQC011:MD5",
		"4:PQC011:SHA-1",
		"5:PQC011:SHA-1",
		"6:PQC012:3DES",
		"7:PQC012:DES",
		"8:PQC011:MD5",
		"9:PQC010:RSA-1024",
	)
}

func TestSwiftLookalikesAreClean(t *testing.T) {
	src := `import CryptoKit

let hybrid = HPKE.Ciphersuite.XWingMLKEM768X25519_SHA256_AES_GCM_256
let kem = try MLKEM768.PrivateKey()
let signer = try MLDSA65.PrivateKey()
func verify(with key: P256.Signing.PublicKey) -> Bool { false }
var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
let ok = SHA256.hash(data: body)
CCCrypt(op, CCAlgorithm(kCCAlgorithmAES), options, key, size, iv, data, n, out, m, &moved)
let size = [kSecAttrKeySizeInBits as String: 256]
`
	assertFindings(t, "Clean.swift", src)
}

func TestJOSEIdentifiersInEveryLanguage(t *testing.T) {
	for file, src := range map[string]string{
		"a.go":    `jwt.WithValidMethods([]string{"RS256", "ES256"})`,
		"a.py":    `claims = jwt.decode(token, key, algorithms=["RS256", "ES256"])`,
		"A.java":  `static final List<String> ALGS = List.of("RS256", "ES256");`,
		"a.ts":    `jwt.verify(token, key, { algorithms: ['RS256', 'ES256'] })`,
		"a.c":     `const char *algs[] = {"RS256", "ES256"};`,
		"a.rs":    `let algs = ["RS256", "ES256"];`,
		"A.cs":    `ValidAlgorithms = new[] { "RS256", "ES256" },`,
		"a.rb":    `JWT.decode token, key, true, { algorithms: ['RS256', 'ES256'] }`,
		"a.php":   `$algs = ['RS256', 'ES256'];`,
		"A.swift": `let algs = ["RS256", "ES256"]`,
	} {
		assertFindings(t, file, src, "1:PQC004:RSA", "1:PQC005:ECDSA")
	}
}

func TestJOSEAlgorithms(t *testing.T) {
	src := `jwt.encode(claims, key, algorithm="PS384")
jwt.encode(claims, key, algorithm="ES256K")
jwt.encode(claims, key, algorithm="EdDSA")
header = {"alg": "EdDSA", "typ": "JWT"}
header["alg"] = "RSA-OAEP"
header = {"alg": "RSA-OAEP-256", "enc": "A256GCM"}
header = {"alg": "RSA1_5"}
header = {"alg": "ECDH-ES"}
header = {"alg": "ECDH-ES+A256KW"}
`
	assertFindings(t, "token.py", src,
		"1:PQC004:RSA-PSS",
		"2:PQC005:ECDSA",
		"3:PQC006:EdDSA",
		"4:PQC006:EdDSA",
		"5:PQC001:RSA-OAEP",
		"6:PQC001:RSA-OAEP",
		"7:PQC001:RSA",
		"8:PQC002:ECDH",
		"9:PQC002:ECDH",
	)
}

func TestJOSELookalikesAreClean(t *testing.T) {
	assertFindings(t, "token.py", `jwt.encode(claims, secret, algorithm="HS256")
jwt.encode(claims, key, algorithm="ML-DSA-65")
header = {"alg": "A256KW", "enc": "A256GCM"}
target = "ES2020"
digest = "SHA256"
name = "RS2560"
`)
}

// Names that JOSE shares with Web Crypto and the JCA are reported once.
func TestJOSEDoesNotRepeatOtherRules(t *testing.T) {
	assertFindings(t, "a.ts", `crypto.subtle.encrypt({ name: "RSA-OAEP" }, key, data)`, "1:PQC001:RSA-OAEP")
	assertFindings(t, "A.java", `Signature.getInstance("EdDSA")`, "1:PQC006:EdDSA")
}

func TestJWTLibraryConstants(t *testing.T) {
	tests := []struct{ file, src, want string }{
		{"a.go", `jwt.NewWithClaims(jwt.SigningMethodRS256, claims)`, "PQC004:RSA"},
		{"a.go", `jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)`, "PQC006:EdDSA"},
		{"a.go", `jose.SigningKey{Algorithm: jose.PS256, Key: key}`, "PQC004:RSA-PSS"},
		{"a.go", `jose.Recipient{Algorithm: jose.ECDH_ES_A128KW, Key: key}`, "PQC002:ECDH"},
		{"a.go", `jwt.Sign(tok, jwt.WithKey(jwa.ES256(), key))`, "PQC005:ECDSA"},
		{"a.go", `jwt.Sign(tok, jwt.WithKey(jwa.EdDSAEd25519(), key))`, "PQC006:EdDSA"},
		{"a.py", `jws.sign(payload, key, algorithm=ALGORITHMS.RS256)`, "PQC004:RSA"},
		{"A.java", `new JWSHeader(JWSAlgorithm.ES256K)`, "PQC005:ECDSA"},
		{"A.java", `new JWEHeader(JWEAlgorithm.RSA_OAEP_256, enc)`, "PQC001:RSA-OAEP"},
		{"A.java", `builder.signWith(key, SignatureAlgorithm.RS512)`, "PQC004:RSA"},
		{"A.kt", `builder.signWith(key, Jwts.SIG.EdDSA)`, "PQC006:EdDSA"},
		{"A.java", `Algorithm.RSA256(publicKey, privateKey)`, "PQC004:RSA"},
		{"A.java", `Algorithm.ECDSA384(publicKey, privateKey)`, "PQC005:ECDSA"},
		{"a.rs", `encode(&Header::new(Algorithm::ES256), &claims, &key)`, "PQC005:ECDSA"},
		{"A.cs", `new SigningCredentials(key, SecurityAlgorithms.RsaSha256Signature)`, "PQC004:RSA"},
		{"A.cs", `new SigningCredentials(key, SecurityAlgorithms.RsaSsaPssSha256)`, "PQC004:RSA-PSS"},
		{"A.cs", `new SigningCredentials(key, SecurityAlgorithms.EcdsaSha256)`, "PQC005:ECDSA"},
		{"A.cs", `new EncryptingCredentials(key, SecurityAlgorithms.RsaOAEP, enc)`, "PQC001:RSA-OAEP"},
		{"a.php", `use Lcobucci\JWT\Signer\Rsa\Sha256;`, "PQC004:RSA"},
		{"a.php", `use Lcobucci\JWT\Signer\Ecdsa\Sha256;`, "PQC005:ECDSA"},
		{"a.php", `use Lcobucci\JWT\Signer\Eddsa;`, "PQC006:EdDSA"},
		{"a.php", `use Jose\Component\Signature\Algorithm\PS256;`, "PQC004:RSA-PSS"},
		{"a.c", `jwt_set_alg(jwt, JWT_ALG_RS256, key, len);`, "PQC004:RSA"},
		{"a.c", `jwt_builder_setkey(builder, JWT_ALG_EDDSA, item);`, "PQC006:EdDSA"},
		{"A.swift", `signers.use(.es256(key: key))`, "PQC005:ECDSA"},
	}
	for _, tt := range tests {
		assertFindings(t, tt.file, tt.src, "1:"+tt.want)
	}
}

func TestJWTLibraryConstantsForSymmetricKeysAreClean(t *testing.T) {
	for file, src := range map[string]string{
		"a.go":    `jwt.NewWithClaims(jwt.SigningMethodHS256, claims)`,
		"A.java":  `Algorithm.HMAC256(secret)`,
		"a.rs":    `Header::new(Algorithm::HS256)`,
		"A.cs":    `new SigningCredentials(key, SecurityAlgorithms.HmacSha256)`,
		"a.php":   `use Lcobucci\JWT\Signer\Hmac\Sha256;`,
		"a.c":     `jwt_set_alg(jwt, JWT_ALG_HS256, key, len);`,
		"A.swift": `signers.use(.hs256(key: key))`,
	} {
		assertFindings(t, file, src)
	}
}
