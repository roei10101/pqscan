# pqscan

[![CI](https://github.com/roei10101/pqscan/actions/workflows/ci.yml/badge.svg)](https://github.com/roei10101/pqscan/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/roei10101/pqscan)](https://github.com/roei10101/pqscan/releases/latest)
[![Go](https://img.shields.io/badge/go-1.24%2B-00ADD8?logo=go)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

pqscan finds quantum-vulnerable cryptography in a codebase and tells you what
to replace it with. It reads source code (Go, Python, Java/Kotlin/Scala,
JavaScript/TypeScript, Rust, C#, Ruby, PHP, Swift, C/C++ using OpenSSL) and the
JSON Web Token algorithms in it, TLS configuration (nginx, Apache httpd,
HAProxy, OpenSSL, `java.security`), OpenSSH configuration, Terraform
and AWS CloudFormation (cloud KMS keys, certificates, load balancer policies),
Kubernetes manifests, certificates, PEM keys and SSH keys. Every finding is
mapped to the NIST post-quantum standards: ML-KEM
([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)) for key
establishment, and ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final))
or SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) for
signatures.

**Why now.** RSA, elliptic-curve and finite-field Diffie-Hellman all fall to
Shor's algorithm. NIST IR 8547 sets the end date: these algorithms are
disallowed after 2035. Key exchange is the urgent part, because traffic
recorded today can be decrypted later ("harvest now, decrypt later"). The
first migration step is an inventory of where classical crypto lives, and
pqscan builds that inventory. It is a single static binary with no
dependencies outside the Go standard library. It writes SARIF that GitHub
code scanning can ingest directly, and a CycloneDX cryptography bill of
materials (CBOM) for inventory tools.

```text
$ pqscan examples/legacy-service
HIGH      PQC013  nginx.conf:9:20
                  X25519:prime256v1: nginx ssl_ecdh_curve offers only classical key exchange groups
                  > ssl_ecdh_curve X25519:prime256v1;
                  fix: Put X25519MLKEM768 first in the group list (supported by OpenSSL 3.5+ and Go 1.24+) and keep X25519 as a fallback for older clients.

CRITICAL  PQC010  server.go:16:13
                  RSA-1024: RSA modulus of 1024 bits is below the 2048-bit minimum
                  > rk, err := rsa.GenerateKey(rand.Reader, 1024)
                  fix: Move straight to the post-quantum replacement (ML-KEM or ML-DSA). If that is not yet possible, use at least 3072-bit RSA as a stopgap.

HIGH      PQC013  server.go:33:3
                  TLS classical groups: tls.Config.CurvePreferences lists only classical curves, disabling Go's default X25519MLKEM768
                  > CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
                  fix: Put X25519MLKEM768 first in the group list (supported by OpenSSL 3.5+ and Go 1.24+) and keep X25519 as a fallback for older clients.
...
13 findings in 5 of 5 scanned files (2 critical, 7 high, 4 medium).
```

## Quick start

```sh
go install github.com/roei10101/pqscan/cmd/pqscan@latest
pqscan .
```

Releases after 0.2.0 also ship prebuilt binaries for Linux, macOS and
Windows (amd64 and arm64), with a `checksums.txt` to verify them:

```sh
v=0.6.0
curl -sSLO "https://github.com/roei10101/pqscan/releases/download/v$v/pqscan_${v}_linux_amd64.tar.gz"
curl -sSLO "https://github.com/roei10101/pqscan/releases/download/v$v/checksums.txt"
sha256sum --ignore-missing -c checksums.txt
tar xzf "pqscan_${v}_linux_amd64.tar.gz" pqscan
```

Or build from a checkout:

```sh
git clone https://github.com/roei10101/pqscan
cd pqscan
make build
./pqscan examples/legacy-service
```

## Usage

```text
pqscan [flags] [path ...]
pqscan [flags] [-tls host:port ...] [-ssh host[:port] ...] [path ...]
```

Paths can be directories or single files and default to the current
directory (unless only `-tls` or `-ssh` endpoints are given).

| Flag | Default | Meaning |
| --- | --- | --- |
| `-format` | `text` | `text`, `json`, `sarif` or `cyclonedx` |
| `-o file` | stdout | Write the report to a file |
| `-fail-on severity` | `none` | Exit 1 if any finding is at or above this severity |
| `-min-severity severity` | `info` | Leave out findings below this severity |
| `-baseline file` | | Leave out findings that an earlier JSON report lists ([more](#adopting-pqscan-with-a-baseline)) |
| `-exclude glob` | | Skip matching files or directories; repeatable and comma-separated |
| `-tls host:port` | | Probe a live TLS endpoint; repeatable and comma-separated |
| `-ssh host[:port]` | | Probe a live SSH server (port 22 by default); repeatable and comma-separated |
| `-timeout duration` | `10s` | Per-connection timeout for `-tls` and `-ssh` |
| `-max-file-size bytes` | `2097152` | Skip larger files (`0` for no limit) |
| `-list-rules` | | Print the rule catalog |
| `-version` | | Print the version |

Exit status: `0` when no finding reaches `-fail-on`, `1` when one does, `2`
on a usage or I/O error.

### In GitHub Actions

The repository is also a composite action. It builds pqscan at the ref you
pin, writes a SARIF report and uploads it to code scanning:

```yaml
permissions:
  contents: read
  security-events: write # only needed for the SARIF upload

steps:
  - uses: actions/checkout@v7
  - uses: roei10101/pqscan@v0.6.0
    with:
      fail-on: high
```

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Files or directories to scan, separated by spaces |
| `fail-on` | `none` | Fail the step on a finding at or above this severity |
| `min-severity` | `info` | Leave out findings below this severity |
| `exclude` | | Comma-separated globs to skip |
| `baseline` | | JSON report of known findings to leave out |
| `upload-sarif` | `true` | Upload the report to code scanning |
| `sarif-file` | `pqscan.sarif` | Where to write the report |
| `category` | `pqscan` | Code scanning category |

The `findings` output holds the number of findings. When the gate trips,
the report is still uploaded before the step fails. The action runs
`actions/setup-go` with the Go version from pqscan's `go.mod`, so set up Go
again afterwards if a later step needs a different version.

Findings then appear under **Security → Code scanning** with the same
severity labels as the CLI. Every rule carries a `security-severity` score.
Without the action, install the CLI and run it directly:

```yaml
- uses: actions/setup-go@v7
  with:
    go-version: stable
- run: go install github.com/roei10101/pqscan/cmd/pqscan@v0.6.0
- run: pqscan -fail-on high .
```

### Cryptography bill of materials

`-format cyclonedx` writes the findings as a
[CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) CBOM, so
dependency-tracking and compliance tools can hold the inventory next to the
SBOM:

```sh
pqscan -format cyclonedx -o cbom.json .
```

Every algorithm becomes one `cryptographic-asset` component, with each place
it was found listed as evidence:

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "crypto:PQC002:ECDH X25519",
  "name": "ECDH X25519",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": {
      "primitive": "key-agree",
      "curve": "X25519",
      "nistQuantumSecurityLevel": 0
    }
  },
  "evidence": {
    "occurrences": [
      { "location": "KeyExchange.java", "line": 11, "additionalContext": "X25519 via JCA" }
    ]
  }
}
```

TLS group lists and cipher suites are `protocol` assets instead. The rule ID,
severity and recommended replacement are kept as `pqscan:*` properties. The
CBOM covers what pqscan reports, meaning cryptography that needs replacing;
AES-256 or ML-KEM use is not listed.

### Suppressing a finding

Add `pqscan:ignore` on the line, or on a comment-only line directly above it.
Name rule IDs to suppress only those rules:

```go
h := sha1.Sum(body) // pqscan:ignore PQC011 -- Git object IDs are defined as SHA-1
```

```python
# pqscan:ignore PQC001,PQC008 -- partner API only accepts RSA-OAEP until 2027
ct = partner_key.encrypt(secret, padding.OAEP(...))
```

## Rules

| ID | Severity | Name | Detects |
| --- | --- | --- | --- |
| PQC001 | high | rsa-key-transport | RSA encryption, RSA key transport, static-RSA TLS cipher suites |
| PQC002 | high | ecdh-key-agreement | ECDH, X25519, X448, ECIES |
| PQC003 | high | ffdh-key-agreement | Finite-field Diffie-Hellman |
| PQC004 | medium | rsa-signature | RSA PKCS #1 v1.5 and PSS signatures |
| PQC005 | medium | ecdsa-signature | ECDSA signatures |
| PQC006 | medium | eddsa-signature | Ed25519 and Ed448 |
| PQC007 | high | dsa-signature | DSA, which FIPS 186-5 no longer approves for signing |
| PQC008 | medium | rsa-key | RSA keys and certificates when the key's use is unknown |
| PQC009 | medium | ec-key | Elliptic-curve keys and certificates when the key's use is unknown |
| PQC010 | critical | weak-key-size | RSA or DH moduli under 2048 bits |
| PQC011 | high | weak-hash | MD5 and SHA-1, including in certificate signatures |
| PQC012 | critical | weak-cipher | DES, 3DES, RC4, NULL and export-grade ciphers |
| PQC013 | high | tls-classical-groups | TLS group lists with no ML-KEM hybrid |
| PQC014 | high | ssh-classical-kex | SSH key exchange with no post-quantum hybrid |

**Severity model.** Key establishment ranks above signatures. Recorded
ciphertext is exposed to harvest-now-decrypt-later today. A signature can only
be forged once a quantum computer exists at the time it is verified. Breaks
that work on classical computers today (small moduli, MD5/SHA-1, DES/RC4) are
`critical` or `high`, whatever the quantum timeline.

## What is scanned

| Input | Files | What pqscan reads |
| --- | --- | --- |
| Go | `*.go` | `crypto/rsa`, `ecdsa`, `ed25519`, `ecdh`, `dsa`, `x/crypto/curve25519`, legacy hashes and ciphers, `tls.Config.CurvePreferences`, `TLS_RSA_*` suites |
| Python | `*.py` | pyca/cryptography, PyCryptodome, `hashlib` (calls with `usedforsecurity=False` are skipped) |
| JVM | `*.java`, `*.kt`, `*.kts`, `*.scala`, `*.groovy` | JCA `KeyPairGenerator`, `KeyAgreement`, `Cipher`, `Signature`, `MessageDigest` |
| JS/TS | `*.js`, `*.mjs`, `*.cjs`, `*.jsx`, `*.ts`, `*.mts`, `*.cts`, `*.tsx` | Node `crypto` and Web Crypto algorithm identifiers |
| Rust | `*.rs` | RustCrypto `rsa` (`RsaPrivateKey::new`, `Oaep`, `pss`, `pkcs1v15`), `p256`/`p384`/`k256` ECDSA and ECDH, `ed25519-dalek`, `x25519-dalek`, ring `signature`/`agreement`, `openssl` crate key generation, digests and ciphers, `md5`/`sha1` crates |
| C# | `*.cs` | `System.Security.Cryptography`: `RSA`/`ECDsa`/`ECDiffieHellman`/`DSA` `Create` and the `CryptoServiceProvider`/`Cng`/`OpenSsl` classes, `RSAEncryptionPadding`, `RSASignaturePadding`, `MD5`/`SHA1`/`DES`/`TripleDES`, `HashAlgorithmName.MD5`/`SHA1` |
| Ruby | `*.rb`, `*.rake`, `*.gemspec`, `*.ru` | `openssl`: `PKey::RSA`/`EC`/`DH`/`DSA`, `PKey.generate_key`, ECDH and ECDSA calls, RSA paddings, `Cipher.new` with DES/3DES/RC4; MD5 and SHA-1 through `OpenSSL::Digest`, `OpenSSL::HMAC` and `Digest` |
| PHP | `*.php`, `*.phtml` | `openssl_pkey_new` options, `openssl_public_encrypt`/`openssl_seal`/`openssl_dh_compute_key` and their counterparts, `OPENSSL_ALGO_MD5`/`SHA1`, DES/3DES/RC4 in `openssl_encrypt`, libsodium `crypto_box`/`kx`/`scalarmult`/`sign`, `md5()`, `sha1()` and `hash()`, phpseclib 3 `createKey` |
| Swift | `*.swift` | CryptoKit and swift-crypto: `P256`/`P384`/`P521`/`Curve25519` keys, `_RSA`, classical `HPKE` suites, `Insecure.MD5`/`SHA1`; Security framework: `kSecAttrKeyTypeRSA`/`EC` and the RSA, ECDSA and ECDH `SecKeyAlgorithm` members; CommonCrypto `CC_MD5`/`CC_SHA1`, HMAC and DES/3DES/RC4 constants; CryptoSwift `md5()`, `sha1()` and `RSA(keySize:)` |
| C/C++ | `*.c`, `*.h`, `*.cc`, `*.cpp`, `*.cxx`, `*.hh`, `*.hpp`, `*.hxx` | OpenSSL key generation (`RSA_generate_key_ex`, `EVP_PKEY_CTX_new_id`, `EVP_PKEY_CTX_new_from_name`, …), `SSL_CTX_set1_groups_list` and `SSL_CTX_set_cipher_list` literals, `EVP_md5`/`EVP_sha1`/`EVP_des_*`/`EVP_rc4` |
| JSON Web Tokens | every source file above | JOSE algorithm names in quotes: `RS*`, `PS*`, `ES*`, `EdDSA`, `RSA-OAEP*`, `RSA1_5`, `ECDH-ES*`; the constants of golang-jwt, go-jose, jwx, python-jose, Nimbus, JJWT, Spring Security, Auth0 java-jwt, `jsonwebtoken` (Rust), Microsoft.IdentityModel, lcobucci/jwt, web-token, libjwt and JWTKit |
| TLS config | `*.conf`, `*.cnf`, `*.cfg`, `*.properties`, `java.security`, … | nginx `ssl_ecdh_curve`/`ssl_ciphers`, Apache `SSLOpenSSLConfCmd Curves`/`SSLCipherSuite`, HAProxy `curves`/`ciphers`, OpenSSL `Groups`/`CipherString`, `jdk.tls.namedGroups` |
| SSH config | `sshd_config`, `ssh_config`, `*.conf` in their `.d` directories, `.ssh/config` | `KexAlgorithms`, `Ciphers`, `MACs`, and SHA-1 or DSA in `HostKeyAlgorithms`, `PubkeyAcceptedAlgorithms`, `HostbasedAcceptedAlgorithms` and `CASignatureAlgorithms` |
| Terraform | `*.tf`, `*.tofu` | `tls_private_key`; AWS KMS keys, ACM and private CA key algorithms, `ssl_policy` of load balancer listeners; Google Cloud KMS `version_template`; Azure Key Vault and Managed HSM keys and certificates |
| Kubernetes | `*.yaml`, `*.yml` | cert-manager `Certificate` keys; TLS groups and cipher suites of Traefik, Istio and Envoy Gateway objects; ingress-nginx settings and annotations; `ssl-policy` of AWS load balancers; configuration files, certificates and keys inside ConfigMaps and Secrets, base64 included |
| CloudFormation | `*.yaml`, `*.yml`, `*.json`, `*.template` | Templates in YAML or JSON, including what `cdk synth` writes: KMS keys, ACM and private CA key algorithms, EC2 key pairs, `SslPolicy` of load balancer listeners |
| Keys | `*.pem`, `*.crt`, `*.cer`, `*.der`, `*.key`, `*.pub`, `authorized_keys`, `*.jks`, `*.jceks`, `*.keystore`, `*.truststore`, `*.p12`, `*.pfx` | X.509 certificates and PKCS #1/#8/SEC 1 keys in PEM or DER, OpenSSH private keys (public half only, so encrypted keys work too), SSH public keys, every certificate in JKS/JCEKS keystores (no password needed), unencrypted certificate and key bags in PKCS #12 files |

### Live TLS endpoints

A config file can look fine while the deployed server, or the load
balancer in front of it, still negotiates a classical group. `-tls`
checks what is actually running:

```console
$ pqscan -tls api.example.com:443
HIGH      PQC013  api.example.com:443:1:1
                  TLS 1.3: endpoint does not accept the X25519MLKEM768 hybrid key exchange
                  fix: Put X25519MLKEM768 first in the group list (supported by OpenSSL 3.5+ and Go 1.24+) and keep X25519 as a fallback for older clients.

MEDIUM    PQC009  api.example.com:443:1:1
                  EC P-256: certificate "api.example.com" (expires 2028-01-21): elliptic-curve P-256 key
                  fix: Replace with ML-KEM-768 (FIPS 203) if the key is used for key agreement, or ML-DSA-65 (FIPS 204) if it signs.

2 findings in 1 of 1 scanned files and endpoints (1 high, 1 medium).
```

pqscan makes two handshakes per endpoint. The first uses Go's defaults and
reads the protocol version and certificate chain; the second offers only
`X25519MLKEM768` and succeeds only if the server accepts it. Endpoints
that stop at TLS 1.2 or refuse the hybrid group get PQC013, and every
certificate in the chain is classified like a certificate file. The chain
is not verified: the goal is an inventory, so self-signed and expired
certificates are reported too. SNI is taken from the host name.

### Live SSH servers

`-ssh` asks the same question of an SSH server. OpenSSH has preferred a
post-quantum hybrid since 9.0, but an older server, an appliance or a
hardening guide's `KexAlgorithms` line can still leave only classical
methods:

```console
$ pqscan -ssh bastion.example.com
HIGH      PQC014  bastion.example.com:22:1:1
                  curve25519-sha256, curve25519-sha256@libssh.org, ecdh-sha2-nistp256, …: endpoint offers only classical key exchange
                  fix: Remove the KexAlgorithms override to get OpenSSH's defaults, which prefer a hybrid since 9.0, or put mlkem768x25519-sha256 (OpenSSH 9.9+) and sntrup761x25519-sha512@openssh.com (8.5+) first.

1 findings in 1 of 1 scanned files and endpoints (1 high).
```

An SSH server sends its algorithm lists in the clear as soon as a client
connects, so pqscan reads them and disconnects. It needs no credentials and
never starts a login. OpenSSH still offers `hmac-sha1` by default, which is
reported as PQC011.

By default pqscan skips VCS metadata, dependency and build directories
(`.git`, `node_modules`, `vendor`, `.venv`, `.terraform`, `dist`, `build`, `target`, …),
binary files and files over 2 MiB. It does not follow symbolic links.

### Adopting pqscan with a baseline

Migrating existing cryptography takes a while, and a gate that is red from
the first day gets switched off. Record what is there, commit the file, and
let the build fail only on what is added:

```sh
pqscan -format json -o pqscan-baseline.json .
pqscan -baseline pqscan-baseline.json -fail-on high .
```

A finding is known if its file, rule, algorithm and source line match, so
code can move within a file. Editing the line itself, renaming the file or
adding a second copy of the line makes it new. File names are
compared as reported: run both commands with the same paths. Write the
baseline again after fixing findings, so that they cannot come back unnoticed.

Known findings are left out of every output format; the text and JSON reports
say how many there were. For a complete inventory (CBOM), run without
`-baseline`.

## How it works

```text
             ┌────────────┐   files    ┌───────────────────────────────┐
 paths ────▶ │ walk       │ ─────────▶ │ scan (worker pool)            │
             │ skip dirs, │            │  ├─ source  regex over APIs   │
             │ excludes,  │            │  ├─ config  directive parser  │
             │ size limit │            │  ├─ terraform  HCL blocks     │
             │            │            │  ├─ kubernetes  YAML objects  │
             └────────────┘            │  ├─ cloudformation  resources │
                                       │  └─ keys    crypto/x509, SSH  │
                                       │ suppressions, min severity    │
                                       └──────────────┬────────────────┘
                                                      │ findings (sorted)
                                       ┌──────────────▼────────────────┐
                                       │ report  text│JSON│SARIF│CBOM  │
                                       └───────────────────────────────┘
```

- `internal/walk` lists files deterministically.
- `internal/scan` sends each file to the detectors whose `Match` accepts it.
- `internal/source` holds one rule table per language. Each rule pairs a
  regular expression with a function that turns the match into findings and
  can drop it, for example when a literal RSA size is strong. Patterns run
  over the whole file, so a match can span lines (a multi-line
  `CurvePreferences` list, say).
- `internal/config` extracts directive values and judges group and cipher
  lists.
- `internal/terraform` reads the resource blocks of Terraform files, because
  what an argument means depends on its block: `key_usage` decides whether an
  elliptic-curve KMS key signs or agrees on secrets.
- `internal/cloudformation` does the same for the `Resources` of a template.
  Both leave the judgement of AWS key types to `internal/cloudkey`.
- `internal/kubernetes` reads manifests with the small YAML reader in
  `internal/yaml` and hands the files inside ConfigMaps and Secrets to
  `internal/config` and `internal/keys`.
- `internal/keys` parses key material with `crypto/x509` and small readers
  for the SSH wire format, Java keystores and PKCS #12 (`encoding/asn1`),
  so the binary stays free of third-party dependencies.
- `internal/sshprobe` reads the algorithm offer of a live SSH server for
  `-ssh`; `internal/config` judges it like a config file.
- `internal/tlsprobe` handshakes with live endpoints for `-tls` and hands
  the presented chain to `internal/keys`.
- `internal/baseline` matches findings against an earlier report for
  `-baseline`.
- `internal/finding` owns the rule catalog: severities, rationale and the
  recommended replacement, shared by every output format.

## Design decisions and trade-offs

- **Lexical, not type-aware.** Patterns are anchored on package or class
  names (`rsa.GenerateKey`, `KeyAgreement.getInstance("X25519")`). That keeps
  pqscan fast, language-agnostic and free of build requirements: it scans a
  repository that does not compile. The cost is that aliased imports and
  algorithms chosen at run time are missed. pqscan is an inventory tool, not
  a proof of absence.
- **Library defaults are trusted.** `ssl_ecdh_curve auto`, OpenSSL
  `Groups = DEFAULT` and a nil `CurvePreferences` are not flagged. OpenSSL 3.5
  and Go 1.24 already default to X25519MLKEM768, and pinning the defaults
  would make pqscan nag about configs that are already correct. An explicit
  list without a hybrid *is* flagged, because it switches that default off.
- **A default that is not hybrid is flagged.** An AWS listener with `HTTPS` or
  `TLS` and no policy in Terraform or CloudFormation gets
  `ELBSecurityPolicy-2016-08` from the API, so leaving it out is reported like
  naming that policy.
- **Secrets are read, not repeated.** A finding in the base64 data of a
  Kubernetes Secret shows the entry's name instead of its line, so a report
  uploaded to code scanning does not carry a private key.
- **OpenSSH list prefixes are honoured.** `KexAlgorithms +...` and `^...` keep
  the defaults, so they are not flagged for lacking a hybrid; a full list
  without one is, and so is a `-...` list that removes all of them.
- **Cipher keywords are not expanded.** `HIGH` or `ALL` would need the exact
  OpenSSL version's expansion tables. Only explicitly named suites are judged.
- **Gating is opt-in.** `-fail-on` defaults to `none`, so a first run on a
  large codebase reports instead of failing a pipeline.
- **No dependencies.** Standard library only. A security tool should not
  bring its own supply-chain risk.
- **No private keys in the repository.** Test keys are generated at test time.
  The example certificate's key was discarded when it was created.

## Limitations and roadmap

- `-tls` checks for `X25519MLKEM768` only; other hybrids such as
  `SecP256r1MLKEM768` are not offered yet.
- `-ssh` does not see the server's host keys, which are only sent during the
  key exchange. For SSH config files pqscan assumes the defaults of a current
  OpenSSH, so the file of a server older than 9.0 can look clean; probe it
  with `-ssh` instead.
- Sources are matched on API names, so libraries outside the table above are
  not covered: Bouncy Castle for .NET, for example, or Ruby gems with their own
  primitives (`rbnacl`, `ed25519`). C and C++ are covered only where they call
  the OpenSSL API directly, and Objective-C is not scanned.
- JSON Web Token algorithms are reported wherever they are named, so a list of
  algorithms that a verifier accepts counts like a signing call. `EdDSA` and
  `RSA-OAEP` in quotes only count directly after an `alg` or `algorithm` key.
  Algorithms set outside the code, in a JWKS or an identity provider, are not
  seen.
- In Terraform only literal arguments of `resource` blocks are judged.
  Variables, `dynamic` blocks, inputs passed to a module, `*.tfvars` and
  `*.tf.json` are not resolved; an AWS certificate without a `key_algorithm` is
  not reported either.
- In CloudFormation, too, only literal properties are judged. `Ref`, `Fn::If`
  and other functions, parameter defaults, and resources that a macro or
  `Fn::ForEach` generates are not resolved. JSON has no comments to put
  `pqscan:ignore` in; use a baseline or `-exclude` there.
- Helm templates are not rendered. Literal values in them are judged; values
  filled in by `{{ }}` and the `values.yaml` behind them are not. Objects inside
  a `kind: List` and Kustomize patches without `apiVersion` are not read, and
  controller defaults are only reported for cert-manager, whose default key is
  RSA.
- A renamed Rust import (`use rsa as r;`) is not seen.
- PHP calls to `openssl_sign` without an algorithm sign with SHA-1, the
  default, but only an explicit `OPENSSL_ALGO_SHA1` is reported.
- CryptoKit keys in Swift are reported where they are created, not where a
  function only takes one as a parameter.
- PKCS #12 parts encrypted with a password are skipped. OpenSSL 3 and
  `keytool` encrypt the certificate bags by default, so a password-protected
  `*.p12` usually yields nothing; pqscan never asks for or guesses passwords.
  Export with `-certpbe NONE`, or scan the PEM chain, to cover those files.
- JCEKS secret key entries hold serialized Java objects and end parsing of
  that keystore; certificates before them are still reported.
- Encrypted PKCS #8 keys (`ENCRYPTED PRIVATE KEY`) cannot be classified
  without the passphrase.

Planned work is tracked in [issues](https://github.com/roei10101/pqscan/issues).

## Standards referenced

- FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (ML-KEM), August 2024
- FIPS 204, *Module-Lattice-Based Digital Signature Standard* (ML-DSA), August 2024
- FIPS 205, *Stateless Hash-Based Digital Signature Standard* (SLH-DSA), August 2024
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*
- SARIF 2.1.0 (OASIS)
- CycloneDX 1.6 (ECMA-424)

## License

[MIT](LICENSE)
